//! Zero-dependency Model Context Protocol server over newline-delimited
//! JSON-RPC 2.0 on stdin/stdout. Diagnostics go to stderr only.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use solang_parser::pt::{
    CodeLocation, ContractPart, Expression, FunctionTy, Loc, SourceUnitPart, VariableAttribute,
};

use crate::ai::AiOptions;
use crate::config::Profile;
use crate::detector::Severity;
use crate::engine::{self, ScanConfig};
use crate::poc_runner;
use crate::sema::{
    AnalysisContext, ContractId, CrossContractResolution, ExternalCallKind, FuncId, FunctionInfo,
    FunctionVisibility, GraphEdgeKind, IndexedContract, IndexedFunction, StateMutability,
    WorkspaceIndex,
};
use crate::source;
use crate::taint::{TAINT_CALLDATA, TAINT_SENDER, TAINT_UNTRUSTED_RET, TAINT_VALUE};
use crate::workspace::Workspace;

const PROTOCOL_VERSION: &str = "2024-11-05";
const SERVER_VERSION: &str = "1.0.8";

/// Runs the MCP server on stdin/stdout. `root` is the default base for
/// relative tool paths.
pub fn run(root: Option<PathBuf>) -> Result<()> {
    let root = match root {
        Some(path) => path,
        None => std::env::current_dir().context("cannot determine current directory")?,
    };
    if !root.exists() {
        bail!("MCP root '{}' does not exist", root.display());
    }
    if !root.is_dir() {
        bail!("MCP root '{}' is not a directory", root.display());
    }
    let root = root.canonicalize().unwrap_or(root);
    serve(&root)
}

fn serve(root: &Path) -> Result<()> {
    eprintln!(
        "solguard mcp {SERVER_VERSION} (protocol {PROTOCOL_VERSION}) root={}",
        root.display()
    );
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = line.context("cannot read MCP stdin")?;
        if line.trim().is_empty() {
            continue;
        }
        let request: Value = match serde_json::from_str(&line) {
            Ok(value) => value,
            Err(error) => {
                write_error(
                    &mut out,
                    Value::Null,
                    -32700,
                    &format!("parse error: {error}"),
                )?;
                continue;
            }
        };
        handle_request(root, &mut out, request)?;
    }
    Ok(())
}

fn handle_request(root: &Path, out: &mut impl Write, request: Value) -> Result<()> {
    let id = request.get("id").cloned();
    let method = request.get("method").and_then(Value::as_str);
    let params = request.get("params").cloned().unwrap_or(Value::Null);

    let Some(method) = method else {
        if let Some(id) = id {
            write_error(out, id, -32600, "invalid request: missing method")?;
        }
        return Ok(());
    };

    match method {
        "initialize" => {
            if let Some(id) = id {
                write_result(
                    out,
                    id,
                    json!({
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": { "tools": {}, "prompts": {}, "resources": {} },
                        "serverInfo": { "name": "solguard", "version": SERVER_VERSION }
                    }),
                )?;
            }
        }
        "notifications/initialized" => {}
        "ping" => {
            if let Some(id) = id {
                write_result(out, id, json!({}))?;
            }
        }
        "tools/list" => {
            if let Some(id) = id {
                write_result(out, id, tools_list())?;
            }
        }
        "tools/call" => {
            let Some(id) = id else {
                return Ok(());
            };
            let result = call_tool_from_params(root, &params);
            match result {
                Ok((value, is_error)) => {
                    write_result(out, id, tool_content(value, is_error))?;
                }
                Err(error) => {
                    write_result(
                        out,
                        id,
                        tool_content(json!({ "error": format!("{error:#}") }), true),
                    )?;
                }
            }
        }
        "prompts/list" => {
            if let Some(id) = id {
                write_result(out, id, prompts_list())?;
            }
        }
        "prompts/get" => {
            if let Some(id) = id {
                match prompt_get(&params) {
                    Ok(value) => write_result(out, id, value)?,
                    Err(error) => write_error(out, id, -32602, &format!("{error:#}"))?,
                }
            }
        }
        "resources/list" => {
            if let Some(id) = id {
                write_result(out, id, resources_list())?;
            }
        }
        "resources/read" => {
            if let Some(id) = id {
                match resource_read(&params) {
                    Ok(value) => write_result(out, id, value)?,
                    Err(error) => write_error(out, id, -32602, &format!("{error:#}"))?,
                }
            }
        }
        other => {
            if let Some(id) = id {
                write_error(out, id, -32601, &format!("method not found: {other}"))?;
            } else {
                eprintln!("solguard mcp: ignoring notification {other}");
            }
        }
    }
    Ok(())
}

fn write_result(out: &mut impl Write, id: Value, result: Value) -> Result<()> {
    let response = json!({ "jsonrpc": "2.0", "id": id, "result": result });
    writeln!(out, "{}", serde_json::to_string(&response)?)?;
    out.flush()?;
    Ok(())
}

fn write_error(out: &mut impl Write, id: Value, code: i64, message: &str) -> Result<()> {
    let response = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    });
    writeln!(out, "{}", serde_json::to_string(&response)?)?;
    out.flush()?;
    Ok(())
}

fn tool_content(value: Value, is_error: bool) -> Value {
    let text = serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error
    })
}

fn call_tool_from_params(root: &Path, params: &Value) -> Result<(Value, bool)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .context("missing tool name")?;
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !arguments.is_object() {
        bail!("tool arguments must be an object");
    }
    match call_tool(root, name, &arguments) {
        Ok(value) => Ok((value, false)),
        Err(error) => Ok((json!({ "error": format!("{error:#}") }), true)),
    }
}

fn call_tool(root: &Path, name: &str, args: &Value) -> Result<Value> {
    match name {
        "solguard_scan" => tool_scan(root, args),
        "solguard_inspect_function" => tool_inspect_function(root, args),
        "solguard_call_graph" => tool_call_graph(root, args),
        "solguard_storage_layout" => tool_storage_layout(root, args),
        "solguard_verify_poc" => tool_verify_poc(root, args),
        "solguard_generate_fuzz_harness" => tool_generate_fuzz_harness(root, args),
        "solguard_diff_upgrade" => tool_diff_upgrade(root, args),
        "solguard_query_kb" => tool_query_kb(args),
        "solguard_attack_surface" => tool_attack_surface(root, args),
        other => bail!("unknown tool '{other}'"),
    }
}

fn tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "solguard_scan",
                "description": "Scan a Solidity file or workspace and return structured findings with fingerprints, primary/secondary spans and a severity summary.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "File or project root, relative to the MCP root." },
                        "profile": { "type": "string", "enum": ["ci", "default", "audit"], "default": "default" },
                        "min_severity": { "type": "string", "enum": ["low", "medium", "high", "critical"] },
                        "git_diff": { "type": "string", "description": "Only report findings on lines changed since this git revision." }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }
            },
            {
                "name": "solguard_inspect_function",
                "description": "Return the exact source of a contract function and its modifiers (including inherited lib/ modifiers), state reads/writes, internal and cross-contract calls, and the TAINT_CALLDATA summary.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Project root, relative to the MCP root." },
                        "contract": { "type": "string" },
                        "function": { "type": "string" }
                    },
                    "required": ["path", "contract", "function"],
                    "additionalProperties": false
                }
            },
            {
                "name": "solguard_call_graph",
                "description": "Return the workspace call graph: function nodes plus internal, cross-contract and external-call edges.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Project root, relative to the MCP root." },
                        "contract": { "type": "string", "description": "Optional contract name filter." }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }
            },
            {
                "name": "solguard_storage_layout",
                "description": "Return inherited and own state variables in Solidity storage order, including mutability, __gap sizes and ERC-7201 markers.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Project root, relative to the MCP root." },
                        "contract": { "type": "string" }
                    },
                    "required": ["path", "contract"],
                    "additionalProperties": false
                }
            },
            {
                "name": "solguard_verify_poc",
                "description": "Compile and run an agent-supplied Foundry test in the hardened PoC sandbox (no --ffi, enforced timeout). Returns pass/fail, compiler errors, trace and gas used.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Foundry project root, relative to the MCP root." },
                        "test_name": { "type": "string", "description": "Test contract/file name, for example ExploitTest." },
                        "solidity_test_code": { "type": "string" },
                        "fork_url": { "type": "string" }
                    },
                    "required": ["path", "test_name", "solidity_test_code"],
                    "additionalProperties": false
                }
            },
            {
                "name": "solguard_generate_fuzz_harness",
                "description": "Generate a compilable Foundry Handler.t.sol and Invariant.t.sol for a contract: bounded inputs, role-aware pranks, ghost accounting, state-token discovery and baseline solvency invariants. Add 2-3 protocol-specific formulas to finish it.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Contract file or project root, relative to the MCP root." },
                        "contract": { "type": "string", "description": "Contract name when the file has multiple contracts." },
                        "out": { "type": "string", "description": "Output directory (default: test/invariants)." }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }
            },
            {
                "name": "solguard_diff_upgrade",
                "description": "Compare two versions of a contract for upgrade safety: C3 storage slot shifts/type changes (STORAGE_COLLISION), __gap shrinkage errors (GAP_MISMATCH), lost onlyOwner/nonReentrant protection (AUTH_REMOVED), new public functions and new external calls. Accepts two files or revision:path git specs.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "old": { "type": "string", "description": "Old file or revision:path, for example main:src/Vault.sol." },
                        "new": { "type": "string", "description": "New file or revision:path, for example HEAD:src/Vault.sol." },
                        "from": { "type": "string", "description": "Alias for old." },
                        "to": { "type": "string", "description": "Alias for new." },
                        "contract": { "type": "string", "description": "Contract name when a file contains multiple contracts." }
                    },
                    "required": [],
                    "additionalProperties": false
                }
            },
            {
                "name": "solguard_query_kb",
                "description": "Query the Centurion 2016-2026 knowledge base by semantic/symbol search and optionally run the judge triage_calibrator. Use it for Uniswap v4 hooks, intents, ERC-4626/lending, RWA, perps, staking and weird ERC-20. Returns cards with all five attributes plus an optional platform verdict (Immunefi, Sherlock, Cantina, Guardian, Remedy; Code4rena is legacy/closed May 2026).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string", "description": "Natural-language or symbol query, e.g. 'read-only reentrancy oracle'." },
                        "vertical": { "type": "string", "description": "Optional archetype filter: uniswap_v4_hook, intent_erc7683, erc4626_lending_stablecoin, rwa, perp_dex, lrt_staking_dao, bridge, weird, edge, hybrid." },
                        "top_k": { "type": "integer", "minimum": 1, "maximum": 50, "default": 5 },
                        "semantic": { "type": "boolean", "default": false, "description": "Use BGE-M3 vector search; default is fast lexical Symbol Grounding." },
                        "triage": {
                            "type": "object",
                            "description": "Optional triage_calibrator payload: profit_usd, attack_capital_usd, victim_loss_usd, tvl_usd, is_repeatable, affects_principal_or_yield, requires_frontrun, target_chain, platform, scope_excludes, poc_passed, bug_class, max_severity_path.",
                            "additionalProperties": true
                        }
                    },
                    "required": [],
                    "additionalProperties": false
                }
            },
            {
                "name": "solguard_attack_surface",
                "description": "Build a compact semantic attack-surface map without relying on detector findings: state mutation matrix, external value-flow entry points, access-control roles and setters without visible sanity checks. Use it for business-logic audits and zero-finding repositories.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Project root or Solidity file, relative to the MCP root." },
                        "contract": { "type": "string", "description": "Optional contract name filter." }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }
            }
        ]
    })
}

fn prompts_list() -> Value {
    json!({
        "prompts": [
            {
                "name": "audit-workspace",
                "description": "Full multi-step SolGuard audit with false-positive triage.",
                "arguments": [
                    { "name": "path", "description": "Project path (default: .)", "required": false },
                    { "name": "profile", "description": "ci, default or audit", "required": false }
                ]
            },
            {
                "name": "prove-finding",
                "description": "Strictly generate and verify a Foundry exploit for one finding.",
                "arguments": [
                    { "name": "contract", "description": "Contract name", "required": true },
                    { "name": "function", "description": "Function name", "required": true }
                ]
            },
            {
                "name": "review-pr-diff",
                "description": "Audit only branch-changed code and check invariants.",
                "arguments": [
                    { "name": "base", "description": "Git revision to diff against (default: HEAD~1)", "required": false },
                    { "name": "path", "description": "Project path (default: .)", "required": false }
                ]
            }
        ]
    })
}

fn prompt_get(params: &Value) -> Result<Value> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .context("missing prompt name")?;
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let argument = |key: &str, fallback: &str| {
        arguments
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or(fallback)
            .to_owned()
    };
    let (description, text) = match name {
        "audit-workspace" => {
            let path = argument("path", ".");
            let profile = argument("profile", "default");
            (
                "Full multi-step SolGuard audit",
                AUDIT_WORKSPACE_PROMPT
                    .replace("{path}", &path)
                    .replace("{profile}", &profile),
            )
        }
        "prove-finding" => {
            let contract = argument("contract", "<contract>");
            let function = argument("function", "<function>");
            (
                "Generate and verify a Foundry exploit",
                PROVE_FINDING_PROMPT
                    .replace("{contract}", &contract)
                    .replace("{function}", &function),
            )
        }
        "review-pr-diff" => {
            let base = argument("base", "HEAD~1");
            let path = argument("path", ".");
            (
                "Review only changed code",
                REVIEW_PR_PROMPT
                    .replace("{base}", &base)
                    .replace("{path}", &path),
            )
        }
        other => bail!("unknown prompt '{other}'"),
    };
    Ok(json!({
        "description": description,
        "messages": [{
            "role": "user",
            "content": { "type": "text", "text": text }
        }]
    }))
}

fn resources_list() -> Value {
    json!({
        "resources": [{
            "uri": "solguard://rules",
            "name": "SolGuard rule catalog",
            "description": "All 28 SolGuard rules with severity and fix examples.",
            "mimeType": "text/markdown"
        }]
    })
}

fn resource_read(params: &Value) -> Result<Value> {
    let uri = params
        .get("uri")
        .and_then(Value::as_str)
        .context("missing resource uri")?;
    if uri != "solguard://rules" {
        bail!("unknown resource '{uri}'");
    }
    Ok(json!({
        "contents": [{
            "uri": "solguard://rules",
            "mimeType": "text/markdown",
            "text": RULES_CATALOG
        }]
    }))
}

fn arg_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("missing string argument `{key}`"))
}

fn optional_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str)
}

fn resolve_path(root: &Path, value: &str) -> Result<PathBuf> {
    let path = PathBuf::from(value);
    let path = if path.is_absolute() {
        path
    } else {
        root.join(path)
    };
    if !path.exists() {
        bail!("path '{}' does not exist", path.display());
    }
    Ok(path.canonicalize().unwrap_or(path))
}

fn parse_severity(value: &str) -> Result<Severity> {
    match value.to_ascii_lowercase().as_str() {
        "low" => Ok(Severity::Low),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        other => bail!("min_severity must be low, medium, high or critical (got {other})"),
    }
}

fn parse_profile(value: Option<&str>) -> Result<Profile> {
    match value.unwrap_or("default").to_ascii_lowercase().as_str() {
        "ci" => Ok(Profile::Ci),
        "default" => Ok(Profile::Default),
        "audit" => Ok(Profile::Audit),
        other => bail!("profile must be ci, default or audit (got {other})"),
    }
}

fn tool_scan(root: &Path, args: &Value) -> Result<Value> {
    let path = resolve_path(root, arg_str(args, "path")?)?;
    let profile = parse_profile(optional_str(args, "profile"))?;
    let min_severity = optional_str(args, "min_severity")
        .map(parse_severity)
        .transpose()?;
    let git_diff = optional_str(args, "git_diff").map(str::to_owned);
    let config = ScanConfig {
        min_severity,
        min_confidence: None,
        profile: Some(profile),
        include_libs: false,
        include_tests: false,
        ai: AiOptions {
            verify: false,
            deep: false,
            fix: false,
            poc: false,
            provider: None,
            base_url: None,
            model: String::new(),
            show_filtered: false,
            cache: false,
            cache_root: None,
        },
        baseline: None,
        save_baseline: None,
        git_diff,
        scope: None,
        verify_poc: false,
        only_verified_poc: false,
        fork_url: None,
    };
    let output = engine::scan_workspace(&path, &config)?;
    let mut findings = output
        .scanned
        .iter()
        .flat_map(|file| file.findings.iter())
        .map(serde_json::to_value)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    for finding in &mut findings {
        if let Some(file) = finding.get("file").and_then(Value::as_str) {
            finding["file"] = Value::String(display_path(&output.root, Path::new(file)));
        }
    }
    Ok(json!({
        "tool": "solguard",
        "version": env!("CARGO_PKG_VERSION"),
        "root": output.root.display().to_string(),
        "path": path.display().to_string(),
        "profile": format!("{:?}", profile).to_ascii_lowercase(),
        "files_scanned": output.scanned.len(),
        "elapsed_ms": output.elapsed_ms,
        "summary": output.summary,
        "findings": findings
    }))
}

fn tool_attack_surface(root: &Path, args: &Value) -> Result<Value> {
    let path = resolve_path(root, arg_str(args, "path")?)?;
    let report = crate::surface::analyze(&path, optional_str(args, "contract"))?;
    serde_json::to_value(report).context("serialize attack surface")
}

fn tool_inspect_function(root: &Path, args: &Value) -> Result<Value> {
    let path = resolve_path(root, arg_str(args, "path")?)?;
    let contract_name = arg_str(args, "contract")?;
    let function_name = arg_str(args, "function")?;
    let workspace = Workspace::discover(&path, false, false)?;
    let index = workspace.index.as_ref();
    let contract = contract_by_name(index, contract_name).with_context(|| {
        format!(
            "contract '{contract_name}' not found; available: {}",
            available_contracts(index)
        )
    })?;
    let function = find_function(index, contract.id, function_name).with_context(|| {
        format!(
            "function '{function_name}' not found in {} or its bases",
            contract.name
        )
    })?;
    let context = workspace.context_for(&function.file)?;
    let info = function_info_for(&context, function)
        .with_context(|| format!("semantic model unavailable for {}", function.display_name))?;

    let source_text = span_text(&context, info.loc).unwrap_or_default();
    let signature = source_text
        .split('{')
        .next()
        .unwrap_or(&function.display_name)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let modifiers = info
        .modifiers
        .iter()
        .map(|name| modifier_json(&workspace, index, contract.id, root, name))
        .collect::<Result<Vec<_>>>()?;
    let declared_in = index
        .contract(function.contract)
        .map(|contract| contract.name.clone())
        .unwrap_or_default();

    Ok(json!({
        "contract": contract.name,
        "declared_in": declared_in,
        "function": function.name,
        "display_name": function.display_name,
        "signature": signature,
        "file": display_path(root, &function.file),
        "line": function.line,
        "visibility": visibility_name(info.visibility),
        "mutability": mutability_name(info.mutability),
        "source": source_text,
        "modifiers": modifiers,
        "state_variables": state_variables_json(&context, info, contract),
        "calls": calls_json(index, root, &context, info, &function.file),
        "taint_summary": taint_json(info)
    }))
}

fn tool_call_graph(root: &Path, args: &Value) -> Result<Value> {
    let path = resolve_path(root, arg_str(args, "path")?)?;
    let filter_name = optional_str(args, "contract");
    let workspace = Workspace::discover(&path, false, false)?;
    let index = workspace.index.as_ref();
    let filter = filter_name
        .map(|name| {
            contract_by_name(index, name)
                .map(|contract| contract.id)
                .with_context(|| format!("contract '{name}' not found"))
        })
        .transpose()?;

    let selected = index
        .indexed_functions
        .iter()
        .filter(|function| filter.map_or(true, |id| function.contract == id))
        .map(|function| function.id)
        .collect::<BTreeSet<_>>();

    let mut function_nodes = BTreeMap::<FuncId, Value>::new();
    for id in &selected {
        if let Some(node) = function_node(index, root, *id) {
            function_nodes.insert(*id, node);
        }
    }

    let mut edges = Vec::new();
    let mut edge_keys = HashSet::new();
    for edge in &index.edges {
        let from_selected = selected.contains(&edge.from);
        let to_selected = selected.contains(&edge.to);
        if filter.is_some() && !from_selected && !to_selected {
            continue;
        }
        if let Some(node) = function_node(index, root, edge.from) {
            function_nodes.entry(edge.from).or_insert(node);
        }
        if let Some(node) = function_node(index, root, edge.to) {
            function_nodes.entry(edge.to).or_insert(node);
        }
        let kind = edge_kind(edge.kind);
        let key = format!(
            "f{}->f{}:{kind}:{}",
            edge.from,
            edge.to,
            edge.method.as_deref().unwrap_or("")
        );
        if edge_keys.insert(key) {
            edges.push(json!({
                "from": format!("f{}", edge.from),
                "to": format!("f{}", edge.to),
                "kind": kind,
                "method": edge.method,
                "resolution": edge.resolution.map(resolution_name)
            }));
        }
    }

    let mut files = HashSet::new();
    for id in &selected {
        if let Some(function) = index.function(*id) {
            files.insert(function.file.clone());
        }
    }
    let mut contexts = HashMap::new();
    for file in files {
        if let Ok(context) = workspace.context_for(&file) {
            contexts.insert(file, context);
        }
    }

    // The workspace index resolves cross-contract calls eagerly but not every
    // inherited internal call. Supplement those from the semantic model.
    for id in &selected {
        let Some(function) = index.function(*id) else {
            continue;
        };
        let Some(context) = contexts.get(&function.file) else {
            continue;
        };
        let Some(info) = function_info_for(context, function) else {
            continue;
        };
        for call in &info.internal_calls {
            let Some(target_index) = call.target else {
                continue;
            };
            let Some(target) = context.function(target_index) else {
                continue;
            };
            let Some(target_indexed) = index.indexed_functions.iter().find(|candidate| {
                candidate.display_name == target.display_name
                    && candidate.param_count == target.params.len()
            }) else {
                continue;
            };
            let key = format!(
                "f{}->f{}:internal:{}",
                function.id, target_indexed.id, call.name
            );
            if !edge_keys.insert(key) {
                continue;
            }
            if let Some(node) = function_node(index, root, target_indexed.id) {
                function_nodes.entry(target_indexed.id).or_insert(node);
            }
            edges.push(json!({
                "from": format!("f{}", function.id),
                "to": format!("f{}", target_indexed.id),
                "kind": "internal",
                "method": call.name,
                "resolution": null
            }));
        }
    }

    let mut external_nodes = Vec::new();
    let mut external_index = 0usize;
    for id in &selected {
        let Some(function) = index.function(*id) else {
            continue;
        };
        if function.direct_external_calls == 0 {
            continue;
        }
        let Some(context) = contexts.get(&function.file) else {
            continue;
        };
        let Some(info) = function_info_for(context, function) else {
            continue;
        };
        for call in &info.external_calls {
            external_index += 1;
            let node_id = format!("x{external_index}");
            external_nodes.push(json!({
                "id": node_id,
                "kind": "external",
                "method": call.method,
                "target": call.target,
                "file": display_path(root, &function.file),
                "line": loc_line(context, call.loc),
                "transfers_eth": call.transfers_eth,
                "read_only": call.is_read_only_call,
                "yul": call.yul,
                "target_is_parameter": call.target_is_parameter,
                "target_is_mutable_state": call.target_is_mutable_state,
                "target_is_caller": call.target_is_caller
            }));
            edges.push(json!({
                "from": format!("f{}", function.id),
                "to": node_id,
                "kind": "external",
                "method": call.method
            }));
        }
    }

    let mut nodes = function_nodes.into_values().collect::<Vec<_>>();
    nodes.extend(external_nodes);
    Ok(json!({
        "root": workspace.root.display().to_string(),
        "filter": filter_name,
        "nodes": nodes,
        "edges": edges,
        "counts": {
            "nodes": nodes.len(),
            "edges": edges.len(),
            "external_calls": external_index
        }
    }))
}

fn tool_storage_layout(root: &Path, args: &Value) -> Result<Value> {
    let path = resolve_path(root, arg_str(args, "path")?)?;
    let contract_name = arg_str(args, "contract")?;
    let workspace = Workspace::discover(&path, false, false)?;
    let index = workspace.index.as_ref();
    let target = contract_by_name(index, contract_name).with_context(|| {
        format!(
            "contract '{contract_name}' not found; available: {}",
            available_contracts(index)
        )
    })?;

    let linearization = linearize(index, target.id);
    let storage_order = linearization.iter().rev().copied().collect::<Vec<_>>();
    let mut variables = Vec::new();
    let mut gaps = Vec::new();
    let mut storage_locations = Vec::new();

    for contract_id in &storage_order {
        let Some(contract) = index.contract(*contract_id) else {
            continue;
        };
        let context = workspace.context_for(&contract.file)?;
        if let Some(location) = erc7201_location(&context, contract) {
            storage_locations.push(json!({
                "contract": contract.name,
                "location": location
            }));
        }
        for variable in own_state_variables(&context, contract) {
            let entry = json!({
                "name": variable.name,
                "type": variable.type_name,
                "contract": contract.name,
                "inherited": *contract_id != target.id,
                "mutability": variable.mutability,
                "occupies_storage": variable.mutability == "mutable",
                "gap": variable.name == "__gap",
                "gap_size": variable.gap_size,
                "line": variable.line
            });
            if variable.name == "__gap" {
                gaps.push(entry.clone());
            }
            variables.push(entry);
        }
    }

    Ok(json!({
        "contract": target.name,
        "file": display_path(root, &target.file),
        "linearization": storage_order
            .iter()
            .filter_map(|id| index.contract(*id).map(|contract| contract.name.clone()))
            .collect::<Vec<_>>(),
        "variables": variables,
        "gaps": gaps,
        "has_gap": !gaps.is_empty(),
        "erc7201": !storage_locations.is_empty(),
        "storage_locations": storage_locations
    }))
}

fn tool_verify_poc(root: &Path, args: &Value) -> Result<Value> {
    let path = resolve_path(root, arg_str(args, "path")?)?;
    let project_root = crate::config::root_for(&path);
    let test_name = arg_str(args, "test_name")?;
    let test_code = arg_str(args, "solidity_test_code")?;
    let fork_url = optional_str(args, "fork_url");
    let outcome = poc_runner::verify_test_code(&project_root, test_name, test_code, fork_url)?;
    Ok(serde_json::to_value(outcome)?)
}

fn tool_generate_fuzz_harness(root: &Path, args: &Value) -> Result<Value> {
    let path = resolve_path(root, arg_str(args, "path")?)?;
    let out = optional_str(args, "out").unwrap_or("test/invariants");
    let harness = crate::fuzz::generate(
        &path.display().to_string(),
        optional_str(args, "contract"),
        Path::new(out),
    )?;
    Ok(json!({
        "tool": "solguard",
        "contract": harness.contract,
        "out_dir": display_path(root, &harness.out_dir),
        "handler_path": display_path(root, &harness.handler_path),
        "invariant_path": display_path(root, &harness.invariant_path),
        "functions": harness.functions,
        "state_tokens": harness.state_tokens,
        "skipped_functions": harness.skipped_functions,
        "handler_source": harness.handler_source,
        "invariant_source": harness.invariant_source,
        "next_steps": [
            "Review every generated handler and replace placeholder token/role setup.",
            "Add 2-3 protocol-specific assertions to invariant_solvency().",
            "Run forge test --match-contract Invariant and iterate on counterexamples."
        ]
    }))
}

fn tool_diff_upgrade(root: &Path, args: &Value) -> Result<Value> {
    let old = optional_str(args, "old")
        .or_else(|| optional_str(args, "from"))
        .or_else(|| optional_str(args, "old_path"))
        .context("missing `old` (or `from`) argument")?;
    let new = optional_str(args, "new")
        .or_else(|| optional_str(args, "to"))
        .or_else(|| optional_str(args, "new_path"))
        .context("missing `new` (or `to`) argument")?;
    let report = crate::upgrade::compare_specs(old, new, optional_str(args, "contract"), root)?;
    Ok(serde_json::to_value(report)?)
}

fn centurion_repo_root() -> Option<PathBuf> {
    if let Ok(value) = std::env::var("SOLGUARD_REPO_ROOT") {
        let path = PathBuf::from(value);
        if path.join("vuln_forge/api/kb_bridge.py").is_file() {
            return Some(path);
        }
    }
    if let Ok(executable) = std::env::current_exe() {
        for ancestor in executable.ancestors() {
            if ancestor.join("vuln_forge/api/kb_bridge.py").is_file() {
                return Some(ancestor.to_path_buf());
            }
        }
    }
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    if manifest.join("vuln_forge/api/kb_bridge.py").is_file() {
        return Some(manifest.to_path_buf());
    }
    None
}

fn run_kb_bridge(repo: &Path, payload: &Value) -> Result<Value> {
    let python = std::env::var("SOLGUARD_PYTHON").unwrap_or_else(|_| "python".to_owned());
    let mut child = Command::new(&python)
        .args(["-m", "vuln_forge", "kb-query", "--stdin"])
        .current_dir(repo)
        .env("PYTHONPATH", repo)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot start Python KB bridge with '{python}'"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(payload.to_string().as_bytes())
            .context("cannot write KB bridge request")?;
    }
    let output = child.wait_with_output().context("KB bridge failed")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("KB bridge exited with {}: {}", output.status, stderr.trim());
    }
    let value: Value =
        serde_json::from_slice(&output.stdout).context("KB bridge returned invalid JSON")?;
    if value.get("error").is_some() {
        bail!("KB bridge error: {}", value["error"]);
    }
    Ok(value)
}

/// Stage 23: resolve the user's living history ledger.
///
/// Priority: `SOLGUARD_HISTORY_DIR` -> `%USERPROFILE%/.solguard/history_dir.txt`
/// -> `./kb/history/lessons.jsonl` -> repository fallback.
fn history_lessons_path() -> Option<PathBuf> {
    fn as_lessons_file(path: PathBuf) -> PathBuf {
        match path.extension().and_then(|ext| ext.to_str()) {
            Some(ext) if ext.eq_ignore_ascii_case("jsonl") => path,
            _ => path.join("lessons.jsonl"),
        }
    }
    if let Ok(value) = std::env::var("SOLGUARD_HISTORY_DIR") {
        let file = as_lessons_file(PathBuf::from(value));
        if file.is_file() {
            return Some(file);
        }
    }
    for variable in ["USERPROFILE", "HOME"] {
        let Ok(home) = std::env::var(variable) else {
            continue;
        };
        let pointer = Path::new(&home).join(".solguard").join("history_dir.txt");
        let Ok(text) = std::fs::read_to_string(&pointer) else {
            continue;
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        let file = as_lessons_file(PathBuf::from(trimmed));
        if file.is_file() {
            return Some(file);
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        let file = cwd.join("kb").join("history").join("lessons.jsonl");
        if file.is_file() {
            return Some(file);
        }
    }
    if let Some(repo) = centurion_repo_root() {
        let file = repo.join("kb").join("history").join("lessons.jsonl");
        if file.is_file() {
            return Some(file);
        }
    }
    None
}

fn history_priority(outcome: &str) -> u8 {
    match outcome.to_ascii_uppercase().as_str() {
        "MISSED" => 0,
        "OVER_DOWNGRADED" => 1,
        "HIT" => 2,
        "DISMISSED" => 3,
        _ => 4,
    }
}

fn history_vertical_allowed(card: &Value, vertical: &str) -> bool {
    let needle = vertical.to_ascii_lowercase();
    let tokens: &[&str] = match needle.as_str() {
        "erc4626_lending_stablecoin" | "lending" => {
            &["lending", "erc4626", "stablecoin", "multi_irm", "irm"]
        }
        "uniswap_v4_hook" | "hook" => &["hook", "uniswap", "dex"],
        "intent_erc7683" | "intent" => &["intent", "7683", "settlement"],
        "lrt_staking_dao" | "staking" => &["staking", "lrt", "dao"],
        "perp_dex" | "perp" => &["perp", "derivative", "dex"],
        "rwa" => &["rwa", "real world", "tokenized"],
        "bridge" => &["bridge", "crosschain"],
        "weird" => &["erc20", "weird", "token"],
        "edge" => &["erc20", "edge", "token"],
        _ => &[],
    };
    let Some(types) = card.get("protocol_types").and_then(Value::as_array) else {
        return false;
    };
    let values = types
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>();
    if tokens.is_empty() {
        values
            .iter()
            .any(|value| value.contains(&needle) || needle.contains(value.as_str()))
    } else {
        values
            .iter()
            .any(|value| tokens.iter().any(|token| value.contains(token)))
    }
}

fn history_haystack(card: &Value) -> String {
    let mut parts = Vec::new();
    for key in [
        "id",
        "contest",
        "platform",
        "outcome",
        "final_severity",
        "mechanic",
        "why_failed",
        "check_rule",
    ] {
        if let Some(text) = card.get(key).and_then(Value::as_str) {
            parts.push(text.to_owned());
        }
    }
    for key in ["protocol_types", "code_signals"] {
        if let Some(items) = card.get(key).and_then(Value::as_array) {
            parts.extend(items.iter().filter_map(Value::as_str).map(str::to_owned));
        }
    }
    parts.join(" ").to_ascii_lowercase()
}

fn history_match_score(card: &Value, terms: &[String]) -> usize {
    let haystack = history_haystack(card);
    terms
        .iter()
        .filter_map(|term| {
            let hits = haystack.matches(term.as_str()).count();
            if hits == 0 {
                None
            } else {
                Some(hits.min(4) * if term.len() >= 4 { 2 } else { 1 })
            }
        })
        .sum()
}

fn history_cards_from_content(
    content: &str,
    query: &str,
    vertical: Option<&str>,
    top_k: usize,
    source: &str,
) -> Vec<Value> {
    let terms = query
        .split_whitespace()
        .map(|term| term.to_ascii_lowercase())
        .filter(|term| !term.is_empty())
        .collect::<Vec<_>>();
    let mut scored = Vec::new();
    for line in content.lines().filter(|line| !line.trim().is_empty()) {
        let Ok(card) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(vertical) = vertical {
            if !history_vertical_allowed(&card, vertical) {
                continue;
            }
        }
        let score = if terms.is_empty() {
            1
        } else {
            history_match_score(&card, &terms)
        };
        if !terms.is_empty() && score == 0 {
            continue;
        }
        let outcome = card
            .get("outcome")
            .and_then(Value::as_str)
            .unwrap_or("UNKNOWN")
            .to_ascii_uppercase();
        let tag = format!("[HISTORY:{outcome}]");
        let id = card.get("id").and_then(Value::as_str).unwrap_or("");
        let contest = card.get("contest").and_then(Value::as_str).unwrap_or("");
        let title = format!("{tag} {contest} — {id}");
        let vertical = card
            .get("protocol_types")
            .and_then(Value::as_array)
            .and_then(|items| items.first())
            .and_then(Value::as_str)
            .unwrap_or("");
        let payload = json!({
            "id": id,
            "title": title,
            "tag": tag,
            "category": format!("History / {outcome}"),
            "vertical": vertical,
            "severity": card.get("final_severity").cloned().unwrap_or(Value::Null),
            "summary": card.get("mechanic").cloned().unwrap_or(Value::Null),
            "root_cause": card.get("why_failed").cloned().unwrap_or(Value::Null),
            "antipattern": Value::Null,
            "detection": card.get("check_rule").cloned().unwrap_or(Value::Null),
            "mapping": {
                "immunefi": Value::Null,
                "c4": Value::Null,
                "sherlock": Value::Null
            },
            "code_signals": card.get("code_signals").cloned().unwrap_or(json!([])),
            "history_outcome": outcome,
            "source": "history",
            "score": score,
            "path": source
        });
        scored.push((history_priority(&outcome), score, id.to_owned(), payload));
    }
    scored.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| right.1.cmp(&left.1))
            .then_with(|| left.2.cmp(&right.2))
    });
    scored
        .into_iter()
        .take(top_k.max(1))
        .map(|(_, _, _, card)| card)
        .collect()
}

fn merge_history_cards(value: &mut Value, query: &str, vertical: Option<&str>, top_k: usize) {
    let Some(path) = history_lessons_path() else {
        value["history"] = json!({ "available": false, "count": 0 });
        return;
    };
    let Ok(content) = std::fs::read_to_string(&path) else {
        value["history"] = json!({ "available": false, "count": 0 });
        return;
    };
    let source = path.display().to_string();
    let history = history_cards_from_content(&content, query, vertical, top_k, &source);
    let history_count = history.len();
    let builtin = value
        .get("cards")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut merged = history;
    merged.extend(builtin);
    merged.truncate(top_k.max(history_count));
    let count = merged.len();
    value["cards"] = Value::Array(merged);
    value["count"] = json!(count);
    value["history"] = json!({
        "available": true,
        "path": source,
        "count": history_count
    });
}

fn vertical_category(value: &str) -> Option<&'static str> {
    match value.to_ascii_lowercase().as_str() {
        "uniswap_v4_hook" | "hook" => Some("Spot DEX"),
        "intent_erc7683" | "intent" => Some("Intent"),
        "erc4626_lending_stablecoin" | "lending" => Some("Lending"),
        "rwa" => Some("RWA"),
        "perp_dex" | "perp" => Some("Perp DEX"),
        "lrt_staking_dao" | "staking" => Some("Staking"),
        "bridge" => Some("Bridge"),
        "weird" => Some("Weird ERC-20"),
        "edge" => Some("ERC-20 Edge"),
        "hybrid" => Some("Hybrid"),
        _ => None,
    }
}

fn fallback_query_kb(
    repo: &Path,
    query: &str,
    vertical: Option<&str>,
    top_k: usize,
    triage: Option<&Value>,
) -> Result<Value> {
    if triage.is_some() {
        bail!("triage requires the Python Centurion bridge");
    }
    let cards_path = repo.join("vuln_db/raw/kb_2026/cards.jsonl");
    let content = std::fs::read_to_string(&cards_path)
        .with_context(|| format!("cannot read '{}'", cards_path.display()))?;
    let terms = query
        .split_whitespace()
        .map(|term| term.to_ascii_lowercase())
        .filter(|term| !term.is_empty())
        .collect::<Vec<_>>();
    let mut cards = Vec::new();
    for line in content.lines().filter(|line| !line.trim().is_empty()) {
        let card: Value = serde_json::from_str(line)?;
        if let Some(vertical) = vertical {
            let category = card.get("category").and_then(Value::as_str).unwrap_or("");
            if let Some(prefix) = vertical_category(vertical) {
                if !category.starts_with(prefix) {
                    continue;
                }
            } else if !category
                .to_ascii_lowercase()
                .contains(&vertical.to_ascii_lowercase())
            {
                continue;
            }
        }
        let haystack = format!(
            "{} {} {} {} {} {}",
            card.get("title").and_then(Value::as_str).unwrap_or(""),
            card.get("summary").and_then(Value::as_str).unwrap_or(""),
            card.get("root_cause").and_then(Value::as_str).unwrap_or(""),
            card.get("detection").and_then(Value::as_str).unwrap_or(""),
            card.get("category").and_then(Value::as_str).unwrap_or(""),
            card.get("tags").map(Value::to_string).unwrap_or_default(),
        )
        .to_ascii_lowercase();
        let score = terms
            .iter()
            .map(|term| haystack.matches(term).count())
            .sum::<usize>();
        if query.is_empty() || score > 0 {
            cards.push((score, card));
        }
    }
    cards.sort_by_key(|left| std::cmp::Reverse(left.0));
    let selected = cards
        .into_iter()
        .take(top_k)
        .map(|(score, card)| {
            json!({
                "id": card.get("id"),
                "title": card.get("title"),
                "category": card.get("category"),
                "vertical": card.get("vertical"),
                "severity": card.get("severity"),
                "summary": card.get("summary"),
                "root_cause": card.get("root_cause"),
                "antipattern": card.get("antipattern"),
                "detection": card.get("detection"),
                "mapping": {
                    "immunefi": card.get("immunefi"),
                    "c4": card.get("c4"),
                    "sherlock": card.get("sherlock")
                },
                "score": score,
                "path": format!("vuln_db/raw/kb_2026/{}", card.get("file").and_then(Value::as_str).unwrap_or(""))
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "query": query,
        "vertical": vertical,
        "count": selected.len(),
        "cards": selected,
        "bridge": "rust-fallback"
    }))
}

fn tool_query_kb(args: &Value) -> Result<Value> {
    let query = optional_str(args, "query").unwrap_or("");
    let vertical = optional_str(args, "vertical");
    if query.trim().is_empty() && vertical.is_none() {
        bail!("provide `query` and/or `vertical`");
    }
    let top_k = args
        .get("top_k")
        .and_then(Value::as_u64)
        .unwrap_or(5)
        .clamp(1, 50) as usize;
    let triage = args.get("triage").cloned();
    let semantic = args
        .get("semantic")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let payload = json!({
        "query": query,
        "vertical": vertical,
        "top_k": top_k,
        "semantic": semantic,
        "triage": triage.clone()
    });
    if let Some(repo) = centurion_repo_root() {
        match run_kb_bridge(&repo, &payload) {
            Ok(mut value) => {
                merge_history_cards(&mut value, query, vertical, top_k);
                return Ok(value);
            }
            Err(error) => {
                if triage.is_some() {
                    return Err(error);
                }
                let mut fallback = fallback_query_kb(&repo, query, vertical, top_k, None)?;
                fallback["bridge_error"] = Value::String(format!("{error:#}"));
                merge_history_cards(&mut fallback, query, vertical, top_k);
                return Ok(fallback);
            }
        }
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut fallback = fallback_query_kb(&manifest, query, vertical, top_k, triage.as_ref())?;
    merge_history_cards(&mut fallback, query, vertical, top_k);
    Ok(fallback)
}

fn contract_by_name<'a>(index: &'a WorkspaceIndex, name: &str) -> Option<&'a IndexedContract> {
    index
        .indexed_contracts
        .iter()
        .find(|contract| contract.name == name)
        .or_else(|| {
            index
                .indexed_contracts
                .iter()
                .find(|contract| contract.name.eq_ignore_ascii_case(name))
        })
}

fn available_contracts(index: &WorkspaceIndex) -> String {
    let names = index
        .indexed_contracts
        .iter()
        .map(|contract| contract.name.as_str())
        .take(20)
        .collect::<Vec<_>>();
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
}

fn linearize(index: &WorkspaceIndex, contract: ContractId) -> Vec<ContractId> {
    fn visit(
        index: &WorkspaceIndex,
        contract: ContractId,
        memo: &mut HashMap<ContractId, Vec<ContractId>>,
        visiting: &mut HashSet<ContractId>,
    ) -> Vec<ContractId> {
        if let Some(cached) = memo.get(&contract) {
            return cached.clone();
        }
        if !visiting.insert(contract) {
            return vec![contract];
        }
        let Some(declaration) = index.contract(contract) else {
            visiting.remove(&contract);
            return vec![contract];
        };
        // Solidity orders bases from most base-like to most derived; C3 merge
        // consumes them in reverse so the result is most-derived first.
        let mut bases = declaration
            .bases
            .iter()
            .filter_map(|name| contract_by_name(index, name).map(|base| base.id))
            .collect::<Vec<_>>();
        bases.reverse();
        let mut sequences = bases
            .iter()
            .map(|base| visit(index, *base, memo, visiting))
            .collect::<Vec<_>>();
        sequences.push(bases);
        let mut result = vec![contract];
        loop {
            let candidate = sequences.iter().find_map(|sequence| {
                let head = *sequence.first()?;
                let in_tail = sequences
                    .iter()
                    .any(|other| other.iter().skip(1).any(|item| *item == head));
                (!in_tail).then_some(head)
            });
            let Some(candidate) = candidate else {
                break;
            };
            result.push(candidate);
            for sequence in &mut sequences {
                sequence.retain(|item| *item != candidate);
            }
        }
        for sequence in sequences {
            for item in sequence {
                if !result.contains(&item) {
                    result.push(item);
                }
            }
        }
        visiting.remove(&contract);
        memo.insert(contract, result.clone());
        result
    }

    let mut memo = HashMap::new();
    let mut visiting = HashSet::new();
    visit(index, contract, &mut memo, &mut visiting)
}

fn find_function<'a>(
    index: &'a WorkspaceIndex,
    contract: ContractId,
    name: &str,
) -> Option<&'a IndexedFunction> {
    for contract_id in linearize(index, contract) {
        let Some(declaration) = index.contract(contract_id) else {
            continue;
        };
        for function_id in &declaration.functions {
            let Some(function) = index.function(*function_id) else {
                continue;
            };
            if function.name == name || function.display_name == name {
                return Some(function);
            }
        }
    }
    None
}

fn find_modifier<'a>(
    index: &'a WorkspaceIndex,
    contract: ContractId,
    name: &str,
) -> Option<&'a IndexedFunction> {
    for contract_id in linearize(index, contract) {
        let Some(declaration) = index.contract(contract_id) else {
            continue;
        };
        for function_id in &declaration.functions {
            let Some(function) = index.function(*function_id) else {
                continue;
            };
            if function.definition.ty == FunctionTy::Modifier
                && (function.name == name || function.display_name == name)
            {
                return Some(function);
            }
        }
    }
    None
}

fn function_info_for<'a>(
    context: &'a AnalysisContext,
    indexed: &IndexedFunction,
) -> Option<&'a FunctionInfo> {
    let start = source::loc_span(indexed.loc)?.0;
    context
        .functions
        .iter()
        .find(|function| {
            !function.inherited
                && source::loc_span(function.loc).map(|(start, _)| start) == Some(start)
        })
        .or_else(|| {
            context.functions.iter().find(|function| {
                function.name == indexed.name && function.params.len() == indexed.param_count
            })
        })
}

fn modifier_json(
    workspace: &Workspace,
    index: &WorkspaceIndex,
    contract: ContractId,
    root: &Path,
    name: &str,
) -> Result<Value> {
    let Some(modifier) = find_modifier(index, contract, name) else {
        return Ok(json!({ "name": name, "resolved": false }));
    };
    let context = workspace.context_for(&modifier.file)?;
    Ok(json!({
        "name": name,
        "resolved": true,
        "contract": index.contract(modifier.contract).map(|contract| contract.name.clone()),
        "file": display_path(root, &modifier.file),
        "line": modifier.line,
        "source": span_text(&context, modifier.loc).unwrap_or_default()
    }))
}

fn state_variables_json(
    context: &AnalysisContext,
    info: &FunctionInfo,
    contract: &IndexedContract,
) -> Value {
    let types = contract
        .state_variables
        .iter()
        .map(|(name, ty)| (name.as_str(), ty.as_str()))
        .collect::<HashMap<_, _>>();

    let mut reads = Vec::new();
    let mut seen_reads = HashSet::new();
    for access in &info.state_reads {
        if seen_reads.insert(access.name.clone()) {
            reads.push(json!({
                "name": access.name,
                "type": types.get(access.name.as_str()).copied(),
                "line": loc_line(context, access.loc),
                "column": loc_column(context, access.loc)
            }));
        }
    }
    for name in &info.reads_state {
        if seen_reads.insert(name.clone()) {
            reads.push(json!({
                "name": name,
                "type": types.get(name.as_str()).copied(),
                "line": null,
                "column": null
            }));
        }
    }

    let direct = info
        .state_writes
        .iter()
        .map(|access| access.name.clone())
        .collect::<HashSet<_>>();
    let mut writes = Vec::new();
    let mut seen_writes = HashSet::new();
    for access in &info.state_writes {
        if seen_writes.insert(access.name.clone()) {
            writes.push(json!({
                "name": access.name,
                "type": types.get(access.name.as_str()).copied(),
                "line": loc_line(context, access.loc),
                "column": loc_column(context, access.loc),
                "transitive": false
            }));
        }
    }
    for name in &info.transitive_writes {
        if seen_writes.insert(name.clone()) {
            let site = info
                .transitive_write_sites
                .iter()
                .find(|access| &access.name == name);
            writes.push(json!({
                "name": name,
                "type": types.get(name.as_str()).copied(),
                "line": site.and_then(|access| loc_line(context, access.loc)),
                "column": site.and_then(|access| loc_column(context, access.loc)),
                "transitive": !direct.contains(name)
            }));
        }
    }

    let mut yul = Vec::new();
    let mut seen_yul = HashSet::new();
    let groups = [
        ("sstore", &info.yul_sstore_locs, false),
        ("tstore", &info.yul_tstore_locs, false),
        ("tload", &info.yul_tload_locs, false),
        ("sstore", &info.transitive_yul_sstore_locs, true),
        ("tstore", &info.transitive_yul_tstore_locs, true),
    ];
    for (kind, locations, transitive) in groups {
        for loc in locations {
            let line = loc_line(context, *loc);
            let key = format!("{kind}:{line:?}:{transitive}");
            if seen_yul.insert(key) {
                yul.push(json!({
                    "kind": kind,
                    "line": line,
                    "column": loc_column(context, *loc),
                    "transitive": transitive
                }));
            }
        }
    }

    json!({ "reads": reads, "writes": writes, "yul": yul })
}

fn calls_json(
    index: &WorkspaceIndex,
    root: &Path,
    context: &AnalysisContext,
    info: &FunctionInfo,
    file: &Path,
) -> Value {
    let internal = info
        .internal_calls
        .iter()
        .map(|call| {
            json!({
                "name": call.name,
                "target": call.target.and_then(|index| context.function(index))
                    .map(|function| function.display_name.clone()),
                "arg_count": call.arg_count,
                "line": loc_line(context, call.loc),
                "column": loc_column(context, call.loc)
            })
        })
        .collect::<Vec<_>>();

    let cross_contract = index
        .edges_for(file, info.loc)
        .iter()
        .map(|call| {
            json!({
                "method": call.method,
                "target_contract": call.target_contract,
                "target_function": call.target_function,
                "target_file": display_path(root, &call.target_file),
                "target_line": call.target_line,
                "line": loc_line(context, call.loc),
                "resolution": resolution_name(call.resolution)
            })
        })
        .collect::<Vec<_>>();

    let external = info
        .external_calls
        .iter()
        .map(|call| {
            json!({
                "method": call.method,
                "kind": external_kind_name(call.kind),
                "target": call.target,
                "line": loc_line(context, call.loc),
                "column": loc_column(context, call.loc),
                "transfers_eth": call.transfers_eth,
                "read_only": call.is_read_only_call,
                "yul": call.yul,
                "target_is_parameter": call.target_is_parameter,
                "target_is_mutable_state": call.target_is_mutable_state,
                "target_is_caller": call.target_is_caller
            })
        })
        .collect::<Vec<_>>();

    json!({
        "internal": internal,
        "cross_contract": cross_contract,
        "external": external
    })
}

fn taint_json(info: &FunctionInfo) -> Value {
    let summary = &info.taint_summary;
    let params = info
        .params
        .iter()
        .enumerate()
        .map(|(index, parameter)| {
            json!({
                "index": index,
                "name": parameter.name.clone().unwrap_or_else(|| format!("arg{index}")),
                "type": parameter.type_name,
                "to_return": summary.param_to_return.contains(&index),
                "to_sink": summary.param_to_sink.contains(&index),
                "to_transfer_from": summary.param_to_transfer_from.contains(&index),
                "to_arbitrary_call": summary.param_to_arbitrary_call.contains(&index)
            })
        })
        .collect::<Vec<_>>();
    json!({
        "params": params,
        "sink_mask": taint_mask_names(summary.sink_mask),
        "return_mask": taint_mask_names(summary.return_mask),
        "transfer_from_mask": taint_mask_names(summary.transfer_from_mask),
        "arbitrary_call_mask": taint_mask_names(summary.arbitrary_call_mask)
    })
}

fn taint_mask_names(mask: u8) -> Vec<&'static str> {
    let mut names = Vec::new();
    if mask & TAINT_CALLDATA != 0 {
        names.push("calldata");
    }
    if mask & TAINT_SENDER != 0 {
        names.push("sender");
    }
    if mask & TAINT_VALUE != 0 {
        names.push("value");
    }
    if mask & TAINT_UNTRUSTED_RET != 0 {
        names.push("untrusted_return");
    }
    names
}

fn function_node(index: &WorkspaceIndex, root: &Path, id: FuncId) -> Option<Value> {
    let function = index.function(id)?;
    Some(json!({
        "id": format!("f{id}"),
        "kind": "function",
        "contract": index.contract(function.contract).map(|contract| contract.name.clone()),
        "name": function.name,
        "display_name": function.display_name,
        "file": display_path(root, &function.file),
        "line": function.line,
        "exposed": function.exposed,
        "direct_writes": function.direct_writes,
        "external_calls": function.direct_external_calls
    }))
}

fn edge_kind(kind: GraphEdgeKind) -> &'static str {
    match kind {
        GraphEdgeKind::Internal => "internal",
        GraphEdgeKind::CrossContract => "cross_contract",
        GraphEdgeKind::External => "external",
    }
}

fn resolution_name(resolution: CrossContractResolution) -> &'static str {
    match resolution {
        CrossContractResolution::DirectType => "direct_type",
        CrossContractResolution::UniqueImplementor => "unique_implementor",
        CrossContractResolution::Factory => "factory",
    }
}

fn external_kind_name(kind: ExternalCallKind) -> &'static str {
    match kind {
        ExternalCallKind::LowLevel => "low_level",
        ExternalCallKind::DelegateCall => "delegatecall",
        ExternalCallKind::StaticCall => "staticcall",
        ExternalCallKind::Send => "send",
        ExternalCallKind::Transfer => "transfer",
        ExternalCallKind::ContractCall => "contract_call",
    }
}

fn visibility_name(visibility: FunctionVisibility) -> &'static str {
    match visibility {
        FunctionVisibility::Public => "public",
        FunctionVisibility::External => "external",
        FunctionVisibility::Internal => "internal",
        FunctionVisibility::Private => "private",
    }
}

fn mutability_name(mutability: StateMutability) -> &'static str {
    match mutability {
        StateMutability::Pure => "pure",
        StateMutability::View => "view",
        StateMutability::Payable => "payable",
        StateMutability::NonPayable => "nonpayable",
    }
}

fn display_path(root: &Path, file: &Path) -> String {
    file.strip_prefix(root)
        .unwrap_or(file)
        .to_string_lossy()
        .replace('\\', "/")
}

fn span_text(context: &AnalysisContext, loc: Loc) -> Option<String> {
    let (start, end) = source::loc_span(loc)?;
    context.source.get(start..end).map(str::to_owned)
}

fn loc_line(context: &AnalysisContext, loc: Loc) -> Option<usize> {
    source::loc_span(loc).map(|(start, _)| source::line_column(&context.source, start).0)
}

fn loc_column(context: &AnalysisContext, loc: Loc) -> Option<usize> {
    source::loc_span(loc).map(|(start, _)| source::line_column(&context.source, start).1)
}

struct OwnStateVar {
    name: String,
    type_name: String,
    mutability: &'static str,
    line: usize,
    gap_size: Option<u64>,
}

fn own_state_variables(context: &AnalysisContext, contract: &IndexedContract) -> Vec<OwnStateVar> {
    let target_start = source::loc_span(contract.loc).map(|(start, _)| start);
    let declaration = context.source_unit.0.iter().find_map(|part| {
        let SourceUnitPart::ContractDefinition(declaration) = part else {
            return None;
        };
        if declaration.name.as_ref().map(|name| name.name.as_str()) != Some(contract.name.as_str())
        {
            return None;
        }
        if target_start.is_some()
            && source::loc_span(declaration.loc).map(|(start, _)| start) != target_start
        {
            return None;
        }
        Some(declaration)
    });
    let Some(declaration) = declaration else {
        return Vec::new();
    };

    let mut variables = Vec::new();
    for part in &declaration.parts {
        let ContractPart::VariableDefinition(variable) = part else {
            continue;
        };
        let Some(name) = variable.name.as_ref().map(|name| name.name.clone()) else {
            continue;
        };
        let constant = variable
            .attrs
            .iter()
            .any(|attribute| matches!(attribute, VariableAttribute::Constant(_)));
        let immutable = variable
            .attrs
            .iter()
            .any(|attribute| matches!(attribute, VariableAttribute::Immutable(_)));
        let mutability = if constant {
            "constant"
        } else if immutable {
            "immutable"
        } else {
            "mutable"
        };
        let line = source::loc_span(variable.loc)
            .map(|(start, _)| source::line_column(&context.source, start).0)
            .unwrap_or(0);
        let gap_size = if name == "__gap" {
            array_size(&variable.ty)
        } else {
            None
        };
        variables.push(OwnStateVar {
            name,
            type_name: render_storage_type(context, &variable.ty),
            mutability,
            line,
            gap_size,
        });
    }
    variables
}

fn render_storage_type(context: &AnalysisContext, expression: &Expression) -> String {
    match expression {
        Expression::ArraySubscript(_, base, Some(size)) => {
            let size = source::loc_span(size.loc())
                .and_then(|(start, end)| context.source.get(start..end))
                .map(str::trim)
                .unwrap_or("?");
            format!("{}[{size}]", render_storage_type(context, base))
        }
        Expression::ArraySubscript(_, base, None) => {
            format!("{}[]", render_storage_type(context, base))
        }
        _ => crate::sema::render_type(expression),
    }
}

fn array_size(expression: &Expression) -> Option<u64> {
    let Expression::ArraySubscript(_, _, Some(size)) = expression else {
        return None;
    };
    let Expression::NumberLiteral(_, value, _, _) = size.as_ref() else {
        return None;
    };
    value.replace('_', "").parse().ok()
}

fn erc7201_location(context: &AnalysisContext, contract: &IndexedContract) -> Option<String> {
    let (start, end) = source::loc_span(contract.loc)?;
    let text = context.source.get(start..end)?;
    let marker = "@custom:storage-location";
    let index = text.find(marker)?;
    let after = text[index + marker.len()..].trim_start();
    let after = after.strip_prefix("erc7201:").unwrap_or(after).trim_start();
    let location = after
        .split(|character: char| character.is_whitespace() || character == '*' || character == '/')
        .next()?
        .trim();
    (!location.is_empty()).then(|| location.to_owned())
}

const AUDIT_WORKSPACE_PROMPT: &str = r#"Audit the Solidity workspace at `{path}` with the SolGuard MCP server.

1. Call `solguard_scan` with `path` `{path}` and `profile` `{profile}`.
2. For every High/Critical finding, call `solguard_inspect_function` with the reported contract and function. Do not read whole files, `lib/`, `node_modules/`, or generated artifacts.
3. Use `solguard_call_graph` to trace Router/Vault/Hook attack chains and `solguard_storage_layout` for proxy/upgrade and invariant assumptions.
4. For Uniswap v4 hooks, intents, ERC-4626/lending, RWA, perps, staking or weird ERC-20, call `solguard_query_kb` with the relevant `vertical` and the economic `triage` payload; use the returned cards and verdict before reporting.
5. For each suspected High/Critical, generate a minimal Foundry test and call `solguard_verify_poc`; inspect `compiler_error` and `stdout_trace`.
6. For stateful contracts, call `solguard_generate_fuzz_harness`, then replace the TODO placeholders with 2-3 protocol-specific solvency formulas.
7. Triage false positives: only report a finding when the code path is reachable or a PoC passed. Include rule id, `file:line`, attack path, and PoC status.
8. Use code with caution: findings and PoCs are hypotheses, not a substitute for a manual audit."#;

const PROVE_FINDING_PROMPT: &str = r#"Prove the Solidity finding in `{contract}.{function}`.

1. Call `solguard_inspect_function` for `{contract}` / `{function}`; capture the exact source, inherited modifiers, state reads/writes, calls, and taint summary.
2. Call `solguard_call_graph` to find the attacker-controlled entry point and any cross-contract path.
3. Write a minimal Foundry test with a concrete exploit assertion (no `--ffi`, no network).
4. Call `solguard_verify_poc` with the project root, a unique test name, and the Solidity test code.
5. If compilation fails, fix only compiler/import/type errors from `compiler_error`, then retry exactly once. If the test still fails, report `stdout_trace`; never claim success.
6. Report `passed`, `gas_used`, the assertion, and the affected invariant. Use code with caution."#;

const REVIEW_PR_PROMPT: &str = r#"Review only the code changed in this branch relative to `{base}` under `{path}`.

1. Call `solguard_scan` with `path` `{path}`, `profile` `default`, and `git_diff` `{base}`.
2. For every changed High/Critical finding, call `solguard_inspect_function` and check the changed lines and their callers.
3. Use `solguard_call_graph` for cross-contract effects and `solguard_storage_layout` for proxy/storage/invariant changes.
4. For proxy, implementation or storage-layout edits, call `solguard_diff_upgrade` with `{base}:<path>` and `HEAD:<path>`; treat STORAGE_COLLISION, GAP_MISMATCH and AUTH_REMOVED as blocking.
5. Verify each suspected issue with `solguard_verify_poc`; do not report pre-existing findings outside the diff.
6. Report only changed-code findings with rule id, `file:line`, invariant affected, and PoC result. Use code with caution."#;

const RULES_CATALOG: &str = r#"# SolGuard rule catalog

All 28 rules with severity and a safe fix pattern. Use `solguard_inspect_function` to confirm the code path before applying a fix.

## SOL-104 — unchecked-low-level-call (High)
**Fix:** capture `(bool ok, bytes memory data)` and check `ok` and the expected return data.

## SOL-105 — unprotected-selfdestruct-or-delegatecall (Critical)
**Fix:** require an owner/admin or an explicit allowlisted target before `selfdestruct`/`delegatecall`.

## SOL-107 — reentrancy-state-change (Critical)
**Fix:** follow checks-effects-interactions or add `nonReentrant`; update accounting before external calls.

## SOL-115 — tx-origin-authorization (Critical)
**Fix:** authorize with `msg.sender`, not `tx.origin`.

## SOL-120 — msg-value-in-loop (High)
**Fix:** move `msg.value` accounting outside the loop or track a per-iteration amount explicitly.

## SOL-121 — divide-before-multiply (Medium)
**Fix:** multiply first, then divide, or use a wide `mulDiv` helper.

## SOL-122 — unchecked-erc20-return (High)
**Fix:** use SafeERC20 or wrap `transfer`/`transferFrom`/`send` in `require`.

## SOL-123 — weak-randomness (Medium)
**Fix:** use a commit-reveal scheme or a verifiable randomness beacon; never block data alone.

## SOL-124 — donation-attack-balance (High)
**Fix:** do not gate logic on exact `address(this).balance`/`balanceOf(address(this))`; use internal accounting.

## SOL-125 — unsafe-ecrecover-or-replay (High)
**Fix:** reject `address(0)`, bind signatures to chain id and a nonce, and check the recovered signer.

## SOL-126 — unprotected-initializer (Critical)
**Fix:** add `initializer`/`reinitializer` or a one-time boolean guard to every exposed initializer.

## SOL-127 — missing-slippage-protection (High)
**Fix:** require a non-zero `amountOutMin`/`minShares`/`minOut` and pass it to the swap/deposit.

## SOL-128 — stale-oracle-price (High)
**Fix:** check `updatedAt` freshness, positive `answer`, and `answeredInRound`/`roundId`.

## SOL-129 — arbitrary-from-erc20 (Critical)
**Fix:** use `msg.sender` as `from`, or require `from == msg.sender`/an explicit allowance.

## SOL-130 — storage-collision-upgradeable (Critical)
**Fix:** add a final `uint256[N] private __gap`, preserve gap order, and protect `_authorizeUpgrade`.

## SOL-131 — transient-storage-not-cleared (High)
**Fix:** clear every `tstore` slot at the end of the transaction/multicall path.

## SOL-132 — erc4626-inflation-or-rounding (High)
**Fix:** use virtual shares/assets (`+1` or `10 ** _decimalsOffset()`), round shares up on withdraw/mint, and assets down on deposit/redeem.

## SOL-133 — unprotected-callback-or-hook (Critical)
**Fix:** authenticate the callback with `msg.sender`, a trusted factory/pool check, or a signed validator.

## SOL-134 — eip7702-broken-eoa-assumption (High)
**Fix:** do not treat `msg.sender == tx.origin` or `code.length == 0` as proof of an EOA; verify signatures explicitly.

## SOL-135 — unsafe-permit-or-infinite-deadline (Medium)
**Fix:** wrap `permit` in `try/catch` and bound deadlines to a short, explicit window.

## SOL-136 — arbitrary-external-call-target (Critical)
**Fix:** allowlist targets/selectors or require owner authorization; never forward calldata to an arbitrary address.

## SOL-137 — cross-contract-reentrancy (Critical)
**Fix:** share a reentrancy lock across the whole path and write caller state before the callee interaction.

## SOL-138 — read-only-reentrancy (Critical)
**Fix:** protect price/share views with the same lock or snapshot accounting before the external call; consumers must not price during a callback.

## SOL-139 — delegate-storage-collision-or-uninitialized-impl (Critical)
**Fix:** call `_disableInitializers()` in implementation constructors and use ERC-1967/ERC-7201 namespaced storage.

## SOL-140 — fee-on-transfer-balance-assumption (High)
**Fix:** measure `balanceAfter - balanceBefore` and credit only the received delta, or use a known immutable token.

## SOL-141 — wrong-rounding-direction (High)
**Fix:** round assets/shares paid to the user down; round required inputs/burned shares up with `mulDivUp`/ceil.

## SOL-142 — asymmetric-scaling-or-decimal-truncation (High)
**Fix:** reject zero after decimal down-scaling and round exact-output required inputs up.

## SOL-143 — unchecked-zero-truncation-in-fee-or-index (Medium)
**Fix:** enforce `minAmount`/`fee > 0` and guard accumulator increments before advancing timestamps.

"#;

#[cfg(test)]
mod tests {
    use super::{history_cards_from_content, linearize, taint_mask_names};
    use crate::sema::{ContractKind, IndexedContract, WorkspaceIndex};
    use crate::taint::{TAINT_CALLDATA, TAINT_VALUE};
    use solang_parser::pt::Loc;
    use std::path::PathBuf;

    fn contract(id: usize, name: &str, bases: &[&str]) -> IndexedContract {
        IndexedContract {
            id,
            name: name.to_owned(),
            file: PathBuf::new(),
            kind: ContractKind::Contract,
            loc: Loc::default(),
            bases: bases.iter().map(|base| (*base).to_owned()).collect(),
            ancestors: Vec::new(),
            functions: Vec::new(),
            state_variables: Vec::new(),
            first_mutable_state: None,
        }
    }

    #[test]
    fn c3_linearization_is_most_derived_first() {
        let mut index = WorkspaceIndex::default();
        index.indexed_contracts = vec![
            contract(0, "A", &[]),
            contract(1, "B", &[]),
            contract(2, "C", &["A", "B"]),
        ];
        assert_eq!(linearize(&index, 2), vec![2, 1, 0]);
    }

    #[test]
    fn decodes_taint_masks() {
        assert_eq!(
            taint_mask_names(TAINT_CALLDATA | TAINT_VALUE),
            vec!["calldata", "value"]
        );
        assert!(taint_mask_names(0).is_empty());
    }

    #[test]
    fn rules_catalog_contains_all_28_rules() {
        assert_eq!(super::RULES_CATALOG.matches("## SOL-").count(), 28);
        assert!(super::RULES_CATALOG.contains("## SOL-104"));
        assert!(super::RULES_CATALOG.contains("## SOL-143"));
    }

    #[test]
    fn history_cards_are_tagged_and_ranked_before_generic_cards() {
        let content = [
            r#"{"id":"hit-1","contest":"Onlend","protocol_types":["lending"],"outcome":"HIT","final_severity":"High","code_signals":["syncAccount"],"mechanic":"m","why_failed":"w","check_rule":"r"}"#,
            r#"{"id":"irm-1","contest":"Onlend","protocol_types":["lending","multi_irm"],"outcome":"OVER_DOWNGRADED","final_severity":"High","code_signals":["syncAccount","IRM"],"mechanic":"loop","why_failed":"single-step","check_rule":"ping-pong syncAccount"}"#,
        ]
        .join("\n");
        let cards = history_cards_from_content(&content, "syncAccount IRM", None, 5, "test");
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[0]["history_outcome"], "OVER_DOWNGRADED");
        assert_eq!(cards[0]["tag"], "[HISTORY:OVER_DOWNGRADED]");
        assert!(cards[0]["title"]
            .as_str()
            .unwrap()
            .contains("[HISTORY:OVER_DOWNGRADED]"));
        assert_eq!(cards[1]["tag"], "[HISTORY:HIT]");
    }

    #[test]
    fn history_cards_respect_vertical_filter() {
        let content = [
            r#"{"id":"lend-1","contest":"Onlend","protocol_types":["lending"],"outcome":"HIT","final_severity":"High","code_signals":["syncAccount"]}"#,
            r#"{"id":"hook-1","contest":"Hook","protocol_types":["uniswap_v4_hook"],"outcome":"HIT","final_severity":"High","code_signals":["syncAccount"]}"#,
        ]
        .join("\n");
        let cards = history_cards_from_content(
            &content,
            "syncAccount",
            Some("erc4626_lending_stablecoin"),
            5,
            "test",
        );
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0]["id"], "lend-1");
    }
}
