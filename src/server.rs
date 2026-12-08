//! Local SolGuard Studio HTTP server (100% Rust, embedded UI).

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

use crate::ai::{self, AiOptions};
use crate::detector::{Finding, Severity};
use crate::engine::{self, ScanConfig, ScanOutput};
use crate::onchain;
use crate::poc_runner::{self, PocVerifyOptions};
use crate::reporter::{self, ScannedFile};
use crate::source;

const INDEX_HTML: &str = include_str!("ui/index.html");
const STYLES_CSS: &str = include_str!("ui/styles.css");
const APP_JS: &str = include_str!("ui/app.js");
const MAX_BODY: u64 = 8 * 1024 * 1024;

pub fn run(port: u16) -> Result<()> {
    let server = Server::http(("127.0.0.1", port))
        .map_err(|error| anyhow::anyhow!("cannot bind 127.0.0.1:{port}: {error}"))?;
    println!("SolGuard Studio: http://127.0.0.1:{port}");

    for request in server.incoming_requests() {
        if let Err(error) = handle(request) {
            eprintln!("http error: {error:#}");
        }
    }
    Ok(())
}

struct Reply {
    status: u16,
    content_type: &'static str,
    body: String,
}

fn handle(mut request: Request) -> Result<()> {
    let reply = match route(&mut request) {
        Ok(reply) => reply,
        Err(error) => Reply {
            status: 500,
            content_type: "application/json; charset=utf-8",
            body: serde_json::to_string(&json!({ "error": format!("{error:#}") }))?,
        },
    };

    let response = Response::from_string(reply.body)
        .with_status_code(StatusCode(reply.status))
        .with_header(header("Content-Type", reply.content_type))
        .with_header(header("Cache-Control", "no-store"));
    request.respond(response)?;
    Ok(())
}

fn route(request: &mut Request) -> Result<Reply> {
    let path = request.url().split('?').next().unwrap_or("/").to_owned();

    match (request.method(), path.as_str()) {
        (Method::Get, "/") => Ok(text(200, "text/html; charset=utf-8", INDEX_HTML)),
        (Method::Get, "/styles.css") => Ok(text(200, "text/css; charset=utf-8", STYLES_CSS)),
        (Method::Get, "/app.js") => Ok(text(200, "application/javascript; charset=utf-8", APP_JS)),
        (Method::Get, "/favicon.ico") => Ok(Reply {
            status: 204,
            content_type: "image/x-icon",
            body: String::new(),
        }),
        (Method::Get, "/api/health") => Ok(json_reply(200, json!({ "ok": true }))),
        (Method::Post, "/api/scan/source") => {
            let request: SourceRequest = read_json(request)?;
            let config = config_from_web(request.ai);
            let filename = request.filename.as_deref().unwrap_or("Pasted.sol");
            let output = engine::scan_source(filename, &request.source, &config)?;
            Ok(json_reply(
                200,
                web_report(&output, json!({ "mode": "source", "filename": filename })),
            ))
        }
        (Method::Post, "/api/scan/path") => {
            let request: PathRequest = read_json(request)?;
            let config = config_from_web(request.ai);
            let output = engine::scan_workspace(PathBuf::from(&request.path).as_path(), &config)?;
            Ok(json_reply(
                200,
                web_report(&output, json!({ "mode": "path", "path": request.path })),
            ))
        }
        (Method::Post, "/api/scan/address") => {
            let request: AddressRequest = read_json(request)?;
            let config = config_from_web(request.ai);
            let scan = onchain::scan_address(&request.address, &request.chain, &config)?;
            Ok(json_reply(
                200,
                web_report(
                    &scan.output,
                    json!({
                        "mode": "address",
                        "address": scan.address,
                        "chain_id": scan.chain_id,
                        "source": scan.source,
                    }),
                ),
            ))
        }
        (Method::Post, "/api/ai/action") => {
            let request: AiActionRequest = read_json(request)?;
            let path = PathBuf::from(&request.finding.file);
            let context = engine::context_from_source(&path, &request.source)?;
            let mut finding = request.finding;
            let action = request.action.to_ascii_lowercase();
            if matches!(action.as_str(), "poc" | "poc-verify" | "verify-poc")
                && finding.severity < Severity::High
            {
                bail!("Foundry PoCs are generated only for High/Critical findings");
            }
            let cache_root = crate::workspace::project_root(&context.path);
            if action == "poc-verify" || action == "verify-poc" {
                if finding.ai_poc.is_none() {
                    ai::apply_action(
                        &context,
                        &mut finding,
                        "poc",
                        request.model.as_deref().unwrap_or("deepseek-chat"),
                        Some(&cache_root),
                    )?;
                }
                let options = PocVerifyOptions {
                    root: cache_root.clone(),
                    model: request
                        .model
                        .as_deref()
                        .unwrap_or("deepseek-chat")
                        .to_owned(),
                    provider: None,
                    base_url: None,
                    fork_url: request.fork_url.clone(),
                    cache_root: Some(cache_root.clone()),
                    ..PocVerifyOptions::default()
                };
                poc_runner::verify_finding(&context, &mut finding, &options)?;
                return Ok(json_reply(200, json!({ "ok": true, "finding": finding })));
            }
            ai::apply_action(
                &context,
                &mut finding,
                &action,
                request.model.as_deref().unwrap_or("deepseek-chat"),
                Some(&cache_root),
            )?;
            Ok(json_reply(200, json!({ "ok": true, "finding": finding })))
        }
        (Method::Get, _) => Ok(text(404, "text/plain; charset=utf-8", "not found")),
        (Method::Post, _) => Ok(text(404, "text/plain; charset=utf-8", "not found")),
        _ => Ok(text(405, "text/plain; charset=utf-8", "method not allowed")),
    }
}

// ---------------------------------------------------------------------------
// Web request/response types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, Default)]
struct WebAi {
    #[serde(default)]
    verify: bool,
    #[serde(default)]
    deep: bool,
    #[serde(default)]
    fix: bool,
    #[serde(default)]
    poc: bool,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    show_filtered: bool,
}

#[derive(Debug, Deserialize)]
struct SourceRequest {
    source: String,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    ai: Option<WebAi>,
}

#[derive(Debug, Deserialize)]
struct PathRequest {
    path: String,
    #[serde(default)]
    ai: Option<WebAi>,
}

#[derive(Debug, Deserialize)]
struct AddressRequest {
    address: String,
    #[serde(default = "default_chain")]
    chain: String,
    #[serde(default)]
    ai: Option<WebAi>,
}

#[derive(Debug, Deserialize)]
struct AiActionRequest {
    action: String,
    source: String,
    finding: Finding,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    fork_url: Option<String>,
}

fn default_chain() -> String {
    "1".to_owned()
}

fn config_from_web(ai: Option<WebAi>) -> ScanConfig {
    let ai = ai.unwrap_or_default();
    ScanConfig {
        min_severity: None,
        min_confidence: None,
        profile: None,
        include_libs: false,
        include_tests: false,
        baseline: None,
        save_baseline: None,
        git_diff: None,
        scope: None,
        verify_poc: false,
        only_verified_poc: false,
        fork_url: None,
        ai: AiOptions {
            verify: ai.verify,
            deep: ai.deep,
            fix: ai.fix,
            poc: ai.poc,
            provider: None,
            base_url: None,
            model: ai.model.unwrap_or_default(),
            show_filtered: ai.show_filtered,
            cache: true,
            cache_root: None,
        },
    }
}

fn web_report(output: &ScanOutput, meta: Value) -> Value {
    let findings = output
        .scanned
        .iter()
        .flat_map(|file| file.findings.iter())
        .collect::<Vec<_>>();
    let files = output
        .scanned
        .iter()
        .map(|file| {
            json!({
                "path": file.path.display().to_string(),
                "source": file.source,
            })
        })
        .collect::<Vec<_>>();
    let call_graph = output
        .scanned
        .iter()
        .map(|file| {
            let nodes = file
                .context
                .functions
                .iter()
                .enumerate()
                .map(|(index, function)| {
                    let function_findings = file
                        .findings
                        .iter()
                        .filter(|finding| {
                            finding.function.as_deref() == Some(function.name.as_str())
                        })
                        .collect::<Vec<_>>();
                    let max_severity = function_findings
                        .iter()
                        .map(|finding| finding.severity)
                        .max();
                    json!({
                        "id": index,
                        "name": function.name,
                        "label": function.display_name,
                        "contract": function.contract_name,
                        "inherited": function.inherited,
                        "external": !function.external_calls.is_empty(),
                        "issues": function_findings.len(),
                        "max_severity": max_severity.map(|severity| severity.to_string().to_ascii_lowercase()),
                    })
                })
                .collect::<Vec<_>>();
            let edges = file
                .context
                .call_graph
                .edges
                .iter()
                .enumerate()
                .flat_map(|(from, targets)| {
                    targets
                        .iter()
                        .map(move |to| json!({ "from": from, "to": to, "kind": "internal" }))
                })
                .collect::<Vec<_>>();
            json!({
                "file": file.path.display().to_string(),
                "nodes": nodes,
                "edges": edges,
            })
        })
        .collect::<Vec<_>>();

    let sarif = reporter::build_sarif(&output.scanned, &output.detectors, &output.root)
        .unwrap_or_else(|error| json!({ "error": format!("{error:#}") }));
    let metadata = meta
        .get("path")
        .or_else(|| meta.get("address"))
        .and_then(Value::as_str);
    let markdown = reporter::build_markdown(
        &output.scanned,
        &output.summary,
        std::time::Duration::from_secs_f64(output.elapsed_ms / 1000.0),
        metadata,
        Some(&output.root),
    );
    let report_html = reporter::build_report_html(&markdown);

    json!({
        "ok": true,
        "tool": "solguard",
        "version": env!("CARGO_PKG_VERSION"),
        "meta": meta,
        "elapsed_ms": output.elapsed_ms,
        "elapsed_us": (output.elapsed_ms * 1000.0).round() as u64,
        "summary": output.summary,
        "files_scanned": output.scanned.len(),
        "files": files,
        "findings": findings,
        "call_graph": call_graph,
        "workspace_graph": workspace_graph(&output.scanned),
        "sarif": sarif,
        "markdown": markdown,
        "report_html": report_html,
    })
}

// ---------------------------------------------------------------------------
// Workspace graph (internal + cross-contract + external edges)
// ---------------------------------------------------------------------------

fn function_line(file: &ScannedFile, function: &crate::sema::FunctionInfo) -> usize {
    source::loc_span(function.loc)
        .map(|(start, _)| source::line_column(&file.source, start).0)
        .unwrap_or(0)
}

fn workspace_graph(files: &[ScannedFile]) -> Value {
    let mut nodes = Vec::<Value>::new();
    let mut edges = Vec::<Value>::new();
    let mut node_ids = HashMap::<(PathBuf, usize), String>::new();
    let mut by_function = HashMap::<(PathBuf, String, usize), String>::new();
    let mut known = HashSet::<String>::new();
    let mut edge_keys = HashSet::<String>::new();

    for file in files {
        for (index, function) in file.context.functions.iter().enumerate() {
            let id = format!("{}#{}", file.path.display(), index);
            let line = function_line(file, function);
            node_ids.insert((file.path.clone(), index), id.clone());
            by_function.insert((file.path.clone(), function.name.clone(), line), id.clone());
            known.insert(id.clone());
            let function_findings = file
                .findings
                .iter()
                .filter(|finding| finding.function.as_deref() == Some(function.name.as_str()))
                .collect::<Vec<_>>();
            let max_severity = function_findings
                .iter()
                .map(|finding| finding.severity)
                .max();
            nodes.push(json!({
                "id": id,
                "name": function.name,
                "label": function.display_name,
                "contract": function.contract_name,
                "file": file.path.display().to_string(),
                "line": line,
                "inherited": function.inherited,
                "external": !function.external_calls.is_empty(),
                "issues": function_findings.len(),
                "max_severity": max_severity.map(|severity| severity.to_string().to_ascii_lowercase()),
                "taint": {
                    "param_to_return": function.taint_summary.param_to_return.iter().copied().collect::<Vec<_>>(),
                    "param_to_sink": function.taint_summary.param_to_sink.iter().copied().collect::<Vec<_>>(),
                    "param_to_transfer_from": function.taint_summary.param_to_transfer_from.iter().copied().collect::<Vec<_>>(),
                    "param_to_arbitrary_call": function.taint_summary.param_to_arbitrary_call.iter().copied().collect::<Vec<_>>(),
                    "return_mask": function.taint_summary.return_mask,
                    "sink_mask": function.taint_summary.sink_mask,
                    "transfer_from_mask": function.taint_summary.transfer_from_mask,
                    "arbitrary_call_mask": function.taint_summary.arbitrary_call_mask,
                },
                "kind": "function",
            }));
        }
    }

    for file in files {
        for (index, function) in file.context.functions.iter().enumerate() {
            let Some(from) = node_ids.get(&(file.path.clone(), index)).cloned() else {
                continue;
            };

            for target in file.context.call_graph.callees(index) {
                let Some(to) = node_ids.get(&(file.path.clone(), *target)).cloned() else {
                    continue;
                };
                let key = format!("{from}|{to}|internal");
                if edge_keys.insert(key) {
                    edges.push(json!({ "from": from, "to": to, "kind": "internal" }));
                }
            }

            let mut cross_starts = HashSet::new();
            for call in &function.cross_contract_calls {
                if let Some((start, _)) = source::loc_span(call.loc) {
                    cross_starts.insert(start);
                }
                let target = by_function
                    .get(&(
                        call.target_file.clone(),
                        call.target_function.clone(),
                        call.target_line,
                    ))
                    .cloned()
                    .unwrap_or_else(|| {
                        let id = format!(
                            "cross:{}#{}#{}",
                            call.target_file.display(),
                            call.target_function,
                            call.target_line
                        );
                        if known.insert(id.clone()) {
                            nodes.push(json!({
                                "id": id,
                                "name": call.target_function,
                                "label": format!("{}.{}", call.target_contract, call.target_function),
                                "contract": call.target_contract,
                                "file": call.target_file.display().to_string(),
                                "line": call.target_line,
                                "inherited": false,
                                "external": false,
                                "issues": 0,
                                "max_severity": null,
                                "kind": "cross_target",
                            }));
                        }
                        id
                    });
                let key = format!("{from}|{target}|cross_contract|{}", call.method);
                if edge_keys.insert(key) {
                    edges.push(json!({
                        "from": from,
                        "to": target,
                        "kind": "cross_contract",
                        "method": call.method,
                        "resolution": match call.resolution {
                            crate::sema::CrossContractResolution::DirectType => "direct_type",
                            crate::sema::CrossContractResolution::UniqueImplementor => "unique_implementor",
                            crate::sema::CrossContractResolution::Factory => "factory",
                        },
                    }));
                }
            }

            for call in &function.external_calls {
                let start = source::loc_span(call.loc).map(|(start, _)| start);
                if start.is_some_and(|start| cross_starts.contains(&start)) {
                    continue;
                }
                let id = format!(
                    "external:{}#{}#{}#{}",
                    file.path.display(),
                    index,
                    call.method,
                    start.unwrap_or(0)
                );
                if known.insert(id.clone()) {
                    nodes.push(json!({
                        "id": id,
                        "name": call.method,
                        "label": format!("{} (external)", call.method),
                        "contract": "external",
                        "file": "",
                        "line": 0,
                        "inherited": false,
                        "external": true,
                        "issues": 0,
                        "max_severity": null,
                        "kind": "external",
                    }));
                }
                let key = format!("{from}|{id}|external|{}", call.method);
                if edge_keys.insert(key) {
                    edges.push(json!({
                        "from": from,
                        "to": id,
                        "kind": "external",
                        "method": call.method,
                    }));
                }
            }
        }
    }

    json!({ "nodes": nodes, "edges": edges })
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------

fn read_json<T: for<'de> Deserialize<'de>>(request: &mut Request) -> Result<T> {
    let mut body = String::new();
    request
        .as_reader()
        .take(MAX_BODY)
        .read_to_string(&mut body)
        .context("cannot read request body")?;
    serde_json::from_str(&body).context("invalid JSON request body")
}

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).expect("static HTTP header")
}

fn text(status: u16, content_type: &'static str, body: &str) -> Reply {
    Reply {
        status,
        content_type,
        body: body.to_owned(),
    }
}

fn json_reply(status: u16, value: Value) -> Reply {
    Reply {
        status,
        content_type: "application/json; charset=utf-8",
        body: serde_json::to_string(&value).expect("serializable JSON"),
    }
}
