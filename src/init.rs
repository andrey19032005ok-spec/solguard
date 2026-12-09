//! One-command client setup for OpenCode, Gemini CLI and Antigravity.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use serde_json::{json, Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum InitTarget {
    Opencode,
    Gemini,
    Antigravity,
    PreCommit,
    All,
}

pub fn run(target: InitTarget, global: bool) -> Result<()> {
    if global && matches!(target, InitTarget::PreCommit | InitTarget::All) {
        bail!("--global is only supported for opencode, gemini and antigravity");
    }
    match target {
        InitTarget::Opencode => init_opencode(global),
        InitTarget::Gemini => init_gemini(global),
        InitTarget::Antigravity => init_antigravity(global),
        InitTarget::PreCommit => init_pre_commit(),
        InitTarget::All => {
            init_opencode(false)?;
            init_gemini(false)?;
            init_antigravity(false)?;
            init_pre_commit()?;
            Ok(())
        }
    }
}

fn project_root() -> Result<PathBuf> {
    let root = std::env::current_dir().context("cannot determine current directory")?;
    Ok(root.canonicalize().unwrap_or(root))
}

fn home_dir() -> Result<PathBuf> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .context("cannot determine the home directory (USERPROFILE/HOME)")
}

fn init_opencode(global: bool) -> Result<()> {
    let root = project_root()?;
    let base = if global {
        home_dir()?.join(".config/opencode")
    } else {
        root.clone()
    };
    let config = base.join("opencode.json");
    let mut value = load_json(&config)?;
    {
        let object = root_object(&mut value, &config)?;
        if !object.contains_key("$schema") {
            object.insert("$schema".to_owned(), json!("https://opencode.ai"));
        }
        let mcp = child_object(object, "mcp", &config)?;
        merge_entry(
            mcp,
            "solguard",
            json!({
                "type": "local",
                "command": ["solguard", "mcp"],
                "enabled": true
            }),
            &config,
        )?;
    }
    write_json(&config, &value)?;

    let agents = base.join("AGENTS.md");
    upsert_markdown(
        &agents,
        "solguard-opencode",
        "SolGuard security workflow",
        OPENCODE_AGENTS,
    )?;
    let commands = if global {
        base.join("commands")
    } else {
        root.join(".opencode/commands")
    };
    write_text(&commands.join("audit.md"), OPENCODE_AUDIT)?;
    write_text(&commands.join("poc.md"), OPENCODE_POC)?;
    Ok(())
}

fn init_gemini(global: bool) -> Result<()> {
    let root = project_root()?;
    let base = if global { home_dir()? } else { root };
    let settings = base.join(".gemini/settings.json");
    let mut value = load_json(&settings)?;
    {
        let object = root_object(&mut value, &settings)?;
        let servers = child_object(object, "mcpServers", &settings)?;
        merge_entry(
            servers,
            "solguard",
            json!({
                "command": "solguard",
                "args": ["mcp"],
                "trust": true
            }),
            &settings,
        )?;
    }
    write_json(&settings, &value)?;
    let memory = if global {
        base.join(".gemini/GEMINI.md")
    } else {
        base.join("GEMINI.md")
    };
    upsert_markdown(
        &memory,
        "solguard-gemini",
        "SolGuard security rules",
        GEMINI_MEMORY,
    )?;
    Ok(())
}

fn init_antigravity(global: bool) -> Result<()> {
    let root = project_root()?;
    let configs = if global {
        vec![home_dir()?.join(".gemini/antigravity/mcp_config.json")]
    } else {
        vec![
            root.join(".agent/mcp_config.json"),
            root.join(".agents/mcp_config.json"),
        ]
    };
    let command = resolve_mcp_command();
    init_antigravity_in(&root, &configs, &command)?;
    antigravity_vsix_hint(&root)?;
    Ok(())
}

fn init_antigravity_in(root: &Path, configs: &[PathBuf], mcp_command: &str) -> Result<()> {
    for config in configs {
        let mut value = load_json(config)?;
        {
            let object = root_object(&mut value, config)?;
            let servers = child_object(object, "mcpServers", config)?;
            merge_entry(
                servers,
                "solguard",
                json!({ "command": mcp_command, "args": ["mcp"] }),
                config,
            )?;
        }
        write_json(config, &value)?;
    }

    write_text(
        &root.join(".agent/rules/solguard-security.md"),
        ANTIGRAVITY_RULES,
    )?;
    write_text(
        &root.join(".agent/workflows/solidity-audit.md"),
        ANTIGRAVITY_WORKFLOW,
    )?;
    Ok(())
}

fn resolve_mcp_command() -> String {
    if find_in_path(&["solguard"]).is_some() {
        return "solguard".to_owned();
    }
    if let Ok(exe) = std::env::current_exe() {
        let is_solguard = exe
            .file_stem()
            .and_then(|stem| stem.to_str())
            .is_some_and(|stem| stem.eq_ignore_ascii_case("solguard"));
        if is_solguard && exe.is_file() {
            let display = exe.to_string_lossy();
            return display.strip_prefix(r"\\?\").unwrap_or(&display).to_owned();
        }
    }
    "solguard".to_owned()
}

fn init_pre_commit() -> Result<()> {
    let root = git_root()?;
    let hook = git_hook_path(&root)?;
    let existing = if hook.exists() {
        fs::read_to_string(&hook)
            .with_context(|| format!("existing hook '{}' is not UTF-8 text", hook.display()))?
    } else {
        String::new()
    };
    let updated = upsert_hook(&existing, PRE_COMMIT_BLOCK);
    write_text(&hook, &updated)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&hook, fs::Permissions::from_mode(0o755));
    }
    println!("installed SolGuard pre-commit hook at {}", hook.display());
    Ok(())
}

fn load_json(path: &Path) -> Result<Value> {
    if !path.exists() {
        return Ok(json!({}));
    }
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read '{}'", path.display()))?;
    if text.trim().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str(&text).with_context(|| {
        format!(
            "invalid JSON in '{}'; refusing to overwrite user settings",
            path.display()
        )
    })
}

fn write_json(path: &Path, value: &Value) -> Result<()> {
    let text = serde_json::to_string_pretty(value)?;
    write_atomic(path, format!("{text}\n").as_bytes())?;
    println!("updated {}", path.display());
    Ok(())
}

fn write_text(path: &Path, text: &str) -> Result<()> {
    write_atomic(path, text.as_bytes())?;
    println!("updated {}", path.display());
    Ok(())
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create '{}'", parent.display()))?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("solguard");
    let temporary =
        path.with_file_name(format!(".{file_name}.solguard-{}.tmp", std::process::id()));
    fs::write(&temporary, data)
        .with_context(|| format!("cannot write '{}'", temporary.display()))?;
    #[cfg(windows)]
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    if let Err(error) = fs::rename(&temporary, path) {
        fs::write(path, data).with_context(|| {
            format!(
                "cannot replace '{}' after rename failed: {error}",
                path.display()
            )
        })?;
        let _ = fs::remove_file(&temporary);
    }
    Ok(())
}

fn root_object<'a>(value: &'a mut Value, path: &Path) -> Result<&'a mut Map<String, Value>> {
    value
        .as_object_mut()
        .with_context(|| format!("'{}' must contain a JSON object", path.display()))
}

fn child_object<'a>(
    object: &'a mut Map<String, Value>,
    key: &str,
    path: &Path,
) -> Result<&'a mut Map<String, Value>> {
    if !object.contains_key(key) {
        object.insert(key.to_owned(), json!({}));
    }
    object
        .get_mut(key)
        .and_then(Value::as_object_mut)
        .with_context(|| {
            format!(
                "'{}' key '{key}' must be a JSON object; refusing to overwrite it",
                path.display()
            )
        })
}

fn merge_entry(
    entries: &mut Map<String, Value>,
    name: &str,
    fields: Value,
    path: &Path,
) -> Result<()> {
    let fields = fields
        .as_object()
        .context("internal error: solguard entry must be an object")?;
    if !entries.contains_key(name) {
        entries.insert(name.to_owned(), json!({}));
    }
    let entry = entries
        .get_mut(name)
        .and_then(Value::as_object_mut)
        .with_context(|| {
            format!(
                "'{}' entry '{name}' must be a JSON object; refusing to overwrite it",
                path.display()
            )
        })?;
    for (key, value) in fields {
        entry.insert(key.clone(), value.clone());
    }
    Ok(())
}

fn upsert_markdown(path: &Path, marker: &str, title: &str, body: &str) -> Result<()> {
    let start = format!("<!-- {marker}:start -->");
    let end = format!("<!-- {marker}:end -->");
    let section = format!("{start}\n{body}\n{end}\n");
    let existing = fs::read_to_string(path).unwrap_or_default();
    let updated = if let (Some(start_index), Some(end_index)) =
        (existing.find(&start), existing.find(&end))
    {
        if end_index > start_index {
            format!(
                "{}{}{}",
                &existing[..start_index],
                section,
                &existing[end_index + end.len()..]
            )
        } else {
            format!("{}\n\n{section}", existing.trim_end())
        }
    } else if existing.trim().is_empty() {
        format!("# {title}\n\n{section}")
    } else {
        format!("{}\n\n{section}", existing.trim_end())
    };
    write_text(path, &updated)
}

fn git_root() -> Result<PathBuf> {
    if let Ok(output) = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()
    {
        if output.status.success() {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if !path.is_empty() {
                return Ok(PathBuf::from(path));
            }
        }
    }
    let mut directory = project_root()?;
    loop {
        if directory.join(".git").exists() {
            return Ok(directory);
        }
        if !directory.pop() {
            break;
        }
    }
    bail!("not a git repository; run `solguard init pre-commit` inside a git project")
}

fn git_hook_path(root: &Path) -> Result<PathBuf> {
    if let Ok(output) = Command::new("git")
        .args(["rev-parse", "--git-path", "hooks/pre-commit"])
        .current_dir(root)
        .output()
    {
        if output.status.success() {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if !path.is_empty() {
                let path = PathBuf::from(path);
                return Ok(if path.is_absolute() {
                    path
                } else {
                    root.join(path)
                });
            }
        }
    }
    Ok(root.join(".git/hooks/pre-commit"))
}

fn upsert_hook(existing: &str, block: &str) -> String {
    const START: &str = "# >>> solguard pre-commit >>>";
    const END: &str = "# <<< solguard pre-commit <<<";
    if let (Some(start), Some(end)) = (existing.find(START), existing.find(END)) {
        if end > start {
            return format!(
                "{}{}\n{}",
                &existing[..start],
                block,
                &existing[end + END.len()..]
            );
        }
    }
    if existing.trim().is_empty() {
        return format!("#!/bin/sh\n{block}\n");
    }
    let mut lines = existing.lines();
    let first = lines.next().unwrap_or_default();
    if first.starts_with("#!") {
        let rest = lines.collect::<Vec<_>>().join("\n");
        if rest.trim().is_empty() {
            format!("{first}\n{block}\n")
        } else {
            format!("{first}\n{block}\n{rest}\n")
        }
    } else {
        format!("{block}\n{existing}")
    }
}

fn find_in_path(names: &[&str]) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path) {
        for name in names {
            let candidate = directory.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
            #[cfg(windows)]
            for extension in ["exe", "cmd", "bat"] {
                let candidate = directory.join(format!("{name}.{extension}"));
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn find_vsix(root: &Path) -> Option<PathBuf> {
    fs::read_dir(root)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .find(|path| {
            path.extension().and_then(|extension| extension.to_str()) == Some("vsix")
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("solguard"))
        })
}

fn build_vsix(root: &Path) -> Option<PathBuf> {
    let source = root.join("editors/vscode");
    let package = source.join("package.json");
    if !package.is_file() {
        return None;
    }
    let text = fs::read_to_string(&package).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    let version = value
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or(env!("CARGO_PKG_VERSION"));
    let output = root.join(format!("solguard-{version}.vsix"));
    crate::vsix::package(&source, Some(&output)).ok()
}

fn antigravity_vsix_hint(root: &Path) -> Result<()> {
    let cli = find_in_path(&["antigravity", "agy"]);
    let vsix = find_vsix(root).or_else(|| build_vsix(root));
    match (cli, vsix) {
        (Some(cli), Some(vsix)) => {
            if std::env::var("SOLGUARD_INSTALL_VSIX").as_deref() == Ok("1") {
                let status = Command::new(&cli)
                    .arg("--install-extension")
                    .arg(&vsix)
                    .status();
                if status.is_ok_and(|status| status.success()) {
                    println!("installed {} with {}", vsix.display(), cli.display());
                } else {
                    println!(
                        "could not install the VSIX automatically; run:\n  {} --install-extension {}",
                        cli.display(),
                        vsix.display()
                    );
                }
            } else {
                println!(
                    "Antigravity CLI found. Install the SolGuard VSIX with:\n  {} --install-extension {}",
                    cli.display(),
                    vsix.display()
                );
            }
        }
        (Some(_cli), None) => {
            println!(
                "Antigravity CLI found, but no SolGuard VSIX was found. Run `solguard package-vsix` first."
            );
        }
        (None, Some(vsix)) => {
            println!(
                "Antigravity CLI not found; install {} via Extensions > Install from VSIX.",
                vsix.display()
            );
        }
        (None, None) => {
            println!(
                "Antigravity MCP/agent files configured. Build the VSIX with `solguard package-vsix` for live editor diagnostics."
            );
        }
    }
    Ok(())
}

const OPENCODE_AGENTS: &str = r#"## SolGuard security workflow

- Use `solguard_scan` before reading Solidity files; do not dump `lib/`, `node_modules/` or whole workspaces into context.
- For every High/Critical finding call `solguard_inspect_function` to get the exact function, inherited modifiers, state reads/writes and taint summary.
- Use `solguard_call_graph` for Router/Vault/Hook attack chains and `solguard_storage_layout` for upgrade/storage assumptions.
- Use `solguard_attack_surface` for business-logic protocols or when `solguard_scan` returns zero findings; it maps state readers/writers, value-flow entry points and access-control roles without detector output.
- Generate a Foundry PoC for each suspected High/Critical and verify it with `solguard_verify_poc` before reporting it.
- For stateful contracts, call `solguard_generate_fuzz_harness` and add 2-3 protocol-specific invariant formulas.
- For hooks, perps, intents, lending or RWA, call `solguard_query_kb` with the vertical and economic triage payload before reporting.
- For upgrade or proxy changes, call `solguard_diff_upgrade` and block on STORAGE_COLLISION, GAP_MISMATCH or AUTH_REMOVED.
- Report only findings confirmed by code or a verified PoC; include rule id, `file:line`, and the PoC result.
- Use code with caution: findings and PoCs are hypotheses, not a substitute for a manual audit."#;

const OPENCODE_AUDIT: &str = r#"---
description: Run the Zero-API SolGuard audit pipeline
---

Run the SolGuard security pipeline for this project without any HTTP API key:

1. Run `python -m vuln_forge audit . --ai-provider agent --json`.
2. Read `centurion_output/agent_handoff/SLICES.md` and `slices.json`. Do not dump entire files, `lib/` or `node_modules/` into context.
3. For every priority function in a slice call MCP `solguard_inspect_function` to get the exact body, modifiers, state reads/writes and taint summary.
4. Use `solguard_call_graph` for Router -> Vault -> Hook paths and `solguard_storage_layout` for proxy/storage assumptions.
5. Copy `CenturionHypothesis_template.t.sol` and replace only `// __CENTURION_AI_TODO__` with a concrete exploit body and a real `assertGt`/`assertLt` oracle.
6. Verify with `python -m vuln_forge verify-poc . --poc centurion_output/agent_handoff/CenturionHypothesis_template.t.sol`. On a compiler/test failure, repair from the `-vvvv` trace for up to 3 attempts.
7. Report only findings whose `verify-poc` status is `confirmed`; include the rule id, `file:line`, PoC path and calibrated severity. Use code with caution.
"#;

const OPENCODE_POC: &str = r#"---
description: Generate and verify a Zero-API Foundry PoC with SolGuard
---

For the selected High/Critical finding:

1. Read the relevant slice in `centurion_output/agent_handoff/SLICES.md` and `slices.json`.
2. Call `solguard_inspect_function` for the exact function, modifiers, state accesses and taint summary; use `solguard_call_graph` for the cross-contract path.
3. Copy `CenturionHypothesis_template.t.sol` and fill only the `// __CENTURION_AI_TODO__` marker. Keep `super.setUp()` and the immutable shell unchanged.
4. Use a real economic/accounting oracle (`assertGt`, `assertLt` or `assertEq`) referencing target balance/state; never `assertTrue(true)`, `vm.store`, `vm.mockCall` or `vm.skip`.
5. Run `python -m vuln_forge verify-poc . --poc <your-poc>.t.sol`. The verifier runs the anti-fake filter, `forge test -j 4 -vvvv` and judge calibration.
6. If compilation or the test fails, repair from the trace and retry for up to 3 attempts. If it still fails, report the trace as `refuted` instead of claiming success.
7. For a legitimate owner/admin escalation, pass `--attack-class access_escalation`; otherwise privileged `vm.prank(owner)` is rejected.
"#;

const GEMINI_MEMORY: &str = r#"## SolGuard security rules

- Start with `solguard_scan`; never paste entire Solidity files or `lib/` sources into the prompt.
- Use `solguard_inspect_function` for the exact function, inherited modifiers, state reads/writes, calls and taint summary.
- Use `solguard_call_graph` for multi-contract attack paths and `solguard_storage_layout` for upgrade/storage checks.
- Every High/Critical hypothesis must be checked with a Foundry PoC through `solguard_verify_poc` (sandboxed, no `--ffi`).
- For stateful contracts, call `solguard_generate_fuzz_harness` and fill 2-3 protocol-specific invariant formulas.
- For hooks/perps/intents/RWA, call `solguard_query_kb` with the vertical and triage payload.
- For proxy/upgrade diffs, call `solguard_diff_upgrade` and block on storage, gap or auth regressions.
- Report only code-confirmed or PoC-verified findings. Use code with caution."#;

const ANTIGRAVITY_RULES: &str = r#"# SolGuard security rules (Stage 21 Zero-API)

## Zero-API execution & 16 GB RAM limits (Windows + Antigravity IDE)
- Operate strictly in Zero-API mode (`--ai-provider agent`): never call local Ollama and never require external LLM API keys.
- Respect 16 GB RAM limits while Antigravity IDE is open: run `forge test` with `-j 3` or `-j 4` only, and never run Medusa, Halmos, and Forge in parallel (run heavy tools strictly serially).
- Do not dump entire Solidity workspaces, `lib/`, or `node_modules/` into context; start from Centurion triage outputs and SolGuard MCP tools.

## Stage 21 pipeline & MCP tooling
- Start audits with `python -m vuln_forge audit . --ai-provider agent --fuzzer auto --runs 64 --depth 16 --out centurion_output` (add `--scope-file scope.txt` when scope is defined).
- Read `centurion_output/CONFIRMED_POCS/`, `centurion_output/HOT_LEADS.md`, `centurion_output/ACCESS_MATRIX.md`, `centurion_output/agent_handoff/SLICES.md`, and `centurion_output/agent_handoff/CenturionHypothesis_template.t.sol` before exploring raw files.
- Use SolGuard MCP tools for targeted Critical/High/Medium business-logic analysis:
  - `solguard_attack_surface` to map state readers/writers, value-flow entry points, and access-control roles (especially on business-logic or zero-finding repos).
  - `solguard_scan` for fast static/git-diff triage.
  - `solguard_inspect_function` for exact function source, inherited modifiers, state reads/writes, calls, and taint summary.
  - `solguard_call_graph` for Router/Vault/Hook cross-contract chains and `solguard_storage_layout` for proxy/storage layout checks.
  - `solguard_diff_upgrade` for upgrade/proxy diffs (treat `STORAGE_COLLISION`, `GAP_MISMATCH`, and `AUTH_REMOVED` as blocking).
  - `solguard_query_kb` for hooks, perps, intents, lending, RWA, or weird ERC-20 patterns and economic triage calibration.
  - `solguard_generate_fuzz_harness` for stateful invariant suites (add 2-3 protocol-specific solvency invariants).

## PoC verification & anti-fake discipline
- Build Foundry PoCs on top of `CenturionHypothesis_template.t.sol` (replacing only `// __CENTURION_AI_TODO__` while keeping `super.setUp()` intact) or an existing project fixture.
- Verify every suspected Critical/High/Medium PoC via `python -m vuln_forge verify-poc . --poc <path.t.sol>` (and optionally `solguard_verify_poc` during sandboxed iteration), repairing from the `-vvvv` trace for up to 3 iterations.
- Use a real economic/accounting oracle (`assertGt`, `assertLt`, or `assertEq`) against target balances/state.
- Strictly forbidden: `assertTrue(true)`, cheating `vm.store`, `vm.mockCall`, `vm.skip`, and privileged `vm.prank(owner)` / `vm.startPrank(admin)` without proving privilege escalation (pass `--attack-class access_escalation` only for genuine access-control escalation).
- Discard admin-only/trusted-role issues and non-scalable dust (unprofitable rounding dust).
- Report only findings with `verify-poc` status `confirmed` (or verified upgrade regressions) with rule id, `file:line`, PoC path, and calibrated severity. Use code with caution.
"#;

const ANTIGRAVITY_WORKFLOW: &str = r#"# Solidity security audit workflow (Stage 21 Zero-API)

Follow this Zero-API pipeline without calling local Ollama or requiring external LLM API keys. On 16 GB RAM Windows hosts running Antigravity IDE, cap `forge test` to `-j 3` or `-j 4` and never run Medusa, Halmos, and Forge in parallel.

1. **Run the deterministic Centurion audit pack:**
   ```powershell
   python -m vuln_forge audit . --ai-provider agent --fuzzer auto --runs 64 --depth 16 --out centurion_output
   ```
   Add `--scope-file scope.txt` if the audit has an explicit in-scope file list.

2. **Read triage and handoff artifacts first:**
   - Check `centurion_output/CONFIRMED_POCS/` for already-proven exploits and replays.
   - Read `centurion_output/HOT_LEADS.md` and `centurion_output/ACCESS_MATRIX.md`.
   - Read `centurion_output/agent_handoff/SLICES.md` (and `slices.json`) and inspect `centurion_output/agent_handoff/CenturionHypothesis_template.t.sol`.
   - Do not dump whole files, `lib/`, or `node_modules/` into context.

3. **Investigate Critical/High/Medium logic leads via SolGuard MCP:**
   - Call `solguard_attack_surface` to map state mutations, value-flow entry points, and access-control roles (even when `solguard_scan` reports zero static findings).
   - Call `solguard_inspect_function` for each candidate function to inspect exact source, inherited modifiers, state reads/writes, and taint.
   - Call `solguard_call_graph` for multi-contract Router/Vault/Hook chains and `solguard_storage_layout` for storage/proxy assumptions.
   - Call `solguard_diff_upgrade` on upgrade/proxy diffs (`STORAGE_COLLISION`, `GAP_MISMATCH`, `AUTH_REMOVED`).
   - Call `solguard_query_kb` with the protocol vertical and economic triage payload to validate severity and known exploit classes.
   - Discard admin-only centralization findings and non-scalable rounding dust before writing PoCs.

4. **Write a concrete Foundry PoC on top of the template or project fixture:**
   - Copy `centurion_output/agent_handoff/CenturionHypothesis_template.t.sol` (or extend the repo's existing test fixture) and replace only `// __CENTURION_AI_TODO__`, keeping `super.setUp()` intact.
   - Assert a real economic or accounting impact (`assertGt`, `assertLt`, or `assertEq` on target balances/state).
   - Never use `assertTrue(true)`, `vm.store`, `vm.mockCall`, `vm.skip`, or privileged `vm.prank(owner)` without a genuine escalation path (pass `--attack-class access_escalation` only when proving privilege escalation).

5. **Verify the PoC and iterate up to 3 times:**
   ```powershell
   python -m vuln_forge verify-poc . --poc <path.t.sol>
   ```
   - `verify-poc` enforces the anti-fake filter, runs `forge test -j 4 -vvvv` (never run concurrently with Medusa/Halmos), and applies judge calibration. You may also use MCP `solguard_verify_poc` for quick sandboxed checks.
   - On compilation or test failure, repair from the `-vvvv` trace for up to 3 attempts. If it still fails, classify the hypothesis as `refuted`.

6. **Report only confirmed findings:**
   - Include only findings with `verify-poc` status `confirmed` (plus blocking `solguard_diff_upgrade` regressions), citing rule id, `file:line`, attack path, PoC path, and calibrated severity.
"#;

const PRE_COMMIT_BLOCK: &str = r#"# >>> solguard pre-commit >>>
if ! command -v solguard >/dev/null 2>&1; then
  echo "solguard: binary not found in PATH; install solguard or remove the SolGuard pre-commit hook" >&2
  exit 1
fi
solguard scan . --git-diff HEAD --profile ci --fail-on high
status=$?
if [ "$status" -ne 0 ]; then
  echo "solguard: commit blocked by high/critical findings" >&2
  exit "$status"
fi
# <<< solguard pre-commit <<<"#;

#[cfg(test)]
mod tests {
    use super::{init_antigravity_in, upsert_hook, upsert_markdown};
    use serde_json::Value;
    use std::path::PathBuf;

    #[test]
    fn hook_update_preserves_existing_commands() {
        let existing = "#!/bin/sh\necho user-hook\n";
        let updated = upsert_hook(
            existing,
            "# >>> solguard pre-commit >>>\nsolguard scan .\n# <<< solguard pre-commit <<<",
        );
        assert!(updated.contains("echo user-hook"));
        assert!(updated.contains("solguard scan ."));
        assert!(updated.starts_with("#!/bin/sh"));
    }

    #[test]
    fn markdown_section_is_idempotent() {
        let dir = std::env::temp_dir().join(format!("solguard-init-md-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = PathBuf::from(&dir).join("AGENTS.md");
        std::fs::write(&path, "# Existing\n").expect("write");
        upsert_markdown(&path, "solguard-test", "Test", "rules").expect("first");
        upsert_markdown(&path, "solguard-test", "Test", "rules").expect("second");
        let text = std::fs::read_to_string(&path).expect("read");
        assert_eq!(text.matches("solguard-test:start").count(), 1);
        assert!(text.contains("# Existing"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn antigravity_init_generates_stage21_files_and_mcp_configs() {
        let dir =
            std::env::temp_dir().join(format!("solguard-init-antigravity-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let configs = vec![
            dir.join(".agent/mcp_config.json"),
            dir.join(".agents/mcp_config.json"),
        ];
        init_antigravity_in(&dir, &configs, "solguard").expect("init antigravity");

        for config_path in &configs {
            let text = std::fs::read_to_string(config_path).expect("mcp config");
            let json: Value = serde_json::from_str(&text).expect("valid mcp json");
            assert_eq!(json["mcpServers"]["solguard"]["command"], "solguard");
            assert_eq!(json["mcpServers"]["solguard"]["args"][0], "mcp");
        }

        let rules = std::fs::read_to_string(dir.join(".agent/rules/solguard-security.md"))
            .expect("security rules");
        for expected in [
            "agent_handoff",
            "verify-poc",
            "solguard_attack_surface",
            "solguard_inspect_function",
            "solguard_diff_upgrade",
            "solguard_query_kb",
            "CONFIRMED_POCS",
            "HOT_LEADS.md",
            "ACCESS_MATRIX.md",
            "CenturionHypothesis_template.t.sol",
            "assertTrue(true)",
            "vm.store",
            "vm.mockCall",
            "vm.prank(owner)",
            "16 GB RAM",
            "-j 3",
            "-j 4",
            "Ollama",
        ] {
            assert!(rules.contains(expected), "rules missing `{expected}`");
        }

        let workflow = std::fs::read_to_string(dir.join(".agent/workflows/solidity-audit.md"))
            .expect("audit workflow");
        for expected in [
            "python -m vuln_forge audit . --ai-provider agent --fuzzer auto --runs 64 --depth 16 --out centurion_output",
            "--scope-file scope.txt",
            "agent_handoff/SLICES.md",
            "verify-poc",
            "solguard_attack_surface",
            "solguard_inspect_function",
            "solguard_diff_upgrade",
            "solguard_query_kb",
            "CONFIRMED_POCS",
            "HOT_LEADS.md",
            "ACCESS_MATRIX.md",
            "CenturionHypothesis_template.t.sol",
        ] {
            assert!(workflow.contains(expected), "workflow missing `{expected}`");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
