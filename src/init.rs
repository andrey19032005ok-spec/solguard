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

- Before forming hypotheses, read the project `README.md` and protocol specification; record the stated invariants, including rounding direction.
- Read `centurion_output/agent_handoff/PAST_LESSONS.md` next to `SLICES.md` and `CHAIN_CANDIDATES.md`. Treat `MISSED`/`OVER_DOWNGRADED` audit rules as mandatory checks before closing or downgrading a candidate.
- Read `centurion_output/agent_handoff/CHAIN_CANDIDATES.md`. Treat `coupled_state_anomaly` and each `A -> B` chain as a priority lead, never as a static severity bump.
- Escalation-Before-Downgrade Loop: before moving a working PoC to Low/QA because a statement says "slightly"/"dust" or gas is high, make one targeted escalation attempt: loop/ping-pong the primitive, check the LP `idleLiquidity` drain, and compare the NatSpec claim with the written specification.
- Guard-Bypass Feedback Loop: if a hypothesis is refuted by a specific `require(...)`, check `CHAIN_CANDIDATES.md` for a Low primitive that can mutate a variable inside that guard before closing the lead.
- Apply the Scale-Break Override and Spec-Violation Override in the second pass: material/forced/unbounded impact beats a bounded single-step claim, and a code/NatSpec contradiction with the written invariant stays at least Medium even when gas is high.
- Keep context small: inspect 1-2 target contracts at a time using `SLICES.md`, `HOT_LEADS.md`, `solguard_attack_surface` and `solguard_inspect_function`. Never load all of `lib/`, `node_modules` or test trees.
- Use `solguard_scan` for static triage. For business-logic protocols or zero static findings, use `solguard_attack_surface` to map readers, writers, value-flow entry points and roles.
- For each candidate call `solguard_inspect_function` for the exact body, inherited modifiers, state reads/writes and taint; use `solguard_call_graph` and `solguard_storage_layout` only for relevant paths/assumptions.
- Code reading or mathematical reasoning alone never confirms a finding. Every High/Medium candidate must pass `python -m vuln_forge verify-poc . --poc <path>` with a real Foundry run and concrete impact figures in the `-vvvv` trace.
- Without a green `verify-poc` or replay test, label the item strictly `unverified_lead`; never add it to `CONFIRMED_POCS/`.
- Before the final report, perform a second adversarial Sherlock/C4 self-calibration pass. Move weak, documented, privileged-role-only or non-scalable dust cases to Low/QA and record why.
- Defensive DeFi checks: **State / IRM Ping-Pong Loops** ? fixed-timestamp transitions preserve `totalDebt` and other LPs' `idleLiquidity`; **Liquidation / Seize Rounding Direction & Spec Compliance** ? compare `_seizeCollateral` rounding to the written specification; **Multi-Position Liquidation Health Deterioration** ? compare health before/after partial liquidation across differing `cf`/`bf` and reconcile `maxBonus`/`writeOffDebt`; **Oracle Circuit-Breaker Eager Evaluation** ? inspect parent/fallback order and revert containment; **Oracle Zero-Price Path** ? verify realistic on-chain zero paths cannot erase debt or bypass collateral.
- For stateful contracts, call `solguard_generate_fuzz_harness` and add 2-3 protocol-specific invariant formulas. For hooks, perps, intents, lending or RWA, consult `solguard_query_kb`.
- After the audit, record the contest: `python -m vuln_forge record-contest . --name <contest> --platform <sherlock|c4|cantina> --types <csv>`. After contest results, add lessons with `python -m vuln_forge postmortem` and check `python -m vuln_forge ledger-stats` so the next audit receives them in `PAST_LESSONS.md`.
- Keep execution Zero-API: use `--ai-provider agent`; do not use HTTP API keys or Ollama. Run Forge with `-j 4` only."#;

const OPENCODE_AUDIT: &str = r#"---
description: Run the Zero-API SolGuard audit pipeline
---

Run the SolGuard security pipeline for this project without any HTTP API key:

1. Read `README.md` and protocol specs first. Write down their accounting and rounding invariants before generating hypotheses.
2. Run `python -m vuln_forge audit . --ai-provider agent --json`.
3. Read `centurion_output/agent_handoff/PAST_LESSONS.md`, `SLICES.md`, `slices.json`, `CHAIN_CANDIDATES.md`, and `HOT_LEADS.md`; apply every `MISSED`/`OVER_DOWNGRADED` rule, then inspect at most 1-2 target contracts per context batch. Never pull all of `lib/` or tests. Use `coupled_state_anomaly` as a priority lead.
4. For a candidate, call MCP `solguard_attack_surface` and `solguard_inspect_function`; use `solguard_call_graph`/`solguard_storage_layout` only for the relevant path.
5. Apply the five defensive DeFi checks: same-time IRM/sync debt and LP liquidity stability; `_seizeCollateral` rounding vs spec; multi-position health after partial liquidation and `cf`/`bf`/`maxBonus`/`writeOffDebt`; lazy/revert-safe oracle fallback evaluation; realistic on-chain zero-price debt/collateral handling.
6. Copy `CenturionHypothesis_template.t.sol` and replace only `// __CENTURION_AI_TODO__` with a concrete test and a real state/economic assertion.
7. Code reading or math alone is never confirmation. Run `python -m vuln_forge verify-poc . --poc <path>` for every High/Medium candidate. Require a green result and concrete impact numbers in the `-vvvv` trace; otherwise label it `unverified_lead` and exclude it from `CONFIRMED_POCS/`.
8. Perform a second adversarial Sherlock/C4 calibration pass before reporting. Apply Scale-Break and Spec-Violation overrides; run the Escalation-Before-Downgrade Loop before Low/QA. Move weak, documented, privileged-role-only and non-scalable dust candidates to Low/QA with the reason.
9. Keep Zero-API (`--ai-provider agent`), do not use API keys or Ollama, and run every Forge command with `-j 4`.
10. Record the finished audit with `python -m vuln_forge record-contest . --name <contest> --platform <sherlock|c4|cantina> --types <csv>`; after contest results add `python -m vuln_forge postmortem` lessons so the next `PAST_LESSONS.md` carries the lesson forward."#;

const OPENCODE_POC: &str = r#"---
description: Generate and verify a Zero-API Foundry PoC with SolGuard
---

For a selected High/Medium/Critical candidate:

1. Read the protocol README/spec and state its relevant invariants, including rounding, before proposing a hypothesis.
2. Read the matching `PAST_LESSONS.md`/`SLICES.md`/`CHAIN_CANDIDATES.md`/`HOT_LEADS.md` entries and inspect only 1-2 contracts at once. Apply any `MISSED`/`OVER_DOWNGRADED` rule that matches the candidate. Call `solguard_attack_surface` and `solguard_inspect_function` for the candidate; check `coupled_state_anomaly` links.
3. Copy `CenturionHypothesis_template.t.sol` and fill only `// __CENTURION_AI_TODO__`; keep `super.setUp()` and the immutable shell unchanged.
4. Use a real economic/accounting assertion against target state. Never use `assertTrue(true)`, `vm.store`, `vm.mockCall` or `vm.skip`.
5. Run `python -m vuln_forge verify-poc . --poc <your-poc>.t.sol`. Require a green status and real impact numbers in the `-vvvv` trace; the verifier uses `forge test -j 4`.
6. If verification is not green, classify the candidate as `unverified_lead`; do not export it to `CONFIRMED_POCS/`.
7. Run the adversarial Sherlock/C4 calibration pass with Escalation-Before-Downgrade, Scale-Break and Spec-Violation overrides; move weak/documented/privileged-only/non-scalable-dust items to Low/QA with reasons.
8. Keep execution Zero-API (`--ai-provider agent`), use no API keys/Ollama, and run Forge only with `-j 4`."#;

const GEMINI_MEMORY: &str = r#"## SolGuard security rules

- Start with `solguard_scan`; never paste entire Solidity files or `lib/` sources into the prompt.
- Use `solguard_inspect_function` for the exact function, inherited modifiers, state reads/writes, calls and taint summary.
- Use `solguard_call_graph` for multi-contract attack paths and `solguard_storage_layout` for upgrade/storage checks.
- Every High/Critical hypothesis must be checked with a Foundry PoC through `solguard_verify_poc` (sandboxed, no `--ffi`).
- For stateful contracts, call `solguard_generate_fuzz_harness` and fill 2-3 protocol-specific invariant formulas.
- For hooks/perps/intents/RWA, call `solguard_query_kb` with the vertical and triage payload; cards tagged `[HISTORY:<OUTCOME>]` are past contest lessons.
- Read `centurion_output/agent_handoff/PAST_LESSONS.md` and apply `MISSED`/`OVER_DOWNGRADED` rules before closing a candidate.
- After the audit run `python -m vuln_forge record-contest`; after results run `python -m vuln_forge postmortem` to keep the living KB current.
- For proxy/upgrade diffs, call `solguard_diff_upgrade` and block on storage, gap or auth regressions.
- Report only code-confirmed or PoC-verified findings. Use code with caution."#;

const ANTIGRAVITY_RULES: &str = r#"# SolGuard security rules (Stage 22 Exploit Chain)

## Zero-API execution & 16 GB RAM limits
- Operate strictly in Zero-API mode (`--ai-provider agent`): never call local Ollama and never require external LLM API keys.
- Run all Forge tests with `-j 4` only; never run Medusa, Halmos and Forge in parallel (run heavy tools serially).
- Do not dump whole workspaces, `lib/`, `node_modules/` or test trees into context.

## Specification-first, bounded context
- Before forming hypotheses, read the project `README.md` and protocol specifications; record stated accounting invariants and rounding rules.
- Read `centurion_output/agent_handoff/PAST_LESSONS.md` next to `SLICES.md`, `CHAIN_CANDIDATES.md`, `HOT_LEADS.md`, `ACCESS_MATRIX.md` and `CONFIRMED_POCS/` first. Treat `MISSED`/`OVER_DOWNGRADED` audit rules as mandatory checks. Batch at most 1-2 target contracts using slices/MCP; do not dump `lib/` or whole tests. Treat `coupled_state_anomaly` as a chain lead, not a static severity bump.
- Use `solguard_attack_surface` and `solguard_inspect_function` to review candidates; consult `solguard_scan`, `solguard_call_graph`, `solguard_storage_layout`, `solguard_diff_upgrade`, `solguard_query_kb`, `solguard_generate_fuzz_harness` and optional sandboxed `solguard_verify_poc` only for the relevant candidate/path. The CLI `verify-poc` gate remains mandatory.

## Defensive DeFi invariant checklist
- State / IRM ping-pong: at fixed timestamp, repeated sync/rate-mode transitions preserve `totalDebt` and other LPs' `idleLiquidity`.
- Liquidation / seize rounding: compare `_seizeCollateral` rounding direction with the written protocol specification.
- Multi-position liquidation: compare health before/after partial liquidation across differing `cf`/`bf`; reconcile `maxBonus` and `writeOffDebt` with the specification.
- Oracle circuit-breaker eager evaluation: inspect eager parent/fallback evaluation order and revert containment.
- Oracle zero-price paths: check realistic on-chain vault/share-price and non-positive answer paths; ensure zero cannot silently erase debt.

## Stage 22 chain and escalation rules
- Read `CHAIN_CANDIDATES.md`; prefer a `permissionless` primitive whose mutated variable reaches `withdraw`/`redeem`/`borrow`/`liquidate`/`seize`/`writeOff`/`claim`/`syncAccount`.
- Amplification Scanner: check Loopability, a non-linear multiplier (`index`, `exchangeRate`, `totalAssets/totalSupply`, price) and spot leverage (`balanceOf`/reserves/`idleLiquidity`).
- Escalation-Before-Downgrade Loop: before Low/QA from a `leans_accepted`/single-step/gas argument, run one loop/ping-pong, LP `idleLiquidity` drain and NatSpec-vs-spec check.
- Guard-Bypass Feedback Loop: if refuted by a `require(...)`, check whether a Low primitive in `CHAIN_CANDIDATES.md` mutates a variable inside that guard.
- Scale-Break Override: material, forced-liquidation or unbounded/looped impact beats a "slightly/dust/negligible/bounded single-step" statement.
- Spec-Violation Override: a code/NatSpec contradiction with an explicit written invariant stays at least Medium even when gas is high.

## Contest ledger and living lessons
- Read `centurion_output/agent_handoff/PAST_LESSONS.md` before hypotheses; `MISSED` and `OVER_DOWNGRADED` cards are mandatory escalation checks, not optional reading.
- `solguard_query_kb` cards tagged `[HISTORY:<OUTCOME>]` come from `kb/history/lessons.jsonl`; cite the matching `check_rule` in the final report.
- After the audit run `python -m vuln_forge record-contest . --name <contest> --platform <sherlock|c4|cantina> --types <csv>`.
- After contest results run `python -m vuln_forge postmortem --contest <name> --outcome <HIT|MISSED|OVER_DOWNGRADED|DISMISSED> ...` (or `--from-json`) and verify with `python -m vuln_forge ledger-stats`.

## Hard verification and adversarial calibration gate
- Code reading or mathematics alone never confirms a finding. Every High/Medium candidate must pass `python -m vuln_forge verify-poc . --poc <path.t.sol>` with real impact figures in the `-vvvv` trace.
- Without a green `verify-poc` or replay test, mark strictly `unverified_lead`; never export to `CONFIRMED_POCS/`.
- Before final output, run a second adversarial Sherlock/C4 self-calibration pass; apply the overrides and the escalation loop, then downgrade weak, NatSpec-documented, privileged-role-only or non-scalable dust cases to Low/QA with reasons.
- Keep PoCs on `CenturionHypothesis_template.t.sol` or a project fixture; never use `assertTrue(true)`, `vm.store`, `vm.mockCall`, `vm.skip`, or privileged `vm.prank(owner)` without proven access escalation."#;

const ANTIGRAVITY_WORKFLOW: &str = r#"# Solidity security audit workflow (Stage 22 Exploit Chain)

Follow this Zero-API pipeline. Do not call local Ollama or require external LLM API keys. Run Forge only with `-j 4`; run Medusa, Halmos and Forge serially.

1. **Read the protocol specification first:** read `README.md` and relevant spec documents; write down declared accounting invariants, including rounding rules, before hypotheses.
2. **Run Centurion in agent mode:**
   ```powershell
   python -m vuln_forge audit . --ai-provider agent --fuzzer auto --runs 64 --depth 16 --out centurion_output
   ```
   Add `--scope-file scope.txt` when the audit has an explicit in-scope list.
3. **Use bounded context, past lessons and chain leads:** read `CONFIRMED_POCS/`, `HOT_LEADS.md`, `ACCESS_MATRIX.md`, `agent_handoff/PAST_LESSONS.md`, `agent_handoff/SLICES.md` and `agent_handoff/CHAIN_CANDIDATES.md`; apply every matching `MISSED`/`OVER_DOWNGRADED` rule, then review at most 1-2 contracts per batch. Do not load all of `lib/` or tests. Treat `coupled_state_anomaly` as a priority chain lead.
4. **Inspect candidates through MCP:** use `solguard_attack_surface` and `solguard_inspect_function`; consult `solguard_call_graph`, `solguard_storage_layout`, `solguard_diff_upgrade`, `solguard_query_kb` and harness tools only for the relevant path. Optional sandboxed `solguard_verify_poc` never replaces the mandatory CLI gate.
5. **Apply the defensive DeFi checklist:** State / IRM ping-pong: fixed-time IRM/sync invariants for `totalDebt` and other LP `idleLiquidity`; `_seizeCollateral` rounding vs spec; partial liquidation portfolio health with differing `cf`/`bf` and `maxBonus`/`writeOffDebt`; eager oracle parent/fallback evaluation; realistic on-chain zero-price paths.
6. **Test, do not infer:** copy `CenturionHypothesis_template.t.sol` or a project fixture and use a real target-state/economic assertion. Code reading/math alone is not confirmation.
7. **Hard verification gate:** run `python -m vuln_forge verify-poc . --poc <path.t.sol>` for every High/Medium candidate. Require green status and real damage figures in the `-vvvv` trace. Anything without a green verify/replay is `unverified_lead` and must not enter `CONFIRMED_POCS/`.
8. **Adversarial second pass and escalation:** run the Sherlock/C4 judge filter before the final report. Apply Scale-Break and Spec-Violation overrides. Escalation-Before-Downgrade Loop: before Low/QA from `leans_accepted` or gas, run one loop/ping-pong, LP `idleLiquidity` drain and NatSpec-vs-spec check. Guard-Bypass Feedback Loop: if refuted by a `require(...)`, check `CHAIN_CANDIDATES.md` for a Low primitive that mutates a variable inside the guard. Move weak, documented, privileged-role-only and non-scalable dust candidates to Low/QA and state the reason.
9. Report only green-verified, calibrated findings with rule id, `file:line`, PoC path, actual impact and severity. Keep all Forge invocations at `-j 4`.
10. **Record and learn:** after the audit run `python -m vuln_forge record-contest . --name <contest> --platform <sherlock|c4|cantina> --types <csv>`. After contest results run `python -m vuln_forge postmortem` (or `--from-json`) and check `python -m vuln_forge ledger-stats`; the next audit reads the updated `PAST_LESSONS.md`.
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
            "CHAIN_CANDIDATES.md",
            "PAST_LESSONS.md",
            "record-contest",
            "postmortem",
            "ledger-stats",
            "[HISTORY:",
            "coupled_state_anomaly",
            "Escalation-Before-Downgrade",
            "Guard-Bypass",
            "Scale-Break Override",
            "Spec-Violation Override",
            "README.md",
            "rounding rules",
            "1-2 target contracts",
            "unverified_lead",
            "Sherlock/C4",
            "State / IRM ping-pong",
            "_seizeCollateral",
            "Multi-position liquidation",
            "Oracle circuit-breaker eager evaluation",
            "Oracle zero-price paths",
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
            "README.md",
            "rounding rules",
            "agent_handoff/PAST_LESSONS.md",
            "agent_handoff/SLICES.md",
            "CHAIN_CANDIDATES.md",
            "record-contest",
            "postmortem",
            "ledger-stats",
            "coupled_state_anomaly",
            "Escalation-Before-Downgrade",
            "Guard-Bypass",
            "Scale-Break",
            "Spec-Violation",
            "1-2 contracts",
            "unverified_lead",
            "Sherlock/C4",
            "State / IRM",
            "_seizeCollateral",
            "partial liquidation portfolio health",
            "eager oracle parent/fallback evaluation",
            "realistic on-chain zero-price paths",
            "-j 4",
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
