//! Stage 12.1: `solguard init` merges client configs without losing user data.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

fn unique(name: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "solguard-init-{name}-{}-{stamp}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).expect("temp dir");
    path
}

fn run_init(project: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_solguard"))
        .arg("init")
        .args(args)
        .current_dir(project)
        .env("USERPROFILE", home)
        .env("HOME", home)
        .env("SOLGUARD_INSTALL_VSIX", "0")
        .output()
        .expect("run solguard init")
}

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).expect("read json")).expect("valid json")
}

#[test]
fn init_opencode_merges_existing_config() {
    let project = unique("opencode");
    let home = unique("opencode-home");
    fs::write(
        project.join("opencode.json"),
        r#"{"theme":"dark","mcp":{"other":{"type":"local","command":["other"]},"solguard":{"env":{"KEEP":"yes"}}}}"#,
    )
    .expect("config");
    let output = run_init(&project, &home, &["opencode"]);
    assert!(output.status.success(), "{output:?}");

    let config = read_json(&project.join("opencode.json"));
    assert_eq!(config["$schema"], "https://opencode.ai");
    assert_eq!(config["theme"], "dark");
    assert_eq!(config["mcp"]["other"]["command"][0], "other");
    assert_eq!(config["mcp"]["solguard"]["type"], "local");
    assert_eq!(config["mcp"]["solguard"]["command"][0], "solguard");
    assert_eq!(config["mcp"]["solguard"]["command"][1], "mcp");
    assert_eq!(config["mcp"]["solguard"]["enabled"], true);
    assert_eq!(config["mcp"]["solguard"]["env"]["KEEP"], "yes");

    let agents = fs::read_to_string(project.join("AGENTS.md")).expect("AGENTS.md");
    for expected in [
        "README.md",
        "protocol specification",
        "rounding direction",
        "1-2 target contracts",
        "solguard_attack_surface",
        "solguard_inspect_function",
        "CHAIN_CANDIDATES.md",
        "PAST_LESSONS.md",
        "record-contest",
        "postmortem",
        "ledger-stats",
        "coupled_state_anomaly",
        "Escalation-Before-Downgrade",
        "Guard-Bypass",
        "Scale-Break",
        "Spec-Violation",
        "verify-poc . --poc <path>",
        "-vvvv",
        "unverified_lead",
        "Sherlock/C4",
        "State / IRM",
        "_seizeCollateral",
        "Multi-Position Liquidation Health Deterioration",
        "Oracle Circuit-Breaker Eager Evaluation",
        "Oracle Zero-Price Path",
        "--ai-provider agent",
        "Ollama",
        "-j 4",
    ] {
        assert!(agents.contains(expected), "AGENTS.md missing `{expected}`");
    }
    let audit =
        fs::read_to_string(project.join(".opencode/commands/audit.md")).expect("audit command");
    assert!(audit.contains("CenturionHypothesis_template.t.sol"));
    assert!(audit.contains("second adversarial Sherlock/C4"));
    assert!(audit.contains("unverified_lead"));
    assert!(audit.contains("PAST_LESSONS.md"));
    assert!(audit.contains("record-contest"));
    assert!(audit.contains("postmortem"));
    let poc = fs::read_to_string(project.join(".opencode/commands/poc.md")).expect("poc command");
    assert!(poc.contains("verify-poc"));
    assert!(poc.contains("unverified_lead"));
    assert!(project.join(".opencode/commands/audit.md").is_file());
    assert!(project.join(".opencode/commands/poc.md").is_file());
    let _ = fs::remove_dir_all(project);
    let _ = fs::remove_dir_all(home);
}

#[test]
fn init_gemini_merges_existing_settings() {
    let project = unique("gemini");
    let home = unique("gemini-home");
    fs::create_dir_all(project.join(".gemini")).expect("settings dir");
    fs::write(
        project.join(".gemini/settings.json"),
        r#"{"ui":{"theme":"dark"},"mcpServers":{"other":{"command":"x"}}}"#,
    )
    .expect("settings");
    let output = run_init(&project, &home, &["gemini"]);
    assert!(output.status.success(), "{output:?}");

    let settings = read_json(&project.join(".gemini/settings.json"));
    assert_eq!(settings["ui"]["theme"], "dark");
    assert_eq!(settings["mcpServers"]["other"]["command"], "x");
    assert_eq!(settings["mcpServers"]["solguard"]["command"], "solguard");
    assert_eq!(settings["mcpServers"]["solguard"]["args"][0], "mcp");
    assert_eq!(settings["mcpServers"]["solguard"]["trust"], true);

    let memory = fs::read_to_string(project.join("GEMINI.md")).expect("GEMINI.md");
    assert!(memory.contains("solguard_inspect_function"));
    assert!(memory.contains("solguard_verify_poc"));
    let _ = fs::remove_dir_all(project);
    let _ = fs::remove_dir_all(home);
}

#[test]
fn init_antigravity_writes_mcp_rules_and_workflow() {
    let project = unique("antigravity");
    let home = unique("antigravity-home");
    let output = run_init(&project, &home, &["antigravity"]);
    assert!(output.status.success(), "{output:?}");

    for path in [
        project.join(".agent/mcp_config.json"),
        project.join(".agents/mcp_config.json"),
    ] {
        let config = read_json(&path);
        let command = config["mcpServers"]["solguard"]["command"]
            .as_str()
            .expect("mcp command");
        assert!(
            command == "solguard" || Path::new(command).is_file(),
            "unexpected mcp command: {command}"
        );
        assert!(!command.starts_with(r"\\?\"));
        assert_eq!(config["mcpServers"]["solguard"]["args"][0], "mcp");
    }
    let rules = fs::read_to_string(project.join(".agent/rules/solguard-security.md"))
        .expect("security rules");
    for expected in [
        "README.md",
        "rounding rules",
        "1-2 target contracts",
        "CONFIRMED_POCS",
        "unverified_lead",
        "Sherlock/C4",
        "fixed timestamp",
        "totalDebt",
        "idleLiquidity",
        "_seizeCollateral",
        "maxBonus",
        "writeOffDebt",
        "eager parent/fallback",
        "zero-price",
        "CHAIN_CANDIDATES.md",
        "PAST_LESSONS.md",
        "record-contest",
        "postmortem",
        "ledger-stats",
        "coupled_state_anomaly",
        "Escalation-Before-Downgrade",
        "Guard-Bypass",
        "Scale-Break",
        "Spec-Violation",
        "verify-poc . --poc",
        "-vvvv",
        "-j 4",
        "solguard_scan",
        "solguard_attack_surface",
        "agent_handoff",
        "solguard_verify_poc",
        "vm.prank(owner)",
        "Ollama",
    ] {
        assert!(
            rules.contains(expected),
            "security rules missing `{expected}`"
        );
    }
    let workflow = fs::read_to_string(project.join(".agent/workflows/solidity-audit.md"))
        .expect("audit workflow");
    for expected in [
        "README.md",
        "rounding rules",
        "agent_handoff/PAST_LESSONS.md",
        "agent_handoff/SLICES.md",
        "record-contest",
        "postmortem",
        "ledger-stats",
        "1-2 contracts",
        "fixed-time IRM/sync",
        "_seizeCollateral",
        "partial liquidation portfolio health",
        "eager oracle parent/fallback evaluation",
        "realistic on-chain zero-price paths",
        "verify-poc . --poc",
        "unverified_lead",
        "Sherlock/C4",
        "-j 4",
        "solguard_call_graph",
        "solguard_attack_surface",
        "solguard_verify_poc",
        "CHAIN_CANDIDATES.md",
        "coupled_state_anomaly",
        "Escalation-Before-Downgrade",
        "Guard-Bypass",
        "Scale-Break",
        "Spec-Violation",
        "CenturionHypothesis_template.t.sol",
    ] {
        assert!(workflow.contains(expected), "workflow missing `{expected}`");
    }
    let _ = fs::remove_dir_all(project);
    let _ = fs::remove_dir_all(home);
}

#[test]
fn init_pre_commit_preserves_existing_hook() {
    let project = unique("precommit");
    let home = unique("precommit-home");
    let status = Command::new("git")
        .arg("init")
        .current_dir(&project)
        .status()
        .expect("git init");
    assert!(status.success());

    let hook = project.join(".git/hooks/pre-commit");
    fs::create_dir_all(hook.parent().expect("hooks dir")).expect("hooks");
    fs::write(&hook, "#!/bin/sh\necho user-hook\n").expect("existing hook");
    let output = run_init(&project, &home, &["pre-commit"]);
    assert!(output.status.success(), "{output:?}");

    let text = fs::read_to_string(&hook).expect("hook");
    assert!(text.contains("echo user-hook"));
    assert!(text.contains("solguard scan . --git-diff HEAD --profile ci --fail-on high"));
    assert!(text.contains("# >>> solguard pre-commit >>>"));
    assert!(text.starts_with("#!/bin/sh"));
    let _ = fs::remove_dir_all(project);
    let _ = fs::remove_dir_all(home);
}

#[test]
fn init_all_and_global_paths_work() {
    let project = unique("all");
    let home = unique("all-home");
    let status = Command::new("git")
        .arg("init")
        .current_dir(&project)
        .status()
        .expect("git init");
    assert!(status.success());

    let output = run_init(&project, &home, &["all"]);
    assert!(output.status.success(), "{output:?}");
    assert!(project.join("opencode.json").is_file());
    assert!(project.join(".gemini/settings.json").is_file());
    assert!(project.join(".agent/mcp_config.json").is_file());
    assert!(project.join(".git/hooks/pre-commit").is_file());

    let global_opencode = run_init(&project, &home, &["opencode", "--global"]);
    assert!(global_opencode.status.success(), "{global_opencode:?}");
    let global_gemini = run_init(&project, &home, &["gemini", "--global"]);
    assert!(global_gemini.status.success(), "{global_gemini:?}");
    assert!(home.join(".config/opencode/opencode.json").is_file());
    assert!(home.join(".config/opencode/AGENTS.md").is_file());
    assert!(home.join(".config/opencode/commands/audit.md").is_file());
    assert!(home.join(".gemini/settings.json").is_file());
    assert!(home.join(".gemini/GEMINI.md").is_file());

    let _ = fs::remove_dir_all(project);
    let _ = fs::remove_dir_all(home);
}
