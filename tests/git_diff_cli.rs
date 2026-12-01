//! Stage 8.1: `--git-diff` only reports findings that touch changed lines.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

fn analyzer() -> Command {
    Command::new(env!("CARGO_BIN_EXE_analyzer"))
}

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("failed to run git {args:?}: {error}"));
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn commit(dir: &Path, message: &str) {
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-m", message]);
}

fn temp_repo(name: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "solguard-git-diff-{name}-{}-{stamp}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp repo");
    git(&dir, &["init", "--quiet"]);
    git(&dir, &["config", "user.email", "test@solguard.invalid"]);
    git(&dir, &["config", "user.name", "SolGuard Test"]);
    dir
}

fn scan(dir: &Path, extra: &[&str]) -> (Option<i32>, Option<Value>, String) {
    let output = analyzer()
        .arg("scan")
        .arg(dir)
        .arg("--format")
        .arg("json")
        .args(extra)
        .output()
        .expect("failed to run analyzer");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let report = if output.stdout.is_empty() {
        None
    } else {
        Some(
            serde_json::from_slice(&output.stdout)
                .unwrap_or_else(|error| panic!("invalid JSON: {error}\nstderr: {stderr}")),
        )
    };
    (output.status.code(), report, stderr)
}

fn findings(report: &Value) -> &Vec<Value> {
    report["findings"].as_array().expect("findings array")
}

const LEGACY_GUARD: &str = r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Legacy {
    address public owner;

    function oldGuard() external view returns (bool) {
        return tx.origin == owner;
    }
}
"#;

const SAFE_CONTRACT: &str = r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Safe {
    function value() external pure returns (uint256) {
        return 1;
    }
}
"#;

#[test]
fn ignores_existing_technical_debt() {
    let dir = temp_repo("ignore-old");
    fs::write(dir.join("Legacy.sol"), LEGACY_GUARD).expect("Legacy.sol");
    fs::write(dir.join("Safe.sol"), SAFE_CONTRACT).expect("Safe.sol");
    commit(&dir, "base");

    fs::write(
        dir.join("Safe.sol"),
        format!("{SAFE_CONTRACT}\n// touched by the pull request\n"),
    )
    .expect("touch Safe.sol");

    let (code, report, stderr) = scan(&dir, &["--git-diff", "HEAD"]);
    let report = report.expect("JSON report");
    assert_eq!(code, Some(0), "stderr: {stderr}");
    assert!(
        findings(&report).is_empty(),
        "unchanged legacy debt must be filtered: {:?}",
        findings(&report)
    );
}

#[test]
fn reports_only_the_new_bug() {
    let dir = temp_repo("new-bug");
    fs::write(dir.join("Legacy.sol"), LEGACY_GUARD).expect("Legacy.sol");
    commit(&dir, "base");

    let updated = LEGACY_GUARD.replace(
        "    function oldGuard() external view returns (bool) {\n        return tx.origin == owner;\n    }\n}",
        "    function oldGuard() external view returns (bool) {\n        return tx.origin == owner;\n    }\n\n    function newGuard() external view returns (bool) {\n        return tx.origin == owner;\n    }\n}",
    );
    assert_ne!(updated, LEGACY_GUARD, "fixture replacement must apply");
    fs::write(dir.join("Legacy.sol"), updated).expect("append new bug");

    let (code, report, stderr) = scan(&dir, &["--git-diff", "HEAD"]);
    let report = report.expect("JSON report");
    assert_eq!(code, Some(1), "stderr: {stderr}");

    let findings = findings(&report);
    assert_eq!(findings.len(), 1, "only the new bug: {findings:?}");
    assert_eq!(findings[0]["rule_id"], "SOL-115");
    assert!(
        findings[0]["line"].as_u64().unwrap_or(0) > 7,
        "the old guard above must be ignored: {findings:?}"
    );
}

#[test]
fn keeps_findings_when_only_a_secondary_span_changed() {
    let dir = temp_repo("secondary-span");
    let base = r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public balances;

    function withdraw(address payable to) external {
        (bool ok, ) = to.call{value: balances[msg.sender]}("");
        require(ok, "failed");
    }
}
"#;
    fs::write(dir.join("Vault.sol"), base).expect("Vault.sol");
    commit(&dir, "base");

    let updated = base.replace(
        "        require(ok, \"failed\");\n    }",
        "        require(ok, \"failed\");\n        balances[msg.sender] = 0;\n    }",
    );
    assert_ne!(updated, base, "fixture replacement must apply");
    fs::write(dir.join("Vault.sol"), updated).expect("add state write");

    let (code, report, stderr) = scan(&dir, &["--git-diff", "HEAD"]);
    let report = report.expect("JSON report");
    assert_eq!(code, Some(1), "stderr: {stderr}");

    let reentrancy = findings(&report)
        .iter()
        .find(|finding| finding["rule_id"] == "SOL-107")
        .unwrap_or_else(|| panic!("SOL-107 must survive via its secondary span: {report:?}"));
    let spans = reentrancy["secondary_spans"]
        .as_array()
        .expect("secondary spans");
    assert_eq!(spans.len(), 1, "one state-write location");
    assert!(
        spans[0]["line"].as_u64().unwrap_or(0) > reentrancy["line"].as_u64().unwrap_or(0),
        "the changed write must be the secondary span"
    );
}

#[test]
fn unknown_revision_is_an_analysis_error() {
    let dir = temp_repo("bad-rev");
    fs::write(dir.join("Safe.sol"), SAFE_CONTRACT).expect("Safe.sol");
    commit(&dir, "base");

    let (code, report, stderr) = scan(&dir, &["--git-diff", "nonexistent_branch_123"]);
    assert_eq!(code, Some(2), "stderr: {stderr}");
    assert!(report.is_none(), "no report on an invalid revision");
    assert!(
        stderr.contains("nonexistent_branch_123"),
        "stderr must name the bad revision: {stderr}"
    );
}
