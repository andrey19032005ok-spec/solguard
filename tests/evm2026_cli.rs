//! Stage 8.2: SOL-133..SOL-135 end-to-end, including the SOL-115 split.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn analyzer() -> Command {
    Command::new(env!("CARGO_BIN_EXE_solguard"))
}

fn manifest_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

fn scan(path: &Path) -> (Option<i32>, Value, String) {
    let output = analyzer()
        .arg("scan")
        .arg(path)
        .arg("--format")
        .arg("json")
        .arg("--profile")
        .arg("audit")
        .output()
        .expect("failed to run analyzer");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let report = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("invalid JSON: {error}\nstderr: {stderr}"));
    (output.status.code(), report, stderr)
}

#[test]
fn evm2026_detectors_are_registered_and_split_from_sol115() {
    let (code, report, stderr) = scan(&manifest_path("tests/cases/evm2026.sol"));
    assert_eq!(code, Some(1), "expected findings; stderr: {stderr}");

    let mut counts = BTreeMap::<String, usize>::new();
    for finding in report["findings"].as_array().expect("findings") {
        let rule = finding["rule_id"].as_str().expect("rule id").to_owned();
        *counts.entry(rule).or_default() += 1;
    }

    assert_eq!(counts.get("SOL-133").copied().unwrap_or(0), 1, "{counts:?}");
    assert_eq!(counts.get("SOL-134").copied().unwrap_or(0), 2, "{counts:?}");
    assert_eq!(counts.get("SOL-135").copied().unwrap_or(0), 2, "{counts:?}");
    assert_eq!(counts.get("SOL-115").copied().unwrap_or(0), 1, "{counts:?}");
}

#[test]
fn evm2026_detectors_stay_quiet_on_authenticated_callbacks_and_bounded_deadlines() {
    let project =
        std::env::temp_dir().join(format!("solguard-evm2026-safe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&project);
    std::fs::create_dir_all(&project).expect("project dir");
    let source = r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Safe {
    address public poolManager;
    uint256 public total;

    modifier onlyPoolManager() {
        require(msg.sender == poolManager, "not pool");
        _;
    }

    function unlockCallback(bytes calldata data) external onlyPoolManager returns (bytes memory) {
        total += 1;
        return data;
    }

    function bounded(uint256 deadline) external view returns (uint256) {
        require(deadline < type(uint256).max, "bounded");
        return deadline;
    }
}
"#;
    let path = project.join("Safe.sol");
    std::fs::write(&path, source).expect("fixture");

    let (code, report, stderr) = scan(&path);
    assert_eq!(code, Some(0), "stderr: {stderr}");
    let rules = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(|finding| finding["rule_id"].as_str())
        .collect::<Vec<_>>();
    assert!(
        !rules
            .iter()
            .any(|rule| matches!(*rule, "SOL-133" | "SOL-134" | "SOL-135")),
        "unexpected EVM-2026 finding: {rules:?}"
    );

    let _ = std::fs::remove_dir_all(&project);
}
