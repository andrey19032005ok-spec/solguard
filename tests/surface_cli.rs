//! Stage 15.1: attack-surface CLI integration tests.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn analyzer() -> Command {
    Command::new(env!("CARGO_BIN_EXE_solguard"))
}

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/surface")
}

fn surface_json(args: &[&str]) -> (Value, String) {
    let output = analyzer()
        .arg("surface")
        .args(args)
        .output()
        .expect("failed to run surface");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success(),
        "surface failed: {stderr}\nstdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("invalid JSON: {error}\nstderr: {stderr}"));
    (report, stderr)
}

#[test]
fn surface_json_contains_state_value_and_access_matrices() {
    let (report, _) = surface_json(&[
        fixture().to_str().expect("fixture path"),
        "--contract",
        "Vault",
    ]);

    assert_eq!(report["schema_version"], "1.0");
    assert_eq!(report["project"]["contracts_analyzed"], 1);
    assert_eq!(report["contracts"][0]["name"], "Vault");

    let contract = &report["contracts"][0];
    let owner = contract["state_variables"]
        .as_array()
        .expect("state variables")
        .iter()
        .find(|variable| variable["name"] == "owner")
        .expect("owner variable");
    assert!(owner["anomalies"]
        .as_array()
        .expect("anomalies")
        .iter()
        .any(|anomaly| anomaly["kind"] == "unprotected_writer"));

    let set_owner = owner["writers"]
        .as_array()
        .expect("writers")
        .iter()
        .find(|writer| writer["function"] == "setOwner")
        .expect("setOwner writer");
    assert_eq!(set_owner["direct"], false);
    assert_eq!(set_owner["via"], serde_json::json!(["_setOwner"]));

    let deposit = contract["entry_points"]
        .as_array()
        .expect("entry points")
        .iter()
        .find(|entry| entry["function"] == "deposit")
        .expect("deposit entry");
    assert_eq!(deposit["payable"], true);
    assert!(deposit["reasons"]
        .as_array()
        .expect("reasons")
        .iter()
        .any(|reason| reason == "token_transfer"));

    let roles = contract["access_control"]["privileged"]
        .as_array()
        .expect("privileged roles");
    assert!(roles.iter().any(|role| role["role"] == "onlyOwner"));
    assert!(contract["access_control"]["setters_missing_sanity_checks"]
        .as_array()
        .expect("setter checks")
        .iter()
        .any(|check| check["function"] == "setFee"));
}

#[test]
fn surface_markdown_is_auditor_readable() {
    let output = analyzer()
        .arg("surface")
        .arg(fixture())
        .arg("--contract")
        .arg("Vault")
        .arg("--format")
        .arg("markdown")
        .output()
        .expect("failed to run surface markdown");
    assert!(output.status.success());
    let markdown = String::from_utf8_lossy(&output.stdout);
    for expected in [
        "# SolGuard attack surface",
        "State mutation matrix",
        "Entry points",
        "Access control",
        "onlyOwner",
        "unprotected_writer",
    ] {
        assert!(
            markdown.contains(expected),
            "missing {expected}:\n{markdown}"
        );
    }
}

#[test]
fn surface_accepts_a_single_solidity_file() {
    let file = fixture().join("src/Vault.sol");
    let (report, _) = surface_json(&[file.to_str().expect("file path"), "--contract", "Vault"]);
    assert_eq!(report["contracts"][0]["name"], "Vault");
    assert!(report["project"]["files_analyzed"].as_u64().unwrap_or(0) >= 1);
}

#[test]
fn surface_unknown_contract_is_an_empty_report_with_warning() {
    let (report, _) = surface_json(&[
        fixture().to_str().expect("fixture path"),
        "--contract",
        "MissingContract",
    ]);
    assert_eq!(report["contracts"].as_array().expect("contracts").len(), 0);
    let warnings = report["warnings"].as_array().expect("warnings");
    assert!(!warnings.is_empty());
}
