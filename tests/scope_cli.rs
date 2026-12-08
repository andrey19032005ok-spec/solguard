use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn project(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "solguard-scope-cli-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("src")).expect("src");
    fs::write(
        root.join("foundry.toml"),
        "[profile.default]\nsrc = \"src\"\ntest = \"test\"\n",
    )
    .expect("foundry");
    fs::write(
        root.join("src/InScope.sol"),
        "pragma solidity ^0.8.20; contract InScope { function f() external view { require(tx.origin == msg.sender); } }",
    )
    .expect("in scope");
    fs::write(
        root.join("src/OutOfScope.sol"),
        "pragma solidity ^0.8.20; contract OutOfScope { function f() external view { require(tx.origin == msg.sender); } }",
    )
    .expect("out of scope");
    fs::write(
        root.join("scope.txt"),
        "# contest scope\n\nsrc/InScope.sol\n",
    )
    .expect("scope");
    root
}

#[test]
fn scan_scope_file_filters_findings() {
    let root = project("scan");
    let output = Command::new(env!("CARGO_BIN_EXE_solguard"))
        .args([
            "scan",
            root.to_str().expect("root"),
            "--scope-file",
            root.join("scope.txt").to_str().expect("scope"),
            "--format",
            "json",
            "--profile",
            "audit",
        ])
        .output()
        .expect("run scan");
    assert!(
        matches!(output.status.code(), Some(0) | Some(1)),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("json");
    let findings = report["findings"].as_array().expect("findings");
    assert!(!findings.is_empty(), "expected an in-scope finding");
    assert!(findings.iter().all(|finding| {
        finding["file"]
            .as_str()
            .is_some_and(|file| file.contains("InScope.sol"))
    }));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn surface_scope_file_filters_contracts() {
    let root = project("surface");
    let output = Command::new(env!("CARGO_BIN_EXE_solguard"))
        .args([
            "surface",
            root.to_str().expect("root"),
            "--scope-file",
            root.join("scope.txt").to_str().expect("scope"),
            "--format",
            "json",
        ])
        .output()
        .expect("run surface");
    assert!(
        matches!(output.status.code(), Some(0) | Some(1)),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("json");
    let contracts = report["contracts"].as_array().expect("contracts");
    assert_eq!(contracts.len(), 1);
    assert_eq!(contracts[0]["name"], "InScope");
    let _ = fs::remove_dir_all(root);
}
