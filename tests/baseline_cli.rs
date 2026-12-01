//! Baseline behavior: shifting code down must not resurrect known findings.

use std::cell::Cell;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

thread_local! {
    static COUNTER: Cell<u64> = const { Cell::new(0) };
}

fn temp_dir(name: &str) -> PathBuf {
    let nonce = COUNTER.with(|counter| {
        let value = counter.get() + 1;
        counter.set(value);
        value
    });
    let dir = std::env::temp_dir().join(format!(
        "solguard-step5-{name}-{}-{nonce}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn scan_json(path: &PathBuf, extra: &[&str]) -> (Option<i32>, Value, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_solguard"))
        .arg("scan")
        .arg(path)
        .args(extra)
        .arg("--format")
        .arg("json")
        .output()
        .expect("run analyzer");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "invalid JSON: {error}\nstdout: {}\nstderr: {stderr}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    (output.status.code(), value, stderr)
}

#[test]
fn baseline_survives_blank_lines_and_line_shift() {
    let dir = temp_dir("baseline");
    let file = dir.join("Vault.sol");
    let baseline = dir.join("baseline.json");
    let source = r#"pragma solidity ^0.8.20;
contract Vault {
    address public owner;
    function auth() external view {
        require(tx.origin == owner, "not owner");
    }
}
"#;
    fs::write(&file, source).expect("write source");

    let (code, report, stderr) = scan_json(
        &file,
        &["--save-baseline", baseline.to_str().expect("baseline path")],
    );
    assert_eq!(code, Some(1), "stderr: {stderr}");
    assert_eq!(report["summary"]["total"], 1);
    assert!(baseline.is_file());
    let baseline_text = fs::read_to_string(&baseline).expect("baseline");
    assert!(baseline_text.contains("SOL-115"));

    let shifted = format!("\n\n\n\n{source}");
    fs::write(&file, shifted).expect("write shifted source");

    let (code, report, stderr) = scan_json(
        &file,
        &["--baseline", baseline.to_str().expect("baseline path")],
    );
    assert_eq!(code, Some(0), "stderr: {stderr}");
    assert_eq!(report["summary"]["total"], 0);

    let _ = fs::remove_dir_all(&dir);
}
