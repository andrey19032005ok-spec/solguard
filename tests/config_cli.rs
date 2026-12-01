//! solguard.toml discovery and rule/path filtering.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "solguard-config-{}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).expect("mk src");
    fs::create_dir_all(dir.join("ignored")).expect("mk ignored");
    dir
}

fn scan(path: &PathBuf) -> (Option<i32>, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_analyzer"))
        .arg("scan")
        .arg(path)
        .arg("--format")
        .arg("json")
        .output()
        .expect("analyzer");
    let value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "bad json: {error}\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    (output.status.code(), value)
}

#[test]
fn solguard_toml_applies_min_severity_disabled_rules_and_excludes() {
    let dir = temp_dir();
    fs::write(
        dir.join("solguard.toml"),
        r#"
min_severity = "high"
disabled_rules = ["SOL-104"]
exclude_paths = ["ignored"]
"#,
    )
    .expect("config");
    fs::write(
        dir.join("src/Vault.sol"),
        r#"pragma solidity ^0.8.20;
contract Vault {
    function auth() external view { require(tx.origin == address(1), "x"); }
    function pay(address payable to) external { to.send(1); }
    function medium() external view returns (uint256) { return (block.timestamp % 10); }
}
"#,
    )
    .expect("source");
    fs::write(
        dir.join("ignored/Bad.sol"),
        "pragma solidity ^0.8.20; contract Bad { function f() external { selfdestruct(payable(msg.sender)); } }",
    )
    .expect("ignored");

    let (code, report) = scan(&dir);
    assert_eq!(code, Some(1));
    assert_eq!(report["files_scanned"], 1);
    let rules = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|finding| finding["rule_id"].as_str().unwrap_or(""))
        .collect::<Vec<_>>();
    assert!(rules.contains(&"SOL-115"));
    assert!(!rules.contains(&"SOL-104"));
    assert!(!rules.contains(&"SOL-123"));
    assert!(!rules.contains(&"SOL-105"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn profile_presets_control_severity_and_confidence() {
    let dir = temp_dir();
    let source = r#"pragma solidity ^0.8.20;
contract Vault {
    address owner;
    function auth() external view { require(tx.origin == owner, "x"); }
    function medium(uint256 amount, uint256 denominator, uint256 multiplier)
        external pure returns (uint256) { return (amount / denominator) * multiplier; }
}
"#;
    fs::write(dir.join("src/Vault.sol"), source).expect("source");

    fs::write(dir.join("solguard.toml"), "profile = \"ci\"\n").expect("ci config");
    let (code, report) = scan(&dir);
    assert_eq!(code, Some(1));
    assert_eq!(report["summary"]["total"], 1);
    assert_eq!(report["findings"][0]["rule_id"], "SOL-115");
    assert_eq!(report["findings"][0]["confidence"], "high");

    fs::write(dir.join("solguard.toml"), "profile = \"audit\"\n").expect("audit config");
    let (_, report) = scan(&dir);
    assert_eq!(report["summary"]["total"], 2);

    fs::write(dir.join("solguard.toml"), "min_confidence = \"high\"\n").expect("confidence config");
    let (_, report) = scan(&dir);
    assert_eq!(report["summary"]["total"], 1);
    assert_eq!(report["findings"][0]["confidence"], "high");

    let _ = fs::remove_dir_all(&dir);
}
