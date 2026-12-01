//! Stage 10.2: SOL-138..SOL-140 end-to-end through the default registry.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn solguard() -> Command {
    Command::new(env!("CARGO_BIN_EXE_solguard"))
}

fn scan_project(name: &str, source: &str) -> (Option<i32>, Value, String, PathBuf) {
    let project =
        std::env::temp_dir().join(format!("solguard-stage102-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&project);
    std::fs::create_dir_all(project.join("src")).expect("project dir");
    std::fs::write(project.join("src/Test.sol"), source).expect("fixture");

    let output = solguard()
        .arg("scan")
        .arg(&project)
        .arg("--format")
        .arg("json")
        .output()
        .expect("failed to run solguard");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let report = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("invalid JSON: {error}\nstderr: {stderr}"));
    (output.status.code(), report, stderr, project)
}

fn counts(report: &Value) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for finding in report["findings"].as_array().expect("findings") {
        let rule = finding["rule_id"].as_str().expect("rule id").to_owned();
        *counts.entry(rule).or_default() += 1;
    }
    counts
}

fn assert_rule(code: Option<i32>, report: &Value, stderr: &str, rule: &str) {
    let counts = counts(report);
    assert_eq!(code, Some(1), "expected findings; stderr: {stderr}");
    assert_eq!(counts.get(rule).copied().unwrap_or(0), 1, "{counts:?}");
}

#[test]
fn read_only_reentrancy_is_reported_end_to_end() {
    let source = r#"
        pragma solidity ^0.8.20;
        contract Vault {
            uint256 public totalAssets;
            modifier nonReentrant() { _; }
            function withdraw(uint256 amount) external nonReentrant {
                (bool ok, ) = msg.sender.call{value: amount}("");
                require(ok, "call");
                totalAssets -= amount;
            }
            function getPrice() external view returns (uint256) {
                return totalAssets / 1e18;
            }
        }
        contract Consumer {
            Vault public vault;
            function price() external view returns (uint256) {
                return vault.getPrice();
            }
        }
    "#;
    let (code, report, stderr, project) = scan_project("readonly", source);
    assert_rule(code, &report, &stderr, "SOL-138");
    assert!(
        !counts(&report).contains_key("SOL-107"),
        "locked path must not duplicate SOL-107: {:?}",
        counts(&report)
    );
    let _ = std::fs::remove_dir_all(project);
}

#[test]
fn delegate_storage_collision_is_reported_end_to_end() {
    let source = r#"
        pragma solidity ^0.8.20;
        contract Impl {
            address public owner;
            uint256 public total;
            function ping() external {}
        }
        contract Proxy {
            Impl public implementation;
            address public admin;
            function forward(bytes calldata data) external payable {
                (bool ok, ) = implementation.delegatecall(data);
                require(ok, "delegate");
            }
        }
    "#;
    let (code, report, stderr, project) = scan_project("delegate", source);
    assert_rule(code, &report, &stderr, "SOL-139");
    let _ = std::fs::remove_dir_all(project);
}

#[test]
fn fee_on_transfer_is_reported_end_to_end() {
    let source = r#"
        pragma solidity ^0.8.20;
        interface IERC20 {
            function transferFrom(address from, address to, uint256 amount) external returns (bool);
        }
        contract Vault {
            mapping(address => uint256) public balances;
            function deposit(IERC20 token, uint256 amount) external {
                token.transferFrom(msg.sender, address(this), amount);
                balances[msg.sender] += amount;
            }
        }
    "#;
    let (code, report, stderr, project) = scan_project("fee", source);
    assert_rule(code, &report, &stderr, "SOL-140");
    let _ = std::fs::remove_dir_all(project);
}

#[test]
fn measured_balance_delta_stays_quiet() {
    let source = r#"
        pragma solidity ^0.8.20;
        interface IERC20 {
            function transferFrom(address from, address to, uint256 amount) external returns (bool);
            function balanceOf(address owner) external view returns (uint256);
        }
        contract Vault {
            mapping(address => uint256) public balances;
            modifier nonReentrant() { _; }
            function deposit(IERC20 token, uint256 amount) external nonReentrant {
                uint256 before = token.balanceOf(address(this));
                require(token.transferFrom(msg.sender, address(this), amount), "transfer");
                uint256 received = token.balanceOf(address(this)) - before;
                balances[msg.sender] += received;
            }
        }
    "#;
    let (code, report, stderr, project) = scan_project("fee-safe", source);
    assert_eq!(code, Some(0), "stderr: {stderr}");
    assert!(
        !counts(&report).contains_key("SOL-140"),
        "{:?}",
        counts(&report)
    );
    let _ = std::fs::remove_dir_all(project);
}
