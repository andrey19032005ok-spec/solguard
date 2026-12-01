//! Stage 11.2: SOL-141..SOL-143 end-to-end through the default registry.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn solguard() -> Command {
    Command::new(env!("CARGO_BIN_EXE_solguard"))
}

fn scan_project(name: &str, source: &str) -> (Option<i32>, Value, String, PathBuf) {
    let project =
        std::env::temp_dir().join(format!("solguard-stage112-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&project);
    std::fs::create_dir_all(project.join("src")).expect("project dir");
    std::fs::write(project.join("src/Test.sol"), source).expect("fixture");

    let output = solguard()
        .arg("scan")
        .arg(&project)
        .arg("--format")
        .arg("json")
        .arg("--profile")
        .arg("audit")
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

#[test]
fn wrong_rounding_direction_is_reported_end_to_end() {
    let source = r#"
        pragma solidity ^0.8.20;
        library Math {
            function mulDivUp(uint256 a, uint256 b, uint256 c) internal pure returns (uint256) {
                return (a * b + c - 1) / c;
            }
        }
        contract Vault {
            uint256 public supply;
            uint256 public assets;
            function totalSupply() public view returns (uint256) { return supply; }
            function totalAssets() public view returns (uint256) { return assets; }
            function deposit(uint256 amount, address) external returns (uint256 shares) {
                shares = Math.mulDivUp(amount, totalSupply(), totalAssets());
            }
        }
    "#;
    let (code, report, stderr, project) = scan_project("rounding", source);
    assert_eq!(code, Some(1), "expected findings; stderr: {stderr}");
    let counts = counts(&report);
    assert!(
        counts.get("SOL-141").copied().unwrap_or(0) >= 1,
        "{counts:?}"
    );
    let _ = std::fs::remove_dir_all(project);
}

#[test]
fn decimal_scaling_is_reported_end_to_end() {
    let source = r#"
        pragma solidity ^0.8.20;
        contract Router {
            uint256 public reserve;
            function swapExactOut(uint256 amountOut, uint256 scale)
                external returns (uint256 amountIn)
            {
                amountIn = amountOut / scale;
                reserve += amountIn;
            }
        }
    "#;
    let (code, report, stderr, project) = scan_project("scaling", source);
    assert_eq!(code, Some(1), "expected findings; stderr: {stderr}");
    let counts = counts(&report);
    assert!(
        counts.get("SOL-142").copied().unwrap_or(0) >= 1,
        "{counts:?}"
    );
    let _ = std::fs::remove_dir_all(project);
}

#[test]
fn zero_truncation_fee_is_reported_end_to_end() {
    let source = r#"
        pragma solidity ^0.8.20;
        interface IERC20 {
            function transfer(address to, uint256 amount) external returns (bool);
        }
        contract FeeVault {
            IERC20 public token;
            uint256 public feeBps = 30;
            function withdraw(uint256 amount) external {
                uint256 fee = amount * feeBps / 10000;
                token.transfer(msg.sender, amount - fee);
            }
        }
    "#;
    let (code, report, stderr, project) = scan_project("zero", source);
    assert_eq!(code, Some(1), "expected findings; stderr: {stderr}");
    let counts = counts(&report);
    assert!(
        counts.get("SOL-143").copied().unwrap_or(0) >= 1,
        "{counts:?}"
    );
    let _ = std::fs::remove_dir_all(project);
}

#[test]
fn safe_rounding_scaling_and_guards_stay_quiet() {
    let source = r#"
        pragma solidity ^0.8.20;
        library Math {
            function mulDivDown(uint256 a, uint256 b, uint256 c) internal pure returns (uint256) {
                return a * b / c;
            }
            function mulDivUp(uint256 a, uint256 b, uint256 c) internal pure returns (uint256) {
                return (a * b + c - 1) / c;
            }
        }
        contract Safe {
            uint256 public supply;
            uint256 public assets;
            uint256 public decimals;
            uint256 public index;
            uint256 public totalSupply;
            uint256 public lastUpdateTimestamp;
            mapping(address => uint256) public debt;

            function totalAssets() public view returns (uint256) { return assets; }
            function totalSupplyView() public view returns (uint256) { return supply; }

            function deposit(uint256 amount, address) external returns (uint256 shares) {
                shares = Math.mulDivDown(amount, totalSupplyView(), totalAssets());
            }
            function withdraw(uint256 amount, address, address) external returns (uint256 shares) {
                shares = Math.mulDivUp(amount, totalSupplyView(), totalAssets());
            }
            function borrow(uint256 amount) external {
                uint256 scaled = amount / (10 ** (18 - decimals));
                require(scaled > 0, "dust");
                debt[msg.sender] = scaled;
            }
            function update(uint256 reward) external {
                uint256 increment = (reward * 1e18) / totalSupply;
                require(increment > 0, "dust");
                index += increment;
                lastUpdateTimestamp = block.timestamp;
            }
        }
    "#;
    let (_code, report, _stderr, project) = scan_project("safe", source);
    let counts = counts(&report);
    for rule in ["SOL-141", "SOL-142", "SOL-143"] {
        assert_eq!(counts.get(rule).copied().unwrap_or(0), 0, "{counts:?}");
    }
    let _ = std::fs::remove_dir_all(project);
}
