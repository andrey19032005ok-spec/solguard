//! Stage 11.3: rounding/precision fixture with positive and negative cases.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn manifest_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

fn scan(path: &Path) -> (Option<i32>, Value, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_solguard"))
        .arg("scan")
        .arg(path)
        .arg("--format")
        .arg("json")
        .arg("--profile")
        .arg("audit")
        .output()
        .expect("run solguard");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let report = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("invalid JSON: {error}\nstderr: {stderr}"));
    (output.status.code(), report, stderr)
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
fn rounding_fixture_flags_only_the_wrong_contracts() {
    let (code, report, stderr) = scan(&manifest_path("tests/cases/step11_rounding.sol"));
    assert_eq!(code, Some(1), "expected findings; stderr: {stderr}");
    let counts = counts(&report);
    assert_eq!(counts.get("SOL-141").copied().unwrap_or(0), 2, "{counts:?}");
    assert_eq!(counts.get("SOL-142").copied().unwrap_or(0), 2, "{counts:?}");
    assert_eq!(counts.get("SOL-143").copied().unwrap_or(0), 2, "{counts:?}");

    let findings = report["findings"].as_array().expect("findings");
    for finding in findings {
        let rule = finding["rule_id"].as_str().unwrap_or_default();
        let description = finding["description"].as_str().unwrap_or_default();
        match rule {
            "SOL-141" => {
                assert!(description.contains("WrongRounding"), "{description}");
                assert!(!description.contains("CorrectRounding"), "{description}");
            }
            "SOL-142" => {
                assert!(description.contains("ScalingBad"), "{description}");
                assert!(!description.contains("ScalingSafe"), "{description}");
            }
            "SOL-143" => {
                assert!(
                    description.contains("FeeBad") || description.contains("IndexBad"),
                    "{description}"
                );
                assert!(!description.contains("FeeSafe"), "{description}");
                assert!(!description.contains("IndexSafe"), "{description}");
            }
            _ => {}
        }
    }
}
