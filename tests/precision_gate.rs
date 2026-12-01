//! Precision gate: compact real-world patterns that were previously reported
//! as false positives must stay clean, and context-dependent Yul pops must stay
//! out of the blocking CI profile.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/precision")
        .join(name)
}

fn scan(path: &Path, arguments: &[&str]) -> (Option<i32>, Value, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_solguard"))
        .arg("scan")
        .arg(path)
        .args(arguments)
        .output()
        .expect("run precision fixture");
    let report = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "{} did not return JSON: {error}\nstdout: {}\nstderr: {}",
            path.display(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (
        output.status.code(),
        report,
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn known_false_positive_patterns_stay_clean() {
    let fixtures = [
        "solady_yul.sol",
        "oz_reentrancy_guard.sol",
        "oz_erc721.sol",
        "uniswap_v4_router.sol",
        "safe_proxy_delegatecall.sol",
        "balance_snapshot.sol",
    ];

    for name in fixtures {
        let path = fixture(name);
        assert!(
            path.is_file(),
            "missing precision fixture: {}",
            path.display()
        );
        let (code, report, stderr) = scan(
            &path,
            &[
                "--format",
                "json",
                "--min-severity",
                "low",
                "--min-confidence",
                "low",
            ],
        );

        assert_eq!(code, Some(0), "{} produced findings: {stderr}", name);
        assert_eq!(
            report["summary"]["total"], 0,
            "{} must stay clean, findings: {}",
            name, report["findings"]
        );
    }
}

#[test]
fn contextual_yul_pop_is_medium_and_not_ci_blocking() {
    let path = fixture("intentional_yul_pop.sol");
    let (ci_code, ci, ci_stderr) = scan(&path, &["--format", "json", "--profile", "ci"]);
    assert_eq!(ci_code, Some(0), "CI must stay clean: {ci_stderr}");
    assert_eq!(ci["summary"]["total"], 0);

    let (audit_code, audit, audit_stderr) =
        scan(&path, &["--format", "json", "--profile", "audit"]);
    assert_eq!(
        audit_code,
        Some(1),
        "audit should see the pattern: {audit_stderr}"
    );
    assert_eq!(audit["summary"]["total"], 1);
    assert_eq!(audit["findings"][0]["rule_id"], "SOL-104");
    assert_eq!(audit["findings"][0]["confidence"], "medium");
}

#[test]
fn authorized_execute_counter_is_medium_and_not_ci_blocking() {
    let path = fixture("authorized_execute_counter.sol");
    let (ci_code, ci, ci_stderr) = scan(&path, &["--format", "json", "--profile", "ci"]);
    assert_eq!(ci_code, Some(0), "CI must stay clean: {ci_stderr}");
    assert_eq!(ci["summary"]["total"], 0);

    let (audit_code, audit, audit_stderr) =
        scan(&path, &["--format", "json", "--profile", "audit"]);
    assert_eq!(
        audit_code,
        Some(1),
        "audit should see the pattern: {audit_stderr}"
    );
    assert_eq!(audit["summary"]["total"], 1);
    assert_eq!(audit["findings"][0]["rule_id"], "SOL-107");
    assert_eq!(audit["findings"][0]["confidence"], "medium");
}

#[test]
fn workspace_path_hygiene_excludes_mocks_and_wake_fixtures() {
    let path = fixture("path_hygiene");
    let (code, report, stderr) = scan(
        &path,
        &[
            "--format",
            "json",
            "--min-severity",
            "low",
            "--min-confidence",
            "low",
        ],
    );
    assert_eq!(code, Some(0), "path hygiene scan failed: {stderr}");
    assert_eq!(report["files_scanned"], 1);
    assert_eq!(report["summary"]["total"], 0);
}
