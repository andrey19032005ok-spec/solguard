//! End-to-end CLI tests: real process, real JSON, parallel directory scan.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn analyzer() -> Command {
    Command::new(env!("CARGO_BIN_EXE_analyzer"))
}

fn manifest_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

fn scan_json(path: &Path) -> (Option<i32>, Value, String) {
    scan_json_with(path, &[])
}

fn scan_json_with(path: &Path, extra: &[&str]) -> (Option<i32>, Value, String) {
    let output = analyzer()
        .arg("scan")
        .arg(path)
        .arg("--format")
        .arg("json")
        .args(extra)
        .output()
        .expect("failed to run analyzer");

    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let report = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("invalid JSON: {error}\nstderr: {stderr}"));
    (output.status.code(), report, stderr)
}

#[test]
fn scans_directory_in_parallel_and_reports_all_rules() {
    let (code, report, stderr) = scan_json(&manifest_path("tests/fixtures/basic"));

    assert_eq!(code, Some(1), "expected findings; stderr: {stderr}");
    assert_eq!(report["files_scanned"], 2);
    assert_eq!(report["tool"], "solguard");

    let findings = report["findings"]
        .as_array()
        .expect("findings must be an array");
    let rules = findings
        .iter()
        .filter_map(|finding| finding["rule_id"].as_str())
        .collect::<BTreeSet<_>>();

    for expected in [
        "SOL-104", "SOL-105", "SOL-107", "SOL-115", "SOL-120", "SOL-121", "SOL-122", "SOL-123",
        "SOL-124", "SOL-125", "SOL-126", "SOL-127",
    ] {
        assert!(rules.contains(expected), "missing {expected} in {rules:?}");
    }

    let reentrancy = findings
        .iter()
        .filter(|finding| finding["rule_id"] == "SOL-107")
        .collect::<Vec<_>>();
    assert_eq!(reentrancy.len(), 2);
    assert!(reentrancy.iter().all(|finding| finding["secondary_spans"]
        .as_array()
        .is_some_and(|spans| spans.len() == 1)));

    let safe_findings = findings
        .iter()
        .filter(|finding| {
            finding["file"].as_str().is_some_and(|file| {
                Path::new(file)
                    .file_name()
                    .is_some_and(|name| name == "safe.sol")
            })
        })
        .count();
    assert_eq!(safe_findings, 0, "safe fixture must be clean");
}

#[test]
fn step62_detectors_are_registered_and_scan_end_to_end() {
    let (code, report, stderr) = scan_json(&manifest_path("tests/cases/step62.sol"));

    assert_eq!(code, Some(1), "expected findings; stderr: {stderr}");
    let rules = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(|finding| finding["rule_id"].as_str())
        .collect::<BTreeSet<_>>();
    for expected in ["SOL-128", "SOL-129", "SOL-130", "SOL-131", "SOL-132"] {
        assert!(rules.contains(expected), "missing {expected} in {rules:?}");
    }
}

#[test]
fn fail_on_controls_the_exit_code_by_severity() {
    let basic = manifest_path("tests/fixtures/basic");
    let (code, _, stderr) = scan_json_with(&basic, &["--fail-on", "critical"]);
    assert_eq!(code, Some(1), "critical findings must fail: {stderr}");
    let (code, _, stderr) = scan_json_with(&basic, &["--fail-on", "none"]);
    assert_eq!(code, Some(0), "none must never fail: {stderr}");

    let high_only = manifest_path("tests/cases/suppressed.sol");
    let (code, _, stderr) = scan_json_with(&high_only, &["--fail-on", "critical"]);
    assert_eq!(code, Some(0), "high-only must not fail critical: {stderr}");
    let (code, _, stderr) = scan_json_with(&high_only, &["--fail-on", "high"]);
    assert_eq!(code, Some(1), "high-only must fail high: {stderr}");
}

#[test]
fn profiles_and_confidence_control_the_finding_set() {
    let basic = manifest_path("tests/fixtures/basic");
    let (_, audit, _) = scan_json_with(&basic, &["--profile", "audit"]);
    let (_, default, _) = scan_json_with(&basic, &["--profile", "default"]);
    let (ci_code, ci, _) = scan_json_with(&basic, &["--profile", "ci"]);
    assert_eq!(ci_code, Some(1));
    assert_eq!(ci["summary"]["medium"], 0);
    assert!(ci["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .all(|finding| finding["confidence"] == "high"));
    assert!(default["summary"]["total"].as_u64() >= ci["summary"]["total"].as_u64());
    assert!(audit["summary"]["total"].as_u64() >= default["summary"]["total"].as_u64());

    let (_, high_confidence, _) = scan_json_with(
        &basic,
        &["--min-severity", "low", "--min-confidence", "high"],
    );
    assert!(high_confidence["summary"]["total"].as_u64() < audit["summary"]["total"].as_u64());
}

#[test]
fn suppression_targets_only_the_next_line_and_rule() {
    let (code, report, stderr) = scan_json(&manifest_path("tests/cases/suppressed.sol"));

    assert_eq!(
        code,
        Some(1),
        "expected one unsuppressed finding; stderr: {stderr}"
    );
    assert_eq!(report["summary"]["high"], 1);
    assert_eq!(report["summary"]["total"], 1);

    let finding = &report["findings"][0];
    assert_eq!(finding["rule_id"], "SOL-104");
    assert!(finding["line"].as_u64().is_some_and(|line| line > 0));
}

#[test]
fn foundry_workspace_inheritance_using_for_and_assembly() {
    let (code, report, stderr) = scan_json(&manifest_path("tests/fixtures/foundry_ws"));

    assert_eq!(code, Some(1), "expected findings; stderr: {stderr}");
    assert_eq!(
        report["files_scanned"], 1,
        "lib/ and test/ excluded by default"
    );

    let findings = report["findings"].as_array().expect("findings");
    let count = |rule: &str| {
        findings
            .iter()
            .filter(|finding| finding["rule_id"] == rule)
            .count()
    };

    // Direct Yul call + Yul call to SafeERC20-based pull(), and the two
    // ignored Yul calls. nonReentrant/onlyOwner inherited from lib keep
    // `guarded` and `protectedDelegate` clean; MathLib.max is not external.
    assert_eq!(count("SOL-107"), 2);
    assert_eq!(count("SOL-104"), 2);
    assert_eq!(count("SOL-120"), 1);
    assert_eq!(count("SOL-105"), 1);
    assert_eq!(count("SOL-121"), 0);
}

#[test]
fn include_flags_add_tests_and_libraries() {
    let fixture = manifest_path("tests/fixtures/foundry_ws");

    let (_, with_tests, _) = scan_json_with(&fixture, &["--include-tests"]);
    assert_eq!(with_tests["files_scanned"], 2);
    let has_test_finding = with_tests["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .any(|finding| {
            finding["file"].as_str().is_some_and(|file| {
                Path::new(file)
                    .file_name()
                    .is_some_and(|name| name == "AssemblyVault.t.sol")
            })
        });
    assert!(has_test_finding, "test file should be reported");

    let (_, with_libs, _) = scan_json_with(&fixture, &["--include-libs"]);
    assert!(
        with_libs["files_scanned"].as_u64().unwrap_or(0) >= 5,
        "lib/ files should be reported"
    );
}

#[test]
fn sarif_export_contains_regions_and_related_locations() {
    let output = analyzer()
        .arg("scan")
        .arg(manifest_path("tests/fixtures/basic"))
        .arg("--format")
        .arg("sarif")
        .output()
        .expect("run sarif scan");
    assert_eq!(output.status.code(), Some(1));

    let sarif: Value = serde_json::from_slice(&output.stdout).expect("valid SARIF JSON");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "solguard");

    let results = sarif["runs"][0]["results"].as_array().expect("results");
    assert_eq!(results.len(), 17);
    assert_eq!(results[0]["properties"]["precision"], "high");
    assert!(results
        .iter()
        .any(|result| result["properties"]["precision"] == "medium"));

    let reentrancy = results
        .iter()
        .find(|result| result["ruleId"] == "SOL-107")
        .expect("reentrancy result");
    assert_eq!(reentrancy["level"], "error");
    assert_eq!(
        reentrancy["relatedLocations"]
            .as_array()
            .expect("related locations")
            .len(),
        1
    );
    let region = &reentrancy["locations"][0]["physicalLocation"]["region"];
    assert!(region["startLine"].as_u64().is_some_and(|line| line > 0));
    assert!(region["startColumn"]
        .as_u64()
        .is_some_and(|column| column > 0));
    let uri = reentrancy["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        .as_str()
        .expect("uri");
    assert!(uri.ends_with("unsafe.sol"), "uri: {uri}");
}

#[test]
fn markdown_export_contains_audit_report_sections() {
    let output = analyzer()
        .arg("scan")
        .arg(manifest_path("tests/fixtures/basic"))
        .arg("--format")
        .arg("markdown")
        .output()
        .expect("run markdown scan");
    assert_eq!(output.status.code(), Some(1));
    let markdown = String::from_utf8_lossy(&output.stdout);
    assert!(markdown.contains("# SolGuard Security Audit"));
    assert!(markdown.contains("## Executive Summary"));
    assert!(markdown.contains("### Severity Distribution"));
    assert!(markdown.contains("#### Code Context"));
    assert!(markdown.contains("**Call graph:**"));
    assert!(markdown.contains(">>"));
    assert!(markdown.contains("!!"));
}
