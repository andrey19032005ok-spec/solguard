//! Stage 12.4: CLI coverage for upgrade diffing across files and git revisions.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};

static NEXT_PROJECT: AtomicU64 = AtomicU64::new(0);

const V1: &str = r#"
pragma solidity ^0.8.20;

contract Vault {
    address public owner;
    uint256 public total;
    uint256[48] private __gap;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function withdraw() external onlyOwner {}
}
"#;

const V2: &str = r#"
pragma solidity ^0.8.20;

contract Vault {
    address public owner;
    uint128 public total;
    uint256 public extra;
    uint256[47] private __gap;

    function withdraw() external {}

    function sweep() external {}
}
"#;

fn project(name: &str) -> PathBuf {
    let id = NEXT_PROJECT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "solguard-upgrade-cli-{name}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).expect("src");
    fs::write(
        dir.join("foundry.toml"),
        "[profile.default]\nsrc = \"src\"\ntest = \"test\"\nlibs = [\"lib\"]\n",
    )
    .expect("foundry.toml");
    dir
}

fn run(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_solguard"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run solguard")
}

#[test]
fn diff_upgrade_compares_two_files_and_reports_json() {
    let dir = project("files");
    fs::write(dir.join("src/VaultV1.sol"), V1).expect("v1");
    fs::write(dir.join("src/VaultV2.sol"), V2).expect("v2");

    let output = run(
        &dir,
        &[
            "diff-upgrade",
            "src/VaultV1.sol",
            "src/VaultV2.sol",
            "--contract",
            "Vault",
            "--format",
            "json",
        ],
    );
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("json report");
    assert_eq!(report["contract"], "Vault");
    assert_eq!(report["compatible"], false);
    assert!(report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["kind"] == "STORAGE_COLLISION"
            && finding["variable"] == "total"
            && finding["new_type"] == "uint128"));
    assert!(report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["kind"] == "AUTH_REMOVED" && finding["function"] == "withdraw()"));
    assert!(report["new_public_functions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|function| function["signature"] == "sweep()"));
    assert_eq!(report["storage"]["old"][0]["slot"], 0);
    assert_eq!(report["storage"]["new"][0]["slot"], 0);

    let pretty = run(
        &dir,
        &[
            "diff-upgrade",
            "src/VaultV1.sol",
            "src/VaultV2.sol",
            "--contract",
            "Vault",
        ],
    );
    assert!(pretty.status.success());
    let text = String::from_utf8_lossy(&pretty.stdout);
    assert!(text.contains("STORAGE_COLLISION"));
    assert!(text.contains("AUTH_REMOVED"));

    let _ = fs::remove_dir_all(&dir);
}

fn git(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run git")
}

#[test]
fn diff_upgrade_reads_git_revisions() {
    let dir = project("git");
    let init = git(&dir, &["init"]);
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    fs::write(dir.join("src/Vault.sol"), V1).expect("v1");
    assert!(git(&dir, &["add", "."]).status.success());
    let first = git(
        &dir,
        &[
            "-c",
            "user.name=SolGuard Test",
            "-c",
            "user.email=test@solguard.invalid",
            "commit",
            "-m",
            "v1",
        ],
    );
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    fs::write(dir.join("src/Vault.sol"), V2).expect("v2");
    assert!(git(&dir, &["add", "."]).status.success());
    let second = git(
        &dir,
        &[
            "-c",
            "user.name=SolGuard Test",
            "-c",
            "user.email=test@solguard.invalid",
            "commit",
            "-m",
            "v2",
        ],
    );
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );

    let output = run(
        &dir,
        &[
            "diff-upgrade",
            "--from",
            "HEAD~1:src/Vault.sol",
            "--to",
            "HEAD:src/Vault.sol",
            "--format",
            "json",
        ],
    );
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("json report");
    assert_eq!(report["old"]["input"], "HEAD~1:src/Vault.sol");
    assert_eq!(report["new"]["contract"], "Vault");
    assert!(report["findings"].as_array().unwrap().len() >= 2);

    let status = git(&dir, &["worktree", "list", "--porcelain"]);
    assert!(status.status.success());
    let worktrees = String::from_utf8_lossy(&status.stdout);
    assert_eq!(worktrees.matches("worktree ").count(), 1, "{worktrees}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn diff_upgrade_requires_two_sides() {
    let dir = project("usage");
    let output = run(&dir, &["diff-upgrade", "src/VaultV1.sol"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("provide two files"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn diff_upgrade_rejects_unknown_contract() {
    let dir = project("contract");
    fs::write(dir.join("src/VaultV1.sol"), V1).expect("v1");
    fs::write(dir.join("src/VaultV2.sol"), V2).expect("v2");
    let output = run(
        &dir,
        &[
            "diff-upgrade",
            "src/VaultV1.sol",
            "src/VaultV2.sol",
            "--contract",
            "Missing",
        ],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("not found"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn output_is_stable_json_shape() {
    let dir = project("shape");
    fs::write(dir.join("src/VaultV1.sol"), V1).expect("v1");
    fs::write(dir.join("src/VaultV2.sol"), V2).expect("v2");
    let output = run(
        &dir,
        &[
            "diff-upgrade",
            "src/VaultV1.sol",
            "src/VaultV2.sol",
            "--json",
        ],
    );
    assert!(output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).expect("json");
    for key in [
        "contract",
        "old",
        "new",
        "compatible",
        "summary",
        "findings",
        "storage",
        "new_public_functions",
        "new_external_calls",
    ] {
        assert!(report.get(key).is_some(), "missing {key}");
    }
    assert_eq!(
        report["summary"]["storage_collisions"],
        json!(1),
        "{report}"
    );
    let _ = fs::remove_dir_all(&dir);
}
