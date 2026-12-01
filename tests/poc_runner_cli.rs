//! Stage 10.1: explicit `--verify-poc` must fail closed when forge is missing.

use std::path::{Path, PathBuf};
use std::process::Command;

fn manifest_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

#[test]
fn verify_poc_without_forge_exits_two_with_a_clear_message() {
    let output = Command::new(env!("CARGO_BIN_EXE_solguard"))
        .arg("scan")
        .arg(manifest_path("tests/fixtures/basic"))
        .arg("--verify-poc")
        .env("SOLGUARD_FORGE_BIN", "solguard-forge-does-not-exist")
        .output()
        .expect("run solguard");

    assert_eq!(
        output.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("requires Foundry"),
        "unexpected stderr: {stderr}"
    );
}
