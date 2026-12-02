//! Stage 12.3: CLI coverage for stateful invariant harness generation.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_PROJECT: AtomicUsize = AtomicUsize::new(0);

const VAULT: &str = r#"
pragma solidity ^0.8.20;

interface IERC20 {
    function balanceOf(address account) external view returns (uint256);
}

contract Vault {
    address public owner;
    IERC20 public token;
    uint256 public totalAssets;

    constructor(address owner_, IERC20 token_) {
        owner = owner_;
        token = token_;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function deposit(uint256 assets) external {
        totalAssets += assets;
    }

    function withdraw(uint256 assets) external {
        totalAssets -= assets;
    }

    function setFee(uint256) external onlyOwner {}
}
"#;

fn project(name: &str, source: &str) -> PathBuf {
    let id = NEXT_PROJECT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "solguard-fuzz-cli-{name}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).expect("src");
    fs::write(
        dir.join("foundry.toml"),
        "[profile.default]\nsrc = \"src\"\ntest = \"test\"\nlibs = [\"lib\"]\n",
    )
    .expect("foundry.toml");
    fs::write(dir.join("src/Vault.sol"), source).expect("source");
    dir
}

#[test]
fn fuzz_gen_writes_handler_and_invariant() {
    let dir = project("ok", VAULT);
    let output = Command::new(env!("CARGO_BIN_EXE_solguard"))
        .current_dir(&dir)
        .args([
            "fuzz-gen",
            "src/Vault.sol",
            "--contract",
            "Vault",
            "--out",
            "test/invariants",
        ])
        .output()
        .expect("run fuzz-gen");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let handler = dir.join("test/invariants/Handler.t.sol");
    let invariant = dir.join("test/invariants/Invariant.t.sol");
    assert!(handler.exists());
    assert!(invariant.exists());
    let handler_source = fs::read_to_string(&handler).expect("handler");
    let invariant_source = fs::read_to_string(&invariant).expect("invariant");
    assert!(handler_source.contains("contract VaultHandler is Test"));
    assert!(handler_source.contains("function handler_deposit(uint256 assets) public"));
    assert!(handler_source.contains("vm.prank(owner);"));
    assert!(handler_source.contains("token = address(target.token());"));
    assert!(invariant_source.contains("function invariant_solvency()"));
    assert!(invariant_source.contains("targetContract(address(handler));"));

    let by_name = Command::new(env!("CARGO_BIN_EXE_solguard"))
        .current_dir(&dir)
        .args(["fuzz-gen", "Vault", "--out", "test/by-name"])
        .output()
        .expect("run fuzz-gen by contract name");
    assert!(
        by_name.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&by_name.stderr)
    );
    assert!(dir.join("test/by-name/Handler.t.sol").exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fuzz_gen_requires_contract_for_ambiguous_target() {
    let source = format!("{VAULT}\ncontract Other {{ function ping() external {{}} }}");
    let dir = project("ambiguous", &source);
    let output = Command::new(env!("CARGO_BIN_EXE_solguard"))
        .current_dir(&dir)
        .args(["fuzz-gen", "src/Vault.sol"])
        .output()
        .expect("run fuzz-gen");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("multiple concrete contracts"));
    let _ = fs::remove_dir_all(&dir);
}
