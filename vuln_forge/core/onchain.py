"""On-chain verified-source audit bridge for Centurion.

Rust ``solguard scan-address`` fetches Sourcify/Etherscan sources into a stable
cache workspace and prints JSON containing that workspace. This module prepares
the workspace for Foundry, then feeds it into the normal audit loop with the
live address as both ``target`` and fork target.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from vuln_forge.core.execution import find_solguard_binary, run_command
from vuln_forge.core.orchestrator import run_closed_loop_audit

FORGE_STD = """// Minimal forge-std/Test.sol shim for on-chain Centurion workspaces.
pragma solidity >=0.6.0 <0.9.0;

interface Vm {
    function createSelectFork(string calldata url) external returns (uint256);
    function createSelectFork(string calldata url, uint256 blockNumber) external returns (uint256);
    function label(address account, string calldata name) external;
    function deal(address account, uint256 balance) external;
    function startPrank(address sender) external;
    function stopPrank() external;
    function prank(address sender) external;
    function skip(bool skipTest) external;
    function envOr(string calldata name, address defaultValue) external returns (address);
    function envOr(string calldata name, uint256 defaultValue) external returns (uint256);
}

contract Test {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    event log_named_uint(string key, uint256 value);
    event log_named_address(string key, address value);

    function assertGt(uint256 left, uint256 right, string memory message) internal pure {
        require(left > right, message);
    }
    function assertGt(uint256 left, uint256 right) internal pure { require(left > right, "assertGt"); }
    function assertGe(uint256 left, uint256 right, string memory message) internal pure {
        require(left >= right, message);
    }
    function assertGe(uint256 left, uint256 right) internal pure { require(left >= right, "assertGe"); }
    function assertLe(uint256 left, uint256 right, string memory message) internal pure {
        require(left <= right, message);
    }
    function assertLe(uint256 left, uint256 right) internal pure { require(left <= right, "assertLe"); }
    function assertLt(uint256 left, uint256 right, string memory message) internal pure {
        require(left < right, message);
    }
    function assertEq(uint256 left, uint256 right, string memory message) internal pure {
        require(left == right, message);
    }
    function assertEq(uint256 left, uint256 right) internal pure { require(left == right, "assertEq"); }
    function assertTrue(bool value, string memory message) internal pure { require(value, message); }
    function assertTrue(bool value) internal pure { require(value, "assertTrue"); }
}
"""

FOUNDRY_TOML = """[profile.default]
src = "."
test = "test"
script = "script"
libs = ["lib"]
out = "out"
cache_path = "cache"
"""

CHAIN_IDS = {
    "ethereum": "1",
    "mainnet": "1",
    "eth": "1",
    "arbitrum": "42161",
    "arb": "42161",
    "base": "8453",
    "bsc": "56",
    "bnb": "56",
    "optimism": "10",
    "op": "10",
    "polygon": "137",
    "matic": "137",
}


def _cache_path(chain: str, address: str) -> Path:
    base = os.environ.get("SOLGUARD_ONCHAIN_CACHE")
    root = Path(base) if base else Path(os.environ.get("TEMP", ".")) / "solguard-onchain-cache"
    chain_id = CHAIN_IDS.get(chain.lower(), chain)
    return root / chain_id / address.lower()


def fetch_verified(
    address: str,
    chain: str = "mainnet",
    binary: str | Path | None = None,
    timeout: int = 300,
) -> dict[str, Any]:
    """Run Rust ``scan-address`` and return its JSON report + workspace."""
    executable = Path(binary) if binary else find_solguard_binary()
    if executable is None:
        raise RuntimeError("solguard binary not found")
    result = run_command(
        [
            str(executable),
            "scan-address",
            address,
            "--chain",
            chain,
            "--format",
            "json",
            "--profile",
            "audit",
            "--fail-on",
            "none",
        ],
        timeout=timeout,
        max_chars=2_000_000,
    )
    stdout = result.get("stdout", "")
    try:
        report = json.loads(stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(
            f"solguard scan-address failed: {result.get('stderr', '')[-1000:] or stdout[-1000:]}"
        ) from error
    workspace = report.get("workspace")
    if not workspace:
        # Older binaries did not expose the workspace field; use the stable
        # cache layout instead.
        workspace = str(_cache_path(chain, address.lower()))
    root = Path(workspace)
    if not root.is_dir():
        raise RuntimeError(f"on-chain workspace not found: {root}")
    return {
        "address": address.lower(),
        "chain": chain,
        "workspace": str(root),
        "report": report,
    }


def prepare_workspace(root: str | Path) -> Path:
    """Add the minimal Foundry config and forge-std shim to a source cache."""
    root = Path(root)
    if not (root / "foundry.toml").is_file():
        (root / "foundry.toml").write_text(FOUNDRY_TOML, encoding="utf-8")
    forge_std = root / "lib" / "forge-std" / "src" / "Test.sol"
    forge_std.parent.mkdir(parents=True, exist_ok=True)
    forge_std.write_text(FORGE_STD, encoding="utf-8")
    return root


def run_onchain_audit(
    address: str,
    chain: str = "mainnet",
    *,
    rpc_url: str = "",
    fork_block: int = 0,
    iterations: int = 2,
    execute: bool = True,
    ai_provider: str = "",
    ai_model: str = "",
    out_dir: str | Path | None = None,
    binary: str | Path | None = None,
    invariant_runs: int = 256,
    invariant_depth: int = 32,
    fuzzer: str = "auto",
    judge_platform: str = "sherlock",
) -> dict[str, Any]:
    fetched = fetch_verified(address, chain, binary=binary)
    workspace = prepare_workspace(fetched["workspace"])
    result = run_closed_loop_audit(
        workspace,
        target=fetched["address"],
        rpc_url=rpc_url,
        fork_block=fork_block,
        iterations=iterations,
        out_dir=out_dir,
        execute=execute,
        ai_provider=ai_provider,
        ai_model=ai_model,
        invariant_runs=invariant_runs,
        invariant_depth=invariant_depth,
        fuzzer=fuzzer,
        judge_platform=judge_platform,
    )
    result["onchain"] = {
        "address": fetched["address"],
        "chain": fetched["chain"],
        "workspace": str(workspace),
        "source": fetched["report"].get("source", "solguard scan-address"),
        "scan_summary": fetched["report"].get("summary", {}),
    }
    return result
