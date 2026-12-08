"""Stage 18.2: real Forge tests for DeFi harness generation."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from vuln_forge.core.defi_harnesses import (
    build_cross_function_harness,
    build_dust_harness,
    build_read_only_harness,
    run_defi_harnesses,
)

ROOT = Path(__file__).resolve().parents[1]
SHIM = ROOT / "tests" / "fixtures" / "centurion" / "lib" / "forge-std" / "src" / "Test.sol"


def _prepare(tmp_path: Path, source: Path, contract: str) -> Path:
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "test").mkdir()
    shutil.copyfile(source, tmp_path / "src" / "Target.sol")
    (tmp_path / "lib" / "forge-std" / "src").mkdir(parents=True)
    shutil.copyfile(SHIM, tmp_path / "lib" / "forge-std" / "src" / "Test.sol")
    (tmp_path / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\nlibs = ["lib"]\nsolc_version = "0.8.20"\n',
        encoding="utf-8",
    )
    (tmp_path / "remappings.txt").write_text(
        "forge-std/=lib/forge-std/src/\n", encoding="utf-8"
    )
    return tmp_path


def _entry(name: str, signature: str, payable: bool = False) -> dict:
    return {
        "function": name,
        "signature": signature,
        "payable": payable,
        "reasons": ["payable", "state_writer"] if payable else ["state_writer"],
        "modifiers": [],
        "writes": [],
    }


def _surface(contract: str, entries: list[dict], variables: list[str]) -> dict:
    return {
        "contracts": [
            {
                "name": contract,
                "file": "src/Target.sol",
                "state_variables": [
                    {
                        "name": name,
                        "type": "mapping(address => uint256)" if name == "shares" else "uint256",
                        "visibility": "public",
                        "readers": [],
                        "writers": [],
                        "anomalies": [],
                    }
                    for name in variables
                ],
                "entry_points": entries,
                "access_control": {"privileged": [], "inline_auth": [], "guards": []},
            }
        ]
    }


@pytest.mark.skipif(shutil.which("forge") is None, reason="forge not installed")
def test_cross_function_harness_confirms_vuln_and_refutes_safe(tmp_path: Path) -> None:
    entries = [
        _entry("deposit", "deposit()", True),
        _entry("withdraw", "withdraw()"),
        _entry("transfer", "transfer(address,uint256)"),
    ]
    surface = _surface("CrossFunctionVault", entries, ["shares", "totalShares"])
    for variant, expected in (("vuln", "confirmed"), ("safe", "refuted")):
        project = _prepare(
            tmp_path / variant,
            ROOT / "benchmarks" / "defi" / "cross_function_reentrancy" / f"{variant}.sol",
            "CrossFunctionVault",
        )
        harness = build_cross_function_harness(project, surface)
        assert harness is not None
        assert "assertTrue(true)" not in harness.source
        result = run_defi_harnesses(
            project,
            surface,
            out_dir=tmp_path / f"out-{variant}",
            include_flashloan=False,
        )
        statuses = [item["status"] for item in result["harnesses"]]
        assert expected in statuses, (variant, result)
        if expected == "confirmed":
            assert result["confirmed"] >= 1
        else:
            assert result["confirmed"] == 0


@pytest.mark.skipif(shutil.which("forge") is None, reason="forge not installed")
def test_read_only_harness_confirms_vuln_and_refutes_safe(tmp_path: Path) -> None:
    entries = [
        _entry("deposit", "deposit()", True),
        _entry("withdraw", "withdraw(uint256)"),
        _entry("price", "price()"),
    ]
    surface = _surface(
        "ReadOnlyOracleVault",
        entries,
        ["shares", "totalShares", "totalAssets"],
    )
    for variant, expected in (("vuln", "confirmed"), ("safe", "refuted")):
        project = _prepare(
            tmp_path / variant,
            ROOT / "benchmarks" / "defi" / "read_only_reentrancy_oracle" / f"{variant}.sol",
            "ReadOnlyOracleVault",
        )
        harness = build_read_only_harness(project, surface)
        assert harness is not None
        result = run_defi_harnesses(
            project,
            surface,
            out_dir=tmp_path / f"out-{variant}",
            include_flashloan=True,
        )
        statuses = [item["status"] for item in result["harnesses"]]
        assert expected in statuses, (variant, result)
        assert len(result["harnesses"]) == 2


@pytest.mark.skipif(shutil.which("forge") is None, reason="forge not installed")
def test_dust_harness_confirms_rounding_bug_and_refutes_safe(tmp_path: Path) -> None:
    entries = [
        _entry("deposit", "deposit()", True),
        _entry("withdraw", "withdraw(uint256)"),
    ]
    for variant, contract, expected in (
        ("vuln", "VulnerableRounding", "confirmed"),
        ("safe", "SafeRounding", "refuted"),
    ):
        surface = _surface(contract, entries, ["shares", "totalSupply"])
        project = _prepare(
            tmp_path / variant,
            ROOT / "benchmarks" / "exploits" / "cases" / "05_rounding" / f"{variant}.sol",
            contract,
        )
        harness = build_dust_harness(project, surface)
        assert harness is not None
        result = run_defi_harnesses(
            project,
            surface,
            out_dir=tmp_path / f"out-{variant}",
            include_flashloan=False,
            include_dust=True,
        )
        statuses = [item["status"] for item in result["harnesses"]]
        assert expected in statuses, (variant, result)
