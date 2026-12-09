"""Stage 18.3: paired state-transition properties for Halmos and Forge."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from vuln_forge.core.execution import ForgeExecutor, HalmosExecutor
from vuln_forge.core.math_props import extract_math_targets, symbolic_source

ROOT = Path(__file__).resolve().parents[1]
SHIM = ROOT / "tests" / "fixtures" / "centurion" / "lib" / "forge-std" / "src" / "Test.sol"
ROUNDING = ROOT / "benchmarks" / "exploits" / "cases" / "05_rounding"
ERC20_PAIR = ROOT / "benchmarks" / "defi" / "erc20_math"


def _project(tmp_path: Path, source_name: str) -> Path:
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "test").mkdir()
    shutil.copyfile(ROUNDING / source_name, tmp_path / "src" / "Target.sol")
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


def test_pair_properties_are_generated_for_deposit_withdraw() -> None:
    targets = extract_math_targets(ROUNDING)
    pair = next(
        (
            target
            for target in targets
            if "dust_donation_no_share_leak" in target.get("properties", [])
        ),
        None,
    )
    assert pair is not None, targets
    assert "deposit_withdraw_roundtrip" in pair["properties"]
    source = symbolic_source([pair])
    assert "function check_" in source
    assert "function testFuzz_" in source
    assert "dust withdrawal must burn shares" in source
    assert "vm.deal(address(this)" in source


@pytest.mark.skipif(shutil.which("forge") is None, reason="forge not installed")
def test_paired_properties_catch_rounding_bug_and_pass_safe(tmp_path: Path) -> None:
    for variant, expected in (("vuln.sol", "failed"), ("safe.sol", "passed")):
        project = _project(tmp_path / variant.replace(".sol", ""), variant)
        targets = extract_math_targets(project)
        source = symbolic_source(targets)
        assert "testFuzz_" in source
        result = ForgeExecutor(project).run_test(source, "CenturionSymbolic")
        assert result["status"] == expected, (variant, result.get("trace", "")[-2000:])


def test_check_properties_use_solidity_assert_for_halmos() -> None:
    targets = extract_math_targets(ROUNDING)
    source = symbolic_source(targets)
    assert "function check_" in source
    # Halmos only classifies Solidity assert() as a real counterexample.
    assert "assert(" in source
    assert "assertLe(address(this).balance" not in source.split("function testFuzz_")[0]


@pytest.mark.skipif(shutil.which("halmos") is None, reason="halmos not installed")
def test_halmos_live_rounding_vuln_and_safe(tmp_path: Path) -> None:
    for variant, expected in (("vuln.sol", "failed"), ("safe.sol", "passed")):
        project = _project(tmp_path / variant.replace(".sol", ""), variant)
        targets = extract_math_targets(project)
        source = symbolic_source(targets)
        result = HalmosExecutor(project).run_symbolic(source, "CenturionSymbolic")
        assert result["status"] == expected, (variant, result.get("trace", "")[-3000:])


def _erc20_project(tmp_path: Path, source_name: str) -> Path:
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "test").mkdir()
    shutil.copyfile(ERC20_PAIR / source_name, tmp_path / "src" / "Target.sol")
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


def test_non_oz_erc20_pair_uses_stdcheats_deal_for_forge_and_mint_for_halmos() -> None:
    targets = extract_math_targets(ERC20_PAIR)
    pair = next(
        (target for target in targets if (target.get("pair") or {}).get("mode") == "erc20"),
        None,
    )
    assert pair is not None, targets
    assert pair["pair"]["constructor_token"] is True
    assert pair["pair"]["symbolic_token"] is True
    token_source = (ERC20_PAIR / "vuln.sol").read_text(encoding="utf-8")
    assert "contract Erc20RoundingVault" in token_source
    assert "is ERC20" not in token_source
    source = symbolic_source([pair])
    assert "CenturionErc20" in source
    assert "function check_" in source
    assert "CenturionVmStore" not in source
    assert "_centurionDeal" not in source
    halmos_body = source.split("function check_", 1)[1].split("function testFuzz_", 1)[0]
    forge_body = source.split("function testFuzz_", 1)[1].split(
        "contract CenturionErc20", 1
    )[0]
    assert ".mint(address(this), amount)" in halmos_body
    assert "deal(address(token_Erc20RoundingVault), address(this), amount)" in forge_body
    assert "token_" in source


@pytest.mark.skipif(shutil.which("forge") is None, reason="forge not installed")
def test_erc20_pair_forge_vuln_fails_and_safe_passes(tmp_path: Path) -> None:
    for variant, expected in (("vuln.sol", "failed"), ("safe.sol", "passed")):
        project = _erc20_project(tmp_path / variant.replace(".sol", ""), variant)
        source = symbolic_source(extract_math_targets(project))
        assert "function testFuzz_" in source
        result = ForgeExecutor(project).run_test(source, "CenturionSymbolic")
        assert result["status"] == expected, (variant, result.get("trace", "")[-2500:])


@pytest.mark.skipif(shutil.which("halmos") is None, reason="halmos not installed")
def test_erc20_pair_halmos_vuln_fails_and_safe_passes(tmp_path: Path) -> None:
    for variant, expected in (("vuln.sol", "failed"), ("safe.sol", "passed")):
        project = _erc20_project(
            tmp_path / f"halmos-{variant.replace('.sol', '')}", variant
        )
        source = symbolic_source(extract_math_targets(project))
        result = HalmosExecutor(project, timeout=120).run_symbolic(
            source, "CenturionSymbolic"
        )
        assert result["status"] == expected, (variant, result.get("trace", "")[-3000:])


@pytest.mark.skipif(shutil.which("halmos") is None, reason="halmos not installed")
def test_halmos_live_erc4626_convert_roundtrip(tmp_path: Path) -> None:
    project = tmp_path / "erc4626"
    (project / "src").mkdir(parents=True)
    (project / "test").mkdir()
    (project / "lib" / "forge-std" / "src").mkdir(parents=True)
    shutil.copyfile(SHIM, project / "lib" / "forge-std" / "src" / "Test.sol")
    (project / "src" / "Vault.sol").write_text(
        """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Vault {
    uint256 public totalSupply;
    uint256 public totalAssets;
    function convertToShares(uint256 assets) public view returns (uint256) {
        if (totalAssets == 0) return assets;
        return assets * totalSupply / totalAssets;
    }
    function convertToAssets(uint256 shares) public view returns (uint256) {
        if (totalSupply == 0) return shares;
        return shares * totalAssets / totalSupply;
    }
}
""",
        encoding="utf-8",
    )
    (project / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\nlibs = ["lib"]\nsolc_version = "0.8.20"\n',
        encoding="utf-8",
    )
    (project / "remappings.txt").write_text(
        "forge-std/=lib/forge-std/src/\n", encoding="utf-8"
    )
    targets = extract_math_targets(project)
    assert any("roundtrip" in target.get("properties", []) for target in targets)
    source = symbolic_source(targets)
    result = HalmosExecutor(project).run_symbolic(source, "CenturionSymbolic")
    assert result["status"] == "passed", result.get("trace", "")[-3000:]
