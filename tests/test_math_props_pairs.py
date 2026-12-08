"""Stage 18.3: paired state-transition properties for Halmos and Forge."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from vuln_forge.core.execution import ForgeExecutor
from vuln_forge.core.math_props import extract_math_targets, symbolic_source

ROOT = Path(__file__).resolve().parents[1]
SHIM = ROOT / "tests" / "fixtures" / "centurion" / "lib" / "forge-std" / "src" / "Test.sol"
ROUNDING = ROOT / "benchmarks" / "exploits" / "cases" / "05_rounding"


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
