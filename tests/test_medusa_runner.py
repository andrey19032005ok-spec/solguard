"""Stage 18.1: Medusa config, parser and replay-export tests."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from vuln_forge.core import medusa_runner, orchestrator
from vuln_forge.core.invariant_engine import build_invariant_plan
from vuln_forge.core.orchestrator import run_closed_loop_audit
from vuln_forge.core.medusa_runner import (
    MedusaConfig,
    parse_medusa_output,
    run_medusa_fuzzing,
    write_medusa_config,
)

ROOT = Path(__file__).resolve().parents[1]
SHIM = ROOT / "tests" / "fixtures" / "centurion" / "lib" / "forge-std" / "src" / "Test.sol"


def _surface() -> dict:
    entries = [
        ("claim", "claim()", False),
        ("deposit", "deposit()", True),
        ("withdraw", "withdraw(uint256)", False),
    ]
    return {
        "contracts": [
            {
                "name": "RewardVault",
                "file": "src/RewardVault.sol",
                "state_variables": [],
                "entry_points": [
                    {
                        "function": name,
                        "signature": signature,
                        "reasons": ["payable", "state_writer"] if payable else ["state_writer"],
                        "payable": payable,
                        "modifiers": [],
                        "writes": ["value"],
                    }
                    for name, signature, payable in entries
                ],
                "access_control": {"privileged": [], "inline_auth": [], "guards": []},
            }
        ]
    }


def _project(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "test").mkdir()
    shutil.copyfile(
        ROOT / "benchmarks" / "invariants" / "vuln.sol",
        tmp_path / "src" / "RewardVault.sol",
    )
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


def test_medusa_config_has_required_controls(tmp_path: Path) -> None:
    project = _project(tmp_path)
    plan = build_invariant_plan(project, _surface())
    assert not isinstance(plan, dict)
    config_path = write_medusa_config(
        project,
        plan,
        tmp_path / "out",
        MedusaConfig(
            workers=3,
            call_sequence_length=12,
            test_limit=4,
            timeout=90,
            corpus_directory="corpus",
            deployment_order=["CenturionInvariant"],
        ),
    )
    config = json.loads(config_path.read_text(encoding="utf-8"))
    fuzzing = config["fuzzing"]
    assert fuzzing["workers"] == 3
    assert fuzzing["callSequenceLength"] == 12
    assert fuzzing["testLimit"] == 4
    assert fuzzing["timeout"] == 90
    assert fuzzing["deploymentOrder"] == ["CenturionInvariant"]
    assert fuzzing["targetContracts"] == ["CenturionInvariant"]
    assert fuzzing["testing"]["propertyTesting"]["testPrefixes"] == ["invariant_"]
    assert fuzzing["testing"]["assertionTesting"]["enabled"] is True
    assert fuzzing["chainConfig"]["cheatCodes"]["enableFFI"] is False
    assert config["compilation"]["platform"] == "crytic-compile"
    assert config["compilation"]["platformConfig"]["target"] == str(project)
    assert "--compile-force-framework" in config["compilation"]["platformConfig"]["args"]
    assert "foundry" in config["compilation"]["platformConfig"]["args"]


def test_parses_medusa_counterexample_sequence() -> None:
    trace = """
[FAILED] invariant_solvency()
  Call Sequence:
    1. CenturionHandler.call_0_claim()
    2. CenturionHandler.call_1_deposit(100)
  args: []
"""
    parsed = parse_medusa_output(trace)
    assert parsed["failed"] is True
    assert parsed["invariant"] == "invariant_solvency"
    assert parsed["sequence"] == ["call_0_claim()", "call_1_deposit(100)"]


def test_parses_real_medusa_1_5_1_property_output() -> None:
    trace = """
[FAILED] Property Test: CenturionInvariant.invariant_solvency()
Test for method "CenturionInvariant.invariant_solvency()" failed after the following call sequence:
[Call Sequence]
1) CenturionInvariant.call_1_deposit(uint256)(123) (block=2, time=2, sender=0x10000)
2) CenturionInvariant.call_2_transfer(address,uint256)(0x30000, 7) (block=2, time=2, sender=0x20000)
3) CenturionInvariant.call_0_claim()() (block=2, time=2, sender=0x30000)
[Execution Trace]
"""
    parsed = parse_medusa_output(trace)
    assert parsed["failed"] is True
    assert parsed["invariant"] == "invariant_solvency"
    assert parsed["sequence"] == [
        "call_1_deposit(uint256(123))",
        "call_2_transfer(address(uint160(0x30000)), uint256(7))",
        "call_0_claim()",
    ]


@pytest.mark.skipif(shutil.which("forge") is None, reason="forge not installed")
def test_medusa_counterexample_is_replayed_by_foundry(tmp_path: Path) -> None:
    project = _project(tmp_path)

    def fake_medusa(config_path: str, root: Path) -> dict:
        return {
            "returncode": 1,
            "stdout": """
[FAILED] invariant_solvency()
  Call Sequence:
    CenturionHandler.call_0_claim()
""",
            "stderr": "",
        }

    result = run_medusa_fuzzing(
        project,
        _surface(),
        runner=fake_medusa,
        out_dir=tmp_path / "medusa",
    )
    assert result["status"] == "confirmed", result
    assert result["broken_invariant"] == "invariant_solvency"
    assert result["sequence"] == ["call_0_claim()"]
    assert result["replay"]["status"] == "passed"
    assert (tmp_path / "medusa" / "CenturionAttack.t.sol").is_file()


def test_missing_medusa_returns_honest_skip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = _project(tmp_path)
    monkeypatch.setattr(medusa_runner, "medusa_available", lambda *args, **kwargs: False)
    result = run_medusa_fuzzing(project, _surface(), out_dir=tmp_path / "medusa")
    assert result["status"] == "skipped"
    assert "not installed" in result["reason"]
    assert result["runner"] == "medusa"


class _FakeTools:
    def run(self, root: Path) -> dict:
        return {
            "solguard": {
                "status": "complete",
                "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0},
                "returncode": 0,
                "findings": [],
            }
        }


class _FakeForge:
    available = True

    def run_test(self, source: str, name: str = "", **kwargs: object) -> dict:
        return {"status": "skipped", "reason": "fake forge"}

    def run_test_filtered(self, source: str, name: str = "", **kwargs: object) -> dict:
        return {"status": "skipped", "reason": "fake forge"}

    def run_invariant(self, source: str, name: str = "", **kwargs: object) -> dict:
        return {"status": "skipped", "reason": "fake forge"}


def test_orchestrator_falls_back_to_foundry_when_medusa_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    monkeypatch.setattr(
        orchestrator,
        "collect_attack_surface",
        lambda root, **kwargs: {"status": "complete", "report": _surface()},
    )
    monkeypatch.setattr(
        orchestrator,
        "scan_low_level_traps",
        lambda root: {"summary": {"total": 0}, "findings": []},
    )
    monkeypatch.setattr(
        orchestrator,
        "run_stateful_invariants",
        lambda *args, **kwargs: {"status": "passed", "runner": "forge-invariant"},
    )
    monkeypatch.setattr(orchestrator, "medusa_available", lambda: False)
    result = run_closed_loop_audit(
        project,
        execute=True,
        tools_runner=_FakeTools(),
        forge_runner=_FakeForge(),
        fuzzer="auto",
    )
    invariant = result["steps"][3]["invariant"]
    assert invariant["status"] == "passed"
    assert invariant["fuzzer"] == "foundry"
    assert invariant["medusa"]["status"] == "skipped"
    assert "not installed" in invariant["medusa"]["reason"]
