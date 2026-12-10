"""Zero-API handoff and agent-gate tests."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from vuln_forge.core import orchestrator
from vuln_forge.core.agent_handoff import build_agent_handoff
from vuln_forge.core.ai_filler import AIConfig
from vuln_forge.core.hypothesis_engine import HypothesisSpec, build_hypothesis_shell, run_hypothesis_loop

ROOT = Path(__file__).resolve().parents[1]
SHIM = ROOT / "tests" / "fixtures" / "centurion" / "lib" / "forge-std" / "src" / "Test.sol"
LIQUIDATION = ROOT / "benchmarks" / "realworld" / "ch_liquidation_debt" / "vuln.sol"


def _surface() -> dict:
    return {
        "contracts": [
            {
                "name": "LiquidationVault",
                "file": "src/LiquidationVault.sol",
                "state_variables": [
                    {
                        "name": "collateral",
                        "type": "mapping(address => uint256)",
                        "visibility": "public",
                        "writers": [
                            {"function": "deposit"},
                            {"function": "liquidate"},
                        ],
                        "readers": [
                            {"function": "borrow"},
                            {"function": "liquidate"},
                        ],
                        "anomalies": [],
                    },
                    {
                        "name": "debt",
                        "type": "mapping(address => uint256)",
                        "visibility": "public",
                        "writers": [
                            {"function": "borrow"},
                            {"function": "liquidate"},
                        ],
                        "readers": [{"function": "liquidate"}],
                        "anomalies": [],
                    },
                ],
                "entry_points": [
                    {
                        "function": "deposit",
                        "signature": "deposit()",
                        "payable": True,
                        "reasons": ["payable", "state_writer"],
                        "writes": ["collateral"],
                    },
                    {
                        "function": "borrow",
                        "signature": "borrow(uint256)",
                        "payable": False,
                        "reasons": ["state_writer", "external_call"],
                        "writes": ["debt"],
                    },
                    {
                        "function": "liquidate",
                        "signature": "liquidate(address)",
                        "payable": False,
                        "reasons": ["external_call", "state_writer"],
                        "writes": ["collateral", "debt"],
                    },
                ],
                "access_control": {
                    "privileged": [],
                    "guards": [],
                    "inline_auth": [],
                },
            }
        ]
    }


def _project(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "test").mkdir()
    (tmp_path / "lib" / "forge-std" / "src").mkdir(parents=True)
    shutil.copyfile(SHIM, tmp_path / "lib" / "forge-std" / "src" / "Test.sol")
    shutil.copyfile(LIQUIDATION, tmp_path / "src" / "LiquidationVault.sol")
    (tmp_path / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\nlibs = ["lib"]\nsolc_version = "0.8.20"\ndynamic_test_linking = false\n',
        encoding="utf-8",
    )
    (tmp_path / "remappings.txt").write_text(
        "forge-std/=lib/forge-std/src/\n", encoding="utf-8"
    )
    return tmp_path


def test_agent_handoff_writes_slices_and_compilable_super_setup(tmp_path: Path) -> None:
    project = _project(tmp_path)
    result = build_agent_handoff(
        project,
        _surface(),
        out_dir=project / "centurion_output" / "agent_handoff",
    )
    assert result["status"] == "handoff"
    handoff = result["handoff"]
    for name in (
        "SLICES.md",
        "slices.json",
        "CHAIN_CANDIDATES.md",
        "PAST_LESSONS.md",
        "CenturionHypothesis_template.t.sol",
    ):
        assert (project / "centurion_output" / "agent_handoff" / name).is_file()
    past_lessons = (
        project / "centurion_output" / "agent_handoff" / "PAST_LESSONS.md"
    ).read_text(encoding="utf-8")
    assert "# Past Lessons" in past_lessons
    assert "No matching past lessons yet" in past_lessons or "[HISTORY:" in past_lessons
    template = Path(handoff["template"]).read_text(encoding="utf-8")
    assert "super.setUp()" in template
    assert "// __CENTURION_AI_TODO__" in template
    assert "function setUp() public override" in template
    slices = (
        project / "centurion_output" / "agent_handoff" / "SLICES.md"
    ).read_text(encoding="utf-8")
    for expected in (
        "README.md",
        "protocol specification",
        "rounding direction",
        "CHAIN_CANDIDATES.md",
        "coupled_state_anomaly",
        "Scale-Break Override",
        "Spec-Violation Override",
        "Escalation",
        "Guard-Bypass",
        "1-2 contracts",
        "solguard_attack_surface",
        "solguard_inspect_function",
        "verify-poc",
        "-vvvv",
        "unverified_lead",
        "Sherlock/C4",
        "State / IRM Ping-Pong Loops",
        "Liquidation / Seize Rounding Direction & Spec Compliance",
        "Multi-Position Liquidation Health Deterioration",
        "Oracle Circuit-Breaker Eager Evaluation",
        "Oracle Zero-Price Path",
    ):
        assert expected in slices, expected


def test_hypothesis_loop_agent_never_calls_transport(tmp_path: Path) -> None:
    project = _project(tmp_path)
    called = False

    def transport(prompt: str) -> str:
        nonlocal called
        called = True
        raise AssertionError("agent mode must not call an HTTP transport")

    result = run_hypothesis_loop(
        project,
        _surface(),
        ai_config=AIConfig(provider="agent"),
        ai_transport=transport,
        out_dir=project / "centurion_output" / "agent_handoff",
    )
    assert result["status"] == "handoff"
    assert called is False
    assert result["handoff"]["template"]


class _FakeTools:
    def run(self, root: Path, **kwargs: object) -> dict:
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


def test_orchestrator_agent_mode_places_handoff_under_agent_handoff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    out_dir = tmp_path / "out"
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
        lambda *args, **kwargs: {"status": "skipped", "reason": "test"},
    )
    monkeypatch.setattr(orchestrator, "medusa_available", lambda: False)
    result = orchestrator.run_closed_loop_audit(
        project,
        execute=True,
        tools_runner=_FakeTools(),
        forge_runner=_FakeForge(),
        ai_provider="agent",
        fuzzer="foundry",
        out_dir=out_dir,
    )
    engine = result["steps"][2]["hypothesis_engine"]
    assert engine["status"] == "handoff"
    assert (out_dir / "agent_handoff" / "CenturionHypothesis_template.t.sol").is_file()
    assert engine["handoff"]["contract"] == "LiquidationVault"


def test_build_hypothesis_shell_force_super_setup_keeps_marker(tmp_path: Path) -> None:
    project = _project(tmp_path)
    spec = HypothesisSpec(
        id="x",
        slice_id="state-1",
        title="t",
        severity_estimate="high",
        contract="LiquidationVault",
        functions=("deposit",),
        attack_class="accounting_desync",
        preconditions=(),
        exploit_steps=(),
        expected_oracle="balance",
    )
    shell = build_hypothesis_shell(
        project, _surface(), spec, force_super_setup=True
    )
    assert shell["supported"]
    assert "super.setUp()" in shell["template"]
    assert "// __CENTURION_AI_TODO__" in shell["template"]
