"""Stage 16.2: surface-driven LLM hypothesis loop tests."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from vuln_forge.core.hypothesis_engine import (
    HypothesisSpec,
    anti_fake_violations,
    build_hypothesis_shell,
    run_hypothesis_loop,
    slice_attack_surface,
    validate_hypotheses,
)
from vuln_forge.core import orchestrator
from vuln_forge.core.orchestrator import run_closed_loop_audit

ROOT = Path(__file__).resolve().parents[1]
SHIM = ROOT / "tests" / "fixtures" / "centurion" / "lib" / "forge-std" / "src" / "Test.sol"


def _reward_source(case: str = "02_multistep_desync", variant: str = "vuln") -> str:
    return (ROOT / "benchmarks" / "invariants" / case / f"{variant}.sol").read_text(
        encoding="utf-8"
    )


def _write_project(tmp_path: Path, source: str) -> Path:
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "test").mkdir()
    (tmp_path / "src" / "RewardVault.sol").write_text(source, encoding="utf-8")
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


def _entry(name: str, signature: str, *, payable: bool = False, **extra: object) -> dict:
    return {
        "contract": "RewardVault",
        "function": name,
        "signature": signature,
        "visibility": "external",
        "modifiers": [],
        "payable": payable,
        "reasons": ["payable", "state_writer"] if payable else ["state_writer"],
        "external_calls": [],
        "writes": [],
        "reads": [],
        "taint": {},
        "file": "src/RewardVault.sol",
        "line": 1,
        **extra,
    }


def _reward_surface() -> dict:
    return {
        "contracts": [
            {
                "name": "RewardVault",
                "file": "src/RewardVault.sol",
                "state_variables": [
                    {
                        "name": "balanceOf",
                        "type": "mapping(address => uint256)",
                        "visibility": "public",
                        "writers": [
                            {"function": "deposit", "signature": "deposit()", "file": "src/RewardVault.sol", "line": 1},
                            {"function": "transfer", "signature": "transfer(address,uint256)", "file": "src/RewardVault.sol", "line": 1},
                            {"function": "claim", "signature": "claim()", "file": "src/RewardVault.sol", "line": 1},
                        ],
                        "readers": [
                            {"function": "withdraw", "signature": "withdraw(uint256)", "file": "src/RewardVault.sol", "line": 1},
                        ],
                        "anomalies": ["unprotected_writer"],
                    },
                    {
                        "name": "rewardDebt",
                        "type": "mapping(address => uint256)",
                        "visibility": "public",
                        "writers": [
                            {"function": "deposit", "signature": "deposit()", "file": "src/RewardVault.sol", "line": 1},
                            {"function": "claim", "signature": "claim()", "file": "src/RewardVault.sol", "line": 1},
                        ],
                        "readers": [
                            {"function": "claim", "signature": "claim()", "file": "src/RewardVault.sol", "line": 1},
                        ],
                        "anomalies": [],
                    },
                    {
                        "name": "totalDeposited",
                        "type": "uint256",
                        "visibility": "public",
                        "writers": [
                            {"function": "deposit", "signature": "deposit()", "file": "src/RewardVault.sol", "line": 1},
                        ],
                        "readers": [
                            {"function": "claim", "signature": "claim()", "file": "src/RewardVault.sol", "line": 1},
                        ],
                        "anomalies": [],
                    },
                ],
                "entry_points": [
                    _entry("deposit", "deposit()", payable=True, writes=["balanceOf", "rewardDebt", "totalDeposited"]),
                    _entry("transfer", "transfer(address,uint256)", writes=["balanceOf"]),
                    _entry("claim", "claim()", writes=["balanceOf", "rewardDebt"]),
                    _entry(
                        "withdraw",
                        "withdraw(uint256)",
                        reasons=["external_call", "state_writer", "tainted_sink"],
                        external_calls=[
                            {
                                "method": "call",
                                "kind": "call",
                                "target": "msg.sender",
                                "transfers_eth": True,
                            }
                        ],
                        writes=["balanceOf", "totalWithdrawn"],
                    ),
                ],
                "access_control": {
                    "privileged": [],
                    "guards": [],
                    "inline_auth": [],
                    "setters_missing_sanity_checks": [],
                },
            }
        ]
    }


def _valid_hypothesis() -> dict:
    return {
        "id": "hyp-state-1",
        "slice_id": "state-1",
        "title": "Share transfer does not refresh reward debt, allowing a double claim",
        "severity_estimate": "critical",
        "contract": "RewardVault",
        "functions": ["deposit", "transfer", "claim"],
        "attack_class": "accounting_desync",
        "preconditions": ["attacker controls two accounts", "vault has one depositor"],
        "exploit_steps": [
            "alice deposits 1 ether",
            "alice transfers the shares to bob",
            "bob claims a reward that was already accounted to alice",
        ],
        "expected_oracle": "attacker balanceOf increases above the deposited backing, so liabilities exceed ETH balance",
    }


class MockAI:
    def __init__(self, body: str, repair_body: str = "", hypotheses: dict | None = None) -> None:
        self.body = body
        self.repair_body = repair_body
        self.hypotheses = hypotheses or {"hypotheses": [_valid_hypothesis()]}
        self.prompts: list[str] = []

    def __call__(self, prompt: str) -> str:
        self.prompts.append(prompt)
        if "Return JSON only" in prompt:
            return "```json\n" + json.dumps(self.hypotheses) + "\n```"
        if "PREVIOUS BODY" in prompt and self.repair_body:
            return self.repair_body
        return self.body


VULN_BODY = """
address alice = address(0xA11CE);
address bob = address(0xB0B);
vm.deal(address(this), 2 ether);
vm.deal(alice, 1 ether);
vm.prank(alice);
target.deposit{value: 1 ether}();
vm.prank(alice);
target.transfer(bob, 1 ether);
vm.prank(bob);
target.claim();
assertGt(
    target.balanceOf(bob),
    address(target).balance,
    "liabilities exceed backing"
);
"""

SAFE_BODY = VULN_BODY


def test_slicer_builds_compact_state_boundary_and_privilege_slices(tmp_path: Path) -> None:
    _write_project(tmp_path, _reward_source())
    slices = slice_attack_surface(
        _reward_surface(),
        project_root=tmp_path,
        max_slices=4,
        max_chars=6000,
    )
    assert 1 <= len(slices) <= 4
    kinds = {item.kind for item in slices}
    assert "state_cluster" in kinds
    assert "external_boundary" in kinds
    assert "mixed_privilege" in kinds
    assert all(len(item.render()) <= 6000 for item in slices)
    state = next(item for item in slices if item.kind == "state_cluster")
    assert state.variables
    assert state.functions
    assert state.payload["source"]


def test_validator_rejects_unmeasurable_owner_only_and_unknown_functions(tmp_path: Path) -> None:
    _write_project(tmp_path, _reward_source())
    slices = slice_attack_surface(_reward_surface(), project_root=tmp_path)
    valid = validate_hypotheses(
        {"hypotheses": [_valid_hypothesis()]}, slices, _reward_surface()
    )
    assert len(valid["hypotheses"]) == 1
    assert valid["hypotheses"][0].id == "hyp_state_1"

    bad_oracle = {**_valid_hypothesis(), "id": "bad-oracle", "expected_oracle": "it looks unsafe"}
    unknown_function = {
        **_valid_hypothesis(),
        "id": "bad-function",
        "functions": ["deposit", "notInSurface"],
    }
    owner_only = {
        **_valid_hypothesis(),
        "id": "bad-owner",
        "preconditions": ["requires a compromised owner"],
    }
    bad_severity = {**_valid_hypothesis(), "id": "bad-severity", "severity_estimate": "low"}
    result = validate_hypotheses(
        {
            "hypotheses": [
                bad_oracle,
                unknown_function,
                owner_only,
                bad_severity,
            ]
        },
        slices,
        _reward_surface(),
    )
    assert result["hypotheses"] == []
    reasons = " ".join(item["reason"] for item in result["rejected"])
    assert "measurable" in reasons
    assert "not present in surface" in reasons
    assert "malicious owner" in reasons
    assert "invalid severity" in reasons


def test_anti_fake_filter_rejects_cheats_and_requires_oracle(tmp_path: Path) -> None:
    _write_project(tmp_path, _reward_source())
    spec = HypothesisSpec(
        id="hyp-state-1",
        slice_id="state-1",
        title="t",
        severity_estimate="high",
        contract="RewardVault",
        functions=("claim",),
        attack_class="accounting_desync",
        preconditions=(),
        exploit_steps=(),
        expected_oracle="balance increases",
    )
    shell = build_hypothesis_shell(tmp_path, _reward_surface(), spec)
    assert shell["supported"]

    def wrap(body: str) -> str:
        return shell["template"].replace("// __CENTURION_AI_TODO__", body)

    assert anti_fake_violations(wrap(VULN_BODY), spec) == []
    assert any(
        "assertTrue" in item
        for item in anti_fake_violations(wrap("assertTrue(true);"), spec)
    )
    assert any(
        "vm.store" in item
        for item in anti_fake_violations(
            wrap("vm.store(address(target), bytes32(0), bytes32(0)); assertGt(target.balanceOf(address(this)), 0);"),
            spec,
        )
    )
    assert any(
        "privileged" in item
        for item in anti_fake_violations(
            wrap("vm.prank(target.owner()); target.claim(); assertGt(target.balanceOf(address(this)), 0);"),
            spec,
        )
    )
    assert any(
        "missing explicit" in item
        for item in anti_fake_violations(wrap("target.claim();"), spec)
    )
    escalation = HypothesisSpec(
        **{**spec.__dict__, "attack_class": "access_escalation"}
    )
    assert (
        anti_fake_violations(
            wrap("vm.prank(target.owner()); target.claim(); assertEq(target.owner(), address(this));"),
            escalation,
        )
        == []
    )


def test_loop_skips_cleanly_without_ai(tmp_path: Path) -> None:
    project = _write_project(tmp_path, _reward_source())
    result = run_hypothesis_loop(project, _reward_surface())
    assert result["status"] == "skipped"
    assert "disabled" in result["reason"]


def _forge_available() -> bool:
    return shutil.which("forge") is not None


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


def test_orchestrator_step3_skips_llm_without_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _write_project(tmp_path, _reward_source())
    monkeypatch.setattr(
        orchestrator,
        "collect_attack_surface",
        lambda root, **kwargs: {"status": "complete", "report": _reward_surface()},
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
    result = run_closed_loop_audit(
        project,
        execute=True,
        tools_runner=_FakeTools(),
        forge_runner=_FakeForge(),
        ai_provider="",
    )
    engine = result["steps"][2]["hypothesis_engine"]
    assert engine["status"] == "skipped"
    assert "disabled" in engine["reason"]


def test_orchestrator_step3_runs_llm_when_provider_is_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _write_project(tmp_path, _reward_source())
    monkeypatch.setattr(
        orchestrator,
        "collect_attack_surface",
        lambda root, **kwargs: {"status": "complete", "report": _reward_surface()},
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
    ai = MockAI("target.claim();")
    result = run_closed_loop_audit(
        project,
        execute=True,
        tools_runner=_FakeTools(),
        forge_runner=_FakeForge(),
        ai_provider="mock",
        ai_transport=ai,
    )
    engine = result["steps"][2]["hypothesis_engine"]
    assert engine["status"] == "complete"
    assert engine["slices"]
    assert engine["hypotheses"]
    assert any("Return JSON only" in prompt for prompt in ai.prompts)


@pytest.mark.skipif(not _forge_available(), reason="forge not installed")
def test_loop_confirms_real_multistep_poc(tmp_path: Path) -> None:
    project = _write_project(tmp_path / "vuln", _reward_source())
    ai = MockAI(VULN_BODY)
    result = run_hypothesis_loop(
        project,
        _reward_surface(),
        ai_transport=ai,
        attempts=3,
        max_hypotheses=1,
        out_dir=tmp_path / "out",
    )
    assert result["status"] == "complete", result
    assert result["confirmed"] == 1, result
    hypothesis = result["hypotheses"][0]
    assert hypothesis["status"] == "confirmed"
    assert "[PASS]" in hypothesis["trace"]
    assert (tmp_path / "out" / "CenturionAttack.t.sol").is_file()
    assert (tmp_path / "out" / "EXPORTED_REPORT.md").is_file()


@pytest.mark.skipif(not _forge_available(), reason="forge not installed")
def test_loop_refutes_protected_implementation(tmp_path: Path) -> None:
    project = _write_project(tmp_path / "safe", _reward_source(variant="safe"))
    ai = MockAI(SAFE_BODY)
    result = run_hypothesis_loop(
        project,
        _reward_surface(),
        ai_transport=ai,
        attempts=2,
        max_hypotheses=1,
        out_dir=tmp_path / "out",
    )
    assert result["status"] == "complete", result
    assert result["confirmed"] == 0
    assert result["refuted"] == 1, result
    assert result["hypotheses"][0]["status"] == "refuted"


@pytest.mark.skipif(not _forge_available(), reason="forge not installed")
def test_loop_repairs_compile_error_and_confirms(tmp_path: Path) -> None:
    project = _write_project(tmp_path / "vuln", _reward_source())
    bad_body = "target.noSuchFunction(); assertGt(target.balanceOf(address(this)), 0);"
    ai = MockAI(bad_body, repair_body=VULN_BODY)
    result = run_hypothesis_loop(
        project,
        _reward_surface(),
        ai_transport=ai,
        attempts=3,
        max_hypotheses=1,
        out_dir=tmp_path / "out",
    )
    assert result["status"] == "complete", result
    assert result["confirmed"] == 1, result
    assert result["hypotheses"][0]["attempts"] >= 2
    assert any("PREVIOUS BODY" in prompt for prompt in ai.prompts)
