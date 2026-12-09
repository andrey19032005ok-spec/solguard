"""Standalone PoC verifier tests (anti-fake + real Forge + judge gate)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from vuln_forge.core.agent_handoff import build_agent_handoff
from vuln_forge.core.verify_poc import anti_fake_source, verify_poc

ROOT = Path(__file__).resolve().parents[1]
SHIM = ROOT / "tests" / "fixtures" / "centurion" / "lib" / "forge-std" / "src" / "Test.sol"
CASE = ROOT / "benchmarks" / "realworld" / "ch_liquidation_debt"

BODY = """
vm.prank(CENTURION_VICTIM);
target.deposit{value: 2 ether}();
vm.prank(CENTURION_ATTACKER);
target.deposit{value: 1 ether}();
vm.prank(CENTURION_ATTACKER);
target.borrow(2 ether);
vm.prank(CENTURION_ATTACKER);
target.liquidate(CENTURION_ATTACKER);
centurionProfit = CENTURION_ATTACKER.balance - 101 ether;
emit log_named_uint("profit (wei)", centurionProfit);
assertGt(centurionProfit, 0, "attacker extracted more than the deposit");
"""


def _surface() -> dict:
    return {
        "contracts": [
            {
                "name": "LiquidationVault",
                "file": "src/LiquidationVault.sol",
                "state_variables": [
                    {
                        "name": "collateral",
                        "visibility": "public",
                        "writers": [{"function": "deposit"}, {"function": "liquidate"}],
                        "readers": [{"function": "borrow"}, {"function": "liquidate"}],
                    },
                    {
                        "name": "debt",
                        "visibility": "public",
                        "writers": [{"function": "borrow"}, {"function": "liquidate"}],
                        "readers": [{"function": "liquidate"}],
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
                        "reasons": ["state_writer", "external_call"],
                        "writes": ["debt"],
                    },
                    {
                        "function": "liquidate",
                        "signature": "liquidate(address)",
                        "reasons": ["external_call", "state_writer"],
                        "writes": ["collateral", "debt"],
                    },
                ],
                "access_control": {"privileged": [], "guards": [], "inline_auth": []},
            }
        ]
    }


def _project(tmp_path: Path, variant: str) -> Path:
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "test").mkdir()
    (tmp_path / "lib" / "forge-std" / "src").mkdir(parents=True)
    shutil.copyfile(SHIM, tmp_path / "lib" / "forge-std" / "src" / "Test.sol")
    shutil.copyfile(CASE / f"{variant}.sol", tmp_path / "src" / "LiquidationVault.sol")
    (tmp_path / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\nlibs = ["lib"]\nsolc_version = "0.8.20"\ndynamic_test_linking = false\n',
        encoding="utf-8",
    )
    (tmp_path / "remappings.txt").write_text(
        "forge-std/=lib/forge-std/src/\n", encoding="utf-8"
    )
    return tmp_path


def _write_poc(project: Path) -> Path:
    handoff = build_agent_handoff(
        project,
        _surface(),
        out_dir=project / "centurion_output" / "agent_handoff",
    )
    template = Path(handoff["handoff"]["template"]).read_text(encoding="utf-8")
    poc = project / "centurion_output" / "agent_handoff" / "CenturionHypothesis.t.sol"
    poc.write_text(
        template.replace("// __CENTURION_AI_TODO__", BODY.strip()),
        encoding="utf-8",
    )
    return poc


def test_anti_fake_rejects_fake_oracles_and_cheats() -> None:
    template = """
contract X {
    function test_x() public {
        %s
    }
}
"""
    assert any("assertTrue" in item for item in anti_fake_source(template % "assertTrue(true);"))
    assert any(
        "vm.store" in item
        for item in anti_fake_source(
            template % "vm.store(address(0), bytes32(0), bytes32(0)); assertGt(address(this).balance, 0);"
        )
    )
    assert any(
        "privileged" in item
        for item in anti_fake_source(
            template % "vm.prank(target.owner()); target.claim(); assertGt(target.balance(), 0);"
        )
    )
    assert anti_fake_source(
        template % "vm.prank(target.owner()); target.claim(); assertGt(target.balance(), 0);",
        attack_class="access_escalation",
    ) == []


@pytest.mark.skipif(shutil.which("forge") is None, reason="forge not installed")
def test_verify_poc_confirms_vuln_and_refutes_safe(tmp_path: Path) -> None:
    vuln = _project(tmp_path / "vuln", "vuln")
    poc = _write_poc(vuln)
    confirmed = verify_poc(
        vuln,
        poc,
        attack_class="liquidation_bypass",
        out_dir=vuln / "centurion_output" / "CONFIRMED_POCS",
    )
    assert confirmed["status"] == "confirmed", confirmed
    assert confirmed["judge"]["valid"] is True
    assert Path(confirmed["artifacts"]["report"]).is_file()
    assert Path(confirmed["artifacts"]["poc"]).is_file()

    safe = _project(tmp_path / "safe", "safe")
    safe_poc = _write_poc(safe)
    refuted = verify_poc(
        safe,
        safe_poc,
        attack_class="liquidation_bypass",
        out_dir=safe / "centurion_output" / "CONFIRMED_POCS",
    )
    assert refuted["status"] == "refuted", refuted
    assert not (safe / "centurion_output" / "CONFIRMED_POCS").exists()
