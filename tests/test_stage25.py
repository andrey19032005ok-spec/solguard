"""Stage 25: Detector v2, auto-sharding and Pre-Submit Reality Gate tests."""

from __future__ import annotations

import json
from pathlib import Path

from vuln_forge.core import contest_ledger
from vuln_forge.core.agent_handoff import build_agent_handoff
from vuln_forge.core.judge_calibration import (
    calibrate_submission,
    platform_severity_matrix,
)
from vuln_forge.core.reality_gate import (
    classify_novelty,
    detect_dos_duration_hours,
    scan_spec_risks,
)
from vuln_forge.core.verify_poc import verify_poc

ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# Synthetic projects
# ---------------------------------------------------------------------------


VAULT_SOURCE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    uint256 public totalAssets;
    mapping(address => uint256) public balanceOf;

    function deposit(uint256 assets) external payable {
        totalAssets += assets;
        balanceOf[msg.sender] += assets;
    }

    function withdraw(uint256 assets) external {
        totalAssets -= assets;
        balanceOf[msg.sender] -= assets;
    }

    function previewRedeem(uint256 shares) external view returns (uint256) {
        return shares;
    }

    function setFee(uint256 fee) external {
        totalAssets += fee;
    }
}
"""

ENGINE_SOURCE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Engine {
    uint256 public totalAssets;
    uint256 public collateral;

    function settle(uint256 amount) external {
        totalAssets -= amount;
    }

    function liquidate(address account) external {
        collateral -= 1;
    }
}
"""

ORDER_ENGINE_SOURCE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract OrderEngine {
    uint256 public pendingOrders;
    uint256 public totalAssets;
    address public oracle;
    mapping(address => uint256) public balanceOf;

    function createOrder(uint256 amount) external {
        pendingOrders += amount;
    }

    function executeOrder(uint256 amount) external {
        pendingOrders -= amount / 2;
        totalAssets -= amount;
    }

    function setOracle(address next) external {
        oracle = next;
    }

    function withdraw(uint256 amount) external {
        uint256 debit = amount;
        if (debit > balanceOf[msg.sender]) debit = balanceOf[msg.sender];
        totalAssets -= amount;
        balanceOf[msg.sender] -= debit;
    }
}
"""


def _write_project(tmp_path: Path, files: dict[str, str], *, pad_lines: int = 0) -> Path:
    root = tmp_path / "project"
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        prefix = "// stage25 padding\n" * pad_lines
        path.write_text(prefix + content, encoding="utf-8")
    (root / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\nlibs = ["lib"]\nsolc_version = "0.8.20"\n',
        encoding="utf-8",
    )
    return root


def _surface_vault_engine() -> dict:
    return {
        "contracts": [
            {
                "name": "Vault",
                "file": "src/Vault.sol",
                "state_variables": [
                    {
                        "name": "totalAssets",
                        "type": "uint256",
                        "visibility": "public",
                        "writers": [
                            {"function": "deposit", "file": "src/Vault.sol", "line": 8},
                            {"function": "withdraw", "file": "src/Vault.sol", "line": 13},
                            {"function": "setFee", "file": "src/Vault.sol", "line": 22},
                        ],
                        "readers": [
                            {"function": "previewRedeem", "file": "src/Vault.sol", "line": 18}
                        ],
                        "anomalies": [],
                        "informational": [],
                    }
                ],
                "entry_points": [
                    {
                        "function": "deposit",
                        "signature": "deposit(uint256)",
                        "file": "src/Vault.sol",
                        "line": 8,
                        "payable": True,
                        "mutability": "nonpayable",
                        "reasons": ["payable", "state_writer"],
                        "writes": ["totalAssets", "balanceOf"],
                        "reads": [],
                        "external_calls": [],
                        "modifiers": [],
                    },
                    {
                        "function": "withdraw",
                        "signature": "withdraw(uint256)",
                        "file": "src/Vault.sol",
                        "line": 13,
                        "mutability": "nonpayable",
                        "reasons": ["state_writer"],
                        "writes": ["totalAssets", "balanceOf"],
                        "reads": ["balanceOf"],
                        "external_calls": [],
                        "modifiers": [],
                    },
                    {
                        "function": "previewRedeem",
                        "signature": "previewRedeem(uint256)",
                        "file": "src/Vault.sol",
                        "line": 18,
                        "mutability": "view",
                        "reasons": [],
                        "writes": [],
                        "reads": ["totalAssets"],
                        "external_calls": [],
                        "modifiers": [],
                    },
                    {
                        "function": "setFee",
                        "signature": "setFee(uint256)",
                        "file": "src/Vault.sol",
                        "line": 22,
                        "mutability": "nonpayable",
                        "reasons": ["state_writer"],
                        "writes": ["totalAssets"],
                        "reads": [],
                        "external_calls": [],
                        "modifiers": ["onlyOwner"],
                        "auth": True,
                    },
                ],
                "access_control": {"privileged": [], "guards": [], "inline_auth": []},
            },
            {
                "name": "Engine",
                "file": "src/Engine.sol",
                "state_variables": [
                    {
                        "name": "totalAssets",
                        "type": "uint256",
                        "visibility": "public",
                        "writers": [
                            {"function": "settle", "file": "src/Engine.sol", "line": 8}
                        ],
                        "readers": [
                            {"function": "liquidate", "file": "src/Engine.sol", "line": 12}
                        ],
                        "anomalies": [],
                        "informational": [],
                    }
                ],
                "entry_points": [
                    {
                        "function": "settle",
                        "signature": "settle(uint256)",
                        "file": "src/Engine.sol",
                        "line": 8,
                        "mutability": "nonpayable",
                        "reasons": ["state_writer"],
                        "writes": ["totalAssets"],
                        "reads": ["totalAssets"],
                        "external_calls": [],
                        "modifiers": [],
                    },
                    {
                        "function": "liquidate",
                        "signature": "liquidate(address)",
                        "file": "src/Engine.sol",
                        "line": 12,
                        "mutability": "nonpayable",
                        "reasons": ["state_writer"],
                        "writes": ["collateral"],
                        "reads": ["totalAssets"],
                        "external_calls": [],
                        "modifiers": [],
                    },
                ],
                "access_control": {"privileged": [], "guards": [], "inline_auth": []},
            },
        ]
    }


def _surface_order_engine() -> dict:
    return {
        "contracts": [
            {
                "name": "OrderEngine",
                "file": "src/OrderEngine.sol",
                "state_variables": [
                    {
                        "name": "pendingOrders",
                        "type": "uint256",
                        "visibility": "public",
                        "writers": [
                            {"function": "createOrder", "file": "src/OrderEngine.sol", "line": 8}
                        ],
                        "readers": [
                            {"function": "executeOrder", "file": "src/OrderEngine.sol", "line": 12}
                        ],
                        "anomalies": [],
                        "informational": [],
                    },
                    {
                        "name": "totalAssets",
                        "type": "uint256",
                        "visibility": "public",
                        "writers": [
                            {"function": "executeOrder", "file": "src/OrderEngine.sol", "line": 12},
                            {"function": "withdraw", "file": "src/OrderEngine.sol", "line": 21},
                        ],
                        "readers": [{"function": "withdraw", "file": "src/OrderEngine.sol", "line": 21}],
                        "anomalies": [],
                        "informational": [],
                    },
                    {
                        "name": "oracle",
                        "type": "address",
                        "visibility": "public",
                        "writers": [
                            {"function": "setOracle", "file": "src/OrderEngine.sol", "line": 17}
                        ],
                        "readers": [],
                        "anomalies": [],
                        "informational": [],
                    },
                ],
                "entry_points": [
                    {
                        "function": "createOrder",
                        "signature": "createOrder(uint256)",
                        "file": "src/OrderEngine.sol",
                        "line": 8,
                        "mutability": "nonpayable",
                        "reasons": ["state_writer"],
                        "writes": ["pendingOrders"],
                        "reads": [],
                        "external_calls": [],
                        "modifiers": [],
                    },
                    {
                        "function": "executeOrder",
                        "signature": "executeOrder(uint256)",
                        "file": "src/OrderEngine.sol",
                        "line": 12,
                        "mutability": "nonpayable",
                        "reasons": ["state_writer"],
                        "writes": ["totalAssets", "pendingOrders"],
                        "reads": ["pendingOrders"],
                        "external_calls": [],
                        "modifiers": [],
                    },
                    {
                        "function": "setOracle",
                        "signature": "setOracle(address)",
                        "file": "src/OrderEngine.sol",
                        "line": 17,
                        "mutability": "nonpayable",
                        "reasons": ["state_writer"],
                        "writes": ["oracle"],
                        "reads": [],
                        "external_calls": [],
                        "modifiers": ["onlyOwner"],
                        "auth": True,
                    },
                    {
                        "function": "withdraw",
                        "signature": "withdraw(uint256)",
                        "file": "src/OrderEngine.sol",
                        "line": 21,
                        "mutability": "nonpayable",
                        "reasons": ["state_writer"],
                        "writes": ["totalAssets", "balanceOf"],
                        "reads": ["balanceOf", "totalAssets"],
                        "external_calls": [],
                        "modifiers": [],
                    },
                ],
                "access_control": {"privileged": [], "guards": [], "inline_auth": []},
            }
        ]
    }


def _handoff(project: Path, surface: dict, monkeypatch, **kwargs) -> dict:
    history = project / "history"
    history.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("SOLGUARD_HISTORY_DIR", str(history))
    return build_agent_handoff(
        project,
        surface,
        out_dir=project / "centurion_output" / "agent_handoff",
        **kwargs,
    )


# ---------------------------------------------------------------------------
# 0. Ledger cleanup
# ---------------------------------------------------------------------------


def test_alchemixv3_draft_absent_and_ledger_stats_clean(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("SOLGUARD_HISTORY_DIR", raising=False)
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    contests = ROOT / "kb" / "history" / "contests.jsonl"
    records = contest_ledger.read_jsonl(contests)
    names = [str(record.get("contest") or "") for record in records]
    assert "AlchemixV3" not in names
    assert names.count("Onlend") == 1
    assert names.count("Plether") == 1
    plether = next(record for record in records if record.get("contest") == "Plether")
    assert plether["missed"] == 13 and plether["dismissed"] == 1
    stats = contest_ledger.render_ledger_stats()
    assert "Onlend" in stats["text"]
    assert "Plether" in stats["text"]
    assert "AlchemixV3" not in stats["text"]


def test_remove_contest_only_removes_the_named_draft(tmp_path) -> None:
    history = tmp_path / "history"
    contest_ledger.write_jsonl(
        history / "contests.jsonl",
        [
            {"id": "onlend-2026-12", "contest": "Onlend", "platform": "sherlock"},
            {"id": "alchemixv3", "contest": "AlchemixV3", "platform": "immunefi"},
            {"id": "plether", "contest": "Plether", "platform": "sherlock"},
        ],
    )
    result = contest_ledger.remove_contest("AlchemixV3", directory=history)
    assert result["removed"] == 1
    assert result["kept"] == ["Onlend", "Plether"]
    assert [row["contest"] for row in contest_ledger.read_jsonl(history / "contests.jsonl")] == [
        "Onlend",
        "Plether",
    ]


# ---------------------------------------------------------------------------
# 1. Financial gravity + auto-sharding
# ---------------------------------------------------------------------------


def test_slices_rank_gravity_and_shard_large_scope(tmp_path, monkeypatch) -> None:
    project = _write_project(
        tmp_path,
        {"src/Vault.sol": VAULT_SOURCE, "src/Engine.sol": ENGINE_SOURCE},
        pad_lines=4001,
    )
    result = _handoff(project, _surface_vault_engine(), monkeypatch)
    handoff = result["handoff"]
    slices = (project / "centurion_output" / "agent_handoff" / "SLICES.md").read_text(
        encoding="utf-8"
    )
    assert "Financial gravity ranking (Stage 25)" in slices
    assert slices.index("`Vault.deposit`") < slices.index("`Vault.previewRedeem`")
    assert "Low-gravity tail" in slices
    assert "Vault.previewRedeem" in slices
    assert handoff["module_shards_md"]
    shards = Path(handoff["module_shards_md"]).read_text(encoding="utf-8")
    assert "MODULE_SHARDS" in shards
    assert "Vault" in shards and "Engine" in shards
    assert 2 <= handoff["module_shards"]["module_count"] <= 4
    assert handoff["module_shards"]["total_lines"] > 7000


def test_module_shards_not_written_for_small_scope(tmp_path, monkeypatch) -> None:
    project = _write_project(
        tmp_path, {"src/Vault.sol": VAULT_SOURCE, "src/Engine.sol": ENGINE_SOURCE}
    )
    result = _handoff(project, _surface_vault_engine(), monkeypatch)
    assert not (
        project / "centurion_output" / "agent_handoff" / "MODULE_SHARDS.md"
    ).is_file()
    forced = _handoff(
        project,
        _surface_vault_engine(),
        monkeypatch,
        force_shards=True,
    )
    assert forced["handoff"]["module_shards_md"]
    assert (
        project / "centurion_output" / "agent_handoff" / "MODULE_SHARDS.md"
    ).is_file()


# ---------------------------------------------------------------------------
# 2. STATE_BRIDGES
# ---------------------------------------------------------------------------


def test_state_bridges_writer_reader_pairs(tmp_path, monkeypatch) -> None:
    project = _write_project(
        tmp_path, {"src/Vault.sol": VAULT_SOURCE, "src/Engine.sol": ENGINE_SOURCE}
    )
    result = _handoff(project, _surface_vault_engine(), monkeypatch)
    path = Path(result["handoff"]["state_bridges_md"])
    text = path.read_text(encoding="utf-8")
    assert "STATE_BRIDGES" in text
    assert "Vault.deposit" in text
    assert "Engine.settle" in text
    assert "Vault.previewRedeem" in text
    assert "Engine.liquidate" in text
    assert "cross-contract" in text
    assert "src/Vault.sol:" in text
    assert "src/Engine.sol:" in text
    assert result["handoff"]["state_bridges"]["bridge_count"] > 0


# ---------------------------------------------------------------------------
# 3. ASYNC_FREE_OPTION + ASYMMETRIC_ACCOUNTING
# ---------------------------------------------------------------------------


def test_chain_candidates_include_structural_detectors(tmp_path, monkeypatch) -> None:
    project = _write_project(
        tmp_path, {"src/OrderEngine.sol": ORDER_ENGINE_SOURCE}
    )
    result = _handoff(project, _surface_order_engine(), monkeypatch)
    text = (project / "centurion_output" / "agent_handoff" / "CHAIN_CANDIDATES.md").read_text(
        encoding="utf-8"
    )
    assert "ASYNC_FREE_OPTION" in text
    assert "createOrder" in text and "executeOrder" in text
    assert "executionWindow" in text
    assert "dust/zero-value queue head" in text
    assert "ASYMMETRIC_ACCOUNTING" in text
    assert "accumulator_without_mirror" in text
    assert "local_clamp_global_full_debit" in text
    assert "rotation_without_watermark" in text
    assert result["handoff"]["async_free_options"]
    assert result["handoff"]["asymmetric_accounting"]


# ---------------------------------------------------------------------------
# 4. Smart Top-8 PAST_LESSONS
# ---------------------------------------------------------------------------


def _lesson(index: int, outcome: str, signals: list[str], types: list[str]) -> dict:
    return {
        "id": f"lesson-{index:03d}",
        "contest": f"Contest{index % 4}",
        "platform": "sherlock",
        "protocol_types": types,
        "outcome": outcome,
        "final_severity": "High" if index % 3 else "Critical",
        "code_signals": signals,
        "mechanic": f"mechanic {index}",
        "why_failed": f"why {index}",
        "check_rule": f"rule {index}",
    }


def test_past_lessons_top8_and_dismissed_warnings(tmp_path) -> None:
    history = tmp_path / "history"
    history.mkdir()
    cards = []
    for index in range(10):
        cards.append(
            _lesson(index, "MISSED", ["syncAccount", "idleLiquidity"], ["lending"])
        )
    for index in range(10, 20):
        cards.append(_lesson(index, "OVER_DOWNGRADED", [], ["lending"]))
    for index in range(20, 25):
        cards.append(
            _lesson(index, "DISMISSED", ["syncAccount"], ["lending"])
        )
    cards.append(_lesson(99, "HIT", ["unrelatedSignal"], ["nft"]))
    contest_ledger.write_jsonl(history / "lessons.jsonl", cards)
    out = tmp_path / "handoff"
    result = contest_ledger.write_past_lessons_brief(
        out,
        ["lending"],
        ["syncAccount", "idleLiquidity"],
        directory=history,
    )
    text = (out / "PAST_LESSONS.md").read_text(encoding="utf-8")
    assert len(result["selected"]) == 8
    assert len(result["dismissed_warnings"]) == 2
    assert "score " in text
    assert "Matched code signals" in text
    assert "lesson-099" not in text
    assert text.count("### [HISTORY:") == 10
    assert "DISMISSED warnings" in text
    assert all(score > 0 for score in result["scores"].values())


# ---------------------------------------------------------------------------
# 5. Pre-Submit Reality Gate
# ---------------------------------------------------------------------------


def test_spec_risks_detect_known_issue_and_out_of_scope(tmp_path) -> None:
    root = tmp_path / "spec"
    root.mkdir()
    (root / "README.md").write_text(
        "The withdraw path is a known issue and is out of scope for this contest.\n",
        encoding="utf-8",
    )
    (root / "docs").mkdir()
    (root / "docs" / "SPEC.md").write_text(
        "The deposit dust case is trusted and accepted risk by design.\n",
        encoding="utf-8",
    )
    source = (
        "contract C { function test_x() public { "
        "target.withdraw(1); target.deposit(1); assertGt(profit, 0); } }"
    )
    result = scan_spec_risks(root, source)
    assert result["docs_scanned"]
    assert result["needs_manual_override"] is True
    assert result["status"] == "blocking"
    markers = {item["marker"] for item in result["warnings"]}
    assert "known issue" in markers
    assert "out of scope" in markers
    assert all(item["line"] >= 1 for item in result["warnings"])


def test_novelty_tier_high_signal_vs_commodity() -> None:
    high = classify_novelty(
        "function test_x() public { vm.warp(block.timestamp + 2 days); "
        "vm.prank(attacker); target.deposit(1 ether); "
        "vm.prank(attacker); target.borrow(1 ether); target.liquidate(attacker); "
        "assertGt(profit, 0); }",
        "profit (wei): 1000",
        attack_class="accounting_desync",
    )
    assert high["tier"] == "high_signal_logic"
    assert "measured economic delta" in high["high_signal"]

    commodity = classify_novelty(
        "function test_x() public { vm.prank(owner); target.setFee(1); "
        "assertGt(profit, 0); }",
        "",
        attack_class="access_escalation",
        judge={"trust_model": {"requires_admin": True}},
    )
    assert commodity["tier"] == "commodity_pattern"
    assert any("privileged" in item for item in commodity["commodity"])


def test_platform_matrix_immunefi_vs_sherlock() -> None:
    assert (
        platform_severity_matrix("immunefi", "high", dos=True, dos_duration_hours=24)[
            "severity"
        ]
        == "high"
    )
    medium = platform_severity_matrix(
        "immunefi", "high", dos=True, dos_duration_hours=2
    )
    assert medium["severity"] == "medium"
    assert "immunefi_dos_1h_medium" in medium["rules"]
    low = platform_severity_matrix(
        "immunefi", "high", dos=True, dos_duration_hours=0.5
    )
    assert low["severity"] == "low"
    no_funds = platform_severity_matrix("immunefi", "high", no_funds_at_risk=True)
    assert no_funds["severity"] == "low"
    sherlock = platform_severity_matrix(
        "sherlock",
        "high",
        dust=True,
        victim_loss_usd=5,
        tvl_usd=100_000,
    )
    assert sherlock["severity"] == "invalid"
    assert "sherlock_dust_under_1pct_under_10usd_invalid" in sherlock["rules"]


def test_calibrate_submission_uses_platform_matrix() -> None:
    dos_poc = {
        "source": (
            "function test_x() public { vm.warp(block.timestamp + 2 hours); "
            "assertGt(gasUsed, 0); }"
        ),
        "trace": "[PASS] test_x()",
        "verification_status": "passed",
        "verification_kind": "verify-poc",
        "severity": "high",
    }
    dos = calibrate_submission(
        dos_poc,
        {"severity": "high", "attack_class": "dos"},
        platform="immunefi",
        dos=True,
        verified=True,
    )
    assert dos["calibrated_severity"] == "medium"
    assert dos["platform_matrix"]["rules"] == ["immunefi_dos_1h_medium"]

    dust = calibrate_submission(
        {
            "source": "assertGt(profit, 0);",
            "trace": "profit (wei): 1000",
            "verification_status": "passed",
            "verification_kind": "verify-poc",
            "severity": "high",
        },
        {"severity": "high"},
        platform="sherlock",
        dust_unprofitable=True,
        victim_loss_usd=5.0,
        tvl_usd=100_000.0,
        verified=True,
    )
    assert dust["calibrated_severity"] == "invalid"
    assert dust["valid"] is False
    assert "sherlock_dust_under_1pct_under_10usd_invalid" in dust["platform_matrix"]["rules"]


def test_detect_dos_duration_hours() -> None:
    assert detect_dos_duration_hours("vm.warp(block.timestamp + 2 days)") == 48.0
    assert detect_dos_duration_hours("grief for 90 minutes") == 1.5
    assert detect_dos_duration_hours("24h outage") == 24.0


POC_SOURCE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract CenturionAttack_Vault {
    function test_centurion_hypothesis() public {
        vm.warp(block.timestamp + 2 hours);
        target.deposit(1 ether);
        target.withdraw(1 ether);
        target.claim();
        uint256 profit = 1000;
        assertGt(profit, 0);
    }
}
"""


def _fake_forge(*args, **kwargs) -> dict:
    return {
        "returncode": 0,
        "stdout": "[PASS] test_centurion_hypothesis()\\nprofit (wei): 1000\\n",
        "stderr": "",
        "timed_out": False,
    }


def test_verify_poc_emits_reality_gate_fields(tmp_path, monkeypatch) -> None:
    project = tmp_path / "project"
    project.mkdir()
    poc = tmp_path / "CenturionAttack_Vault.t.sol"
    poc.write_text(POC_SOURCE, encoding="utf-8")
    monkeypatch.setattr("vuln_forge.core.verify_poc.run_command", _fake_forge)
    result = verify_poc(
        project,
        poc,
        attack_class="accounting_desync",
        platform="immunefi",
        out_dir=tmp_path / "out",
    )
    assert result["status"] == "confirmed", result
    assert result["spec_risk_warnings"] == []
    assert result["needs_manual_override"] is False
    assert result["novelty_tier"] == "high_signal_logic"
    assert result["novelty"]["high_signal"]
    verification = json.loads(
        (Path(result["artifacts"]["dir"]) / "verification.json").read_text(
            encoding="utf-8"
        )
    )
    assert "novelty_tier" in verification
    assert "spec_risk_warnings" in verification


def test_verify_poc_blocks_known_issue_with_manual_override(tmp_path, monkeypatch) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "README.md").write_text(
        "The deposit path is a known issue; do not submit it.\n", encoding="utf-8"
    )
    poc = tmp_path / "CenturionAttack_Vault.t.sol"
    poc.write_text(POC_SOURCE, encoding="utf-8")
    monkeypatch.setattr("vuln_forge.core.verify_poc.run_command", _fake_forge)
    result = verify_poc(
        project,
        poc,
        attack_class="accounting_desync",
        platform="immunefi",
        out_dir=tmp_path / "out",
    )
    assert result["status"] == "needs_manual_override"
    assert result["needs_manual_override"] is True
    assert result["spec_risk_warnings"]
    assert "spec_risk" in result["status_warning"]
    verification = Path(result["artifacts"]["verification"])
    assert verification.is_file()
    payload = json.loads(verification.read_text(encoding="utf-8"))
    assert payload["status"] == "needs_manual_override"
    assert payload["spec_risk_warnings"]
    assert not (
        tmp_path / "out" / "CenturionAttack_Vault_test_centurion_hypothesis"
    ).exists()
