"""Stage 26: state-bridge noise reduction, guard discipline and clean handoffs."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import vuln_forge
from vuln_forge.core import contest_ledger
from vuln_forge.core.agent_handoff import (
    build_agent_handoff,
    render_agent_hypotheses,
    render_refuted,
    render_second_pass,
    validate_guard_row,
)
from vuln_forge.core.hypothesis_engine import HypothesisSpec
from vuln_forge.core.state_bridges import build_state_bridges, render_state_bridges

ROOT = Path(__file__).resolve().parents[1]


def _surface_noise() -> dict:
    contracts: list[dict] = []
    # Two sibling pool clones with the same non-accounting config variable.
    for name in ("AlphaPool", "BetaPool"):
        contracts.append(
            {
                "name": name,
                "file": f"src/{name}.sol",
                "state_variables": [
                    {
                        "name": "_storedFeeShares",
                        "type": "uint256",
                        "writers": [
                            {
                                "function": "borrow",
                                "file": f"src/{name}.sol",
                                "line": 10,
                            }
                        ],
                        "readers": [
                            {
                                "function": "claimFeeShares",
                                "file": f"src/{name}.sol",
                                "line": 20,
                            }
                        ],
                    }
                ],
                "entry_points": [],
                "access_control": {"privileged": [], "guards": [], "inline_auth": []},
            }
        )
    # A real cross-contract pair.
    contracts.extend(
        [
            {
                "name": "Vault",
                "file": "src/Vault.sol",
                "state_variables": [
                    {
                        "name": "totalAssets",
                        "type": "uint256",
                        "writers": [
                            {"function": "deposit", "file": "src/Vault.sol", "line": 8}
                        ],
                        "readers": [
                            {
                                "function": "previewRedeem",
                                "file": "src/Vault.sol",
                                "line": 12,
                            }
                        ],
                    }
                ],
                "entry_points": [],
                "access_control": {"privileged": [], "guards": [], "inline_auth": []},
            },
            {
                "name": "Engine",
                "file": "src/Engine.sol",
                "state_variables": [
                    {
                        "name": "totalAssets",
                        "type": "uint256",
                        "writers": [
                            {"function": "settle", "file": "src/Engine.sol", "line": 8}
                        ],
                        "readers": [
                            {"function": "liquidate", "file": "src/Engine.sol", "line": 12}
                        ],
                    }
                ],
                "entry_points": [],
                "access_control": {"privileged": [], "guards": [], "inline_auth": []},
            },
        ]
    )
    # Named special seam.
    contracts.extend(
        [
            {
                "name": "Transmuter",
                "file": "src/Transmuter.sol",
                "state_variables": [
                    {
                        "name": "principal",
                        "type": "uint256",
                        "writers": [
                            {"function": "transmute", "file": "src/Transmuter.sol", "line": 5}
                        ],
                        "readers": [],
                    }
                ],
                "entry_points": [],
                "access_control": {"privileged": [], "guards": [], "inline_auth": []},
            },
            {
                "name": "AlchemistV3",
                "file": "src/AlchemistV3.sol",
                "state_variables": [
                    {
                        "name": "principal",
                        "type": "uint256",
                        "writers": [],
                        "readers": [
                            {"function": "settle", "file": "src/AlchemistV3.sol", "line": 9}
                        ],
                    }
                ],
                "entry_points": [],
                "access_control": {"privileged": [], "guards": [], "inline_auth": []},
            },
        ]
    )
    # 24 more relevant cross-contract pairs, so the full set exceeds Top-25.
    for index in range(24):
        source = f"Source{index}"
        sink = f"Sink{index}"
        variable = f"pending{index}"
        contracts.extend(
            [
                {
                    "name": source,
                    "file": f"src/{source}.sol",
                    "state_variables": [
                        {
                            "name": variable,
                            "type": "uint256",
                            "writers": [
                                {
                                    "function": f"write{index}",
                                    "file": f"src/{source}.sol",
                                    "line": index + 1,
                                }
                            ],
                            "readers": [],
                        }
                    ],
                    "entry_points": [],
                    "access_control": {"privileged": [], "guards": [], "inline_auth": []},
                },
                {
                    "name": sink,
                    "file": f"src/{sink}.sol",
                    "state_variables": [
                        {
                            "name": variable,
                            "type": "uint256",
                            "writers": [],
                            "readers": [
                                {
                                    "function": f"read{index}",
                                    "file": f"src/{sink}.sol",
                                    "line": index + 2,
                                }
                            ],
                        }
                    ],
                    "entry_points": [],
                    "access_control": {"privileged": [], "guards": [], "inline_auth": []},
                },
            ]
        )
    return {"contracts": contracts}


def test_state_bridges_top25_and_noise_summary() -> None:
    payload = build_state_bridges(_surface_noise())
    assert payload["bridge_count"] > 25
    assert payload["top_bridge_count"] == 25
    assert len(payload["bridges"]) == 25
    assert payload["trivial_bridge_count"] >= 1
    assert payload["filtered_bridge_count"] == payload["trivial_bridge_count"]
    assert payload["cross_contract_count"] > 0
    assert payload["suppressed_examples"]
    assert not any(item["variable"] == "_storedFeeShares" for item in payload["bridges"])
    assert not any(item["name"] == "_storedFeeShares" for item in payload["variables"])
    assert any(item["variable"] == "principal" for item in payload["bridges"])
    text = render_state_bridges(payload, project="/tmp/project")
    assert "Top-25 Writer → Reader pairs" in text
    assert "Noise filter (Stage 26)" in text
    assert "suppressed clone/config" in text
    assert "Suppressed examples" in text
    assert "unique writer → reader pairs" in text


def _small_project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    (root / "src").mkdir(parents=True)
    (root / "src" / "Vault.sol").write_text(
        "pragma solidity ^0.8.20;\n"
        "contract Vault {\n"
        "    uint256 public totalAssets;\n"
        "    function deposit(uint256 assets) external { totalAssets += assets; }\n"
        "    function withdraw(uint256 assets) external { totalAssets -= assets; }\n"
        "}\n",
        encoding="utf-8",
    )
    (root / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\nlibs = ["lib"]\nsolc_version = "0.8.20"\n',
        encoding="utf-8",
    )
    return root


def _small_surface() -> dict:
    return {
        "contracts": [
            {
                "name": "Vault",
                "file": "src/Vault.sol",
                "state_variables": [
                    {
                        "name": "totalAssets",
                        "type": "uint256",
                        "writers": [
                            {"function": "deposit", "file": "src/Vault.sol", "line": 4},
                            {"function": "withdraw", "file": "src/Vault.sol", "line": 5},
                        ],
                        "readers": [],
                    }
                ],
                "entry_points": [
                    {
                        "function": "deposit",
                        "signature": "deposit(uint256)",
                        "file": "src/Vault.sol",
                        "line": 4,
                        "mutability": "nonpayable",
                        "reasons": ["state_writer"],
                        "writes": ["totalAssets"],
                        "reads": [],
                        "external_calls": [],
                        "modifiers": [],
                    },
                    {
                        "function": "withdraw",
                        "signature": "withdraw(uint256)",
                        "file": "src/Vault.sol",
                        "line": 5,
                        "mutability": "nonpayable",
                        "reasons": ["state_writer"],
                        "writes": ["totalAssets"],
                        "reads": [],
                        "external_calls": [],
                        "modifiers": [],
                    },
                ],
                "access_control": {"privileged": [], "guards": [], "inline_auth": []},
            }
        ]
    }


def test_agent_hypotheses_and_guard_templates(tmp_path: Path, monkeypatch) -> None:
    project = _small_project(tmp_path)
    monkeypatch.setenv("SOLGUARD_HISTORY_DIR", str(tmp_path / "history"))
    result = build_agent_handoff(
        project,
        _small_surface(),
        out_dir=project / "centurion_output" / "agent_handoff",
    )
    handoff = result["handoff"]
    hypotheses_md = Path(handoff["agent_hypotheses_md"])
    assert hypotheses_md.is_file()
    text = hypotheses_md.read_text(encoding="utf-8")
    for expected in (
        "Stage 26",
        "unverified_lead",
        "poc_ready",
        "confirmed",
        "low_qa",
        "refuted",
        "barrier",
        "bypass_attempt",
        "escalation_check",
        "How to use this file",
        "File map",
    ):
        assert expected in text, expected
    second = Path(handoff["second_pass_md"])
    refuted = Path(handoff["refuted_md"])
    assert second.is_file() and refuted.is_file()
    assert "Barrier (file:line)" in second.read_text(encoding="utf-8")
    assert "Bypass attempt" in refuted.read_text(encoding="utf-8")

    spec = HypothesisSpec(
        id="h-test",
        slice_id="state-1",
        title="test",
        severity_estimate="high",
        contract="Vault",
        functions=("deposit",),
        attack_class="accounting_desync",
        preconditions=(),
        exploit_steps=(),
        expected_oracle="balance increases",
        barrier="src/Vault.sol:4 (deposit)",
        bypass_attempt="tried a second call and the guard held",
        escalation_check="looped the call; still bounded",
        status="poc_ready",
        poc_path="test/poc/H.t.sol",
        report_path="centurion_output/SUBMISSIONS/H.md",
    )
    payload = spec.to_dict()
    assert payload["guard_fields_complete"] is True
    assert payload["status"] == "poc_ready"
    assert payload["barrier"].startswith("src/Vault.sol:4")

    low_row = {
        "id": "H1",
        "status": "low_qa",
        "barrier": "src/Vault.sol:4",
        "bypass_attempt": "second path held",
        "escalation_check": "loop remains dust",
        "poc_path": "test/poc/H1.t.sol",
        "reason": "dust",
    }
    assert "Barrier (file:line)" in render_second_pass([low_row])
    with pytest.raises(ValueError):
        render_second_pass([{**low_row, "barrier": ""}])
    with pytest.raises(ValueError):
        render_second_pass([{**low_row, "poc_path": ""}])

    refuted_row = {
        "id": "H2",
        "status": "refuted",
        "barrier": "src/Vault.sol:5 (withdraw)",
        "bypass_attempt": "tried a different order; guard held",
        "escalation_check": "not applicable; barrier held",
        "reason": "guarded",
    }
    assert "REFUTED" in render_refuted([refuted_row])
    with pytest.raises(ValueError):
        render_refuted([{**refuted_row, "barrier": ""}])
    assert validate_guard_row({"status": "refuted"}) == [
        "barrier",
        "bypass_attempt",
        "escalation_check",
    ]

    empty_md = render_agent_hypotheses("p", "Vault", [])
    assert "| — | — | — | — | — | — | — |" in empty_md


def test_ledger_onlend_immunefi_duplicate_is_gone(tmp_path: Path, monkeypatch) -> None:
    history = tmp_path / "history"
    contest_ledger.write_jsonl(
        history / "contests.jsonl",
        [
            {"id": "onlend-2026-12", "contest": "Onlend", "platform": "sherlock"},
            {"id": "plether", "contest": "Plether", "platform": "sherlock"},
            {"id": "onlend-immunefi", "contest": "Onlend-Immunefi", "platform": "immunefi"},
        ],
    )
    result = contest_ledger.remove_contest("Onlend-Immunefi", directory=history)
    assert result["removed"] == 1
    assert result["kept"] == ["Onlend", "Plether"]
    assert [row["contest"] for row in contest_ledger.read_jsonl(history / "contests.jsonl")] == [
        "Onlend",
        "Plether",
    ]

    monkeypatch.setenv("SOLGUARD_HISTORY_DIR", str(ROOT / "kb" / "history"))
    rows = contest_ledger.read_jsonl(ROOT / "kb" / "history" / "contests.jsonl")
    names = [row["contest"] for row in rows]
    assert "Onlend" in names and "Plether" in names
    assert "Onlend-Immunefi" not in names
    text = contest_ledger.render_ledger_stats()["text"]
    assert "Onlend" in text and "Plether" in text
    assert "Onlend-Immunefi" not in text
    assert vuln_forge.__version__ == "1.2.0"
