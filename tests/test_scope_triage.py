"""Stage 20.1: strict scope parser and Triage Pack tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vuln_forge.core.scope import Scope
from vuln_forge.core.triage_pack import build_triage_pack


def test_scope_parser_ignores_comments_and_rejects_missing(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "A.sol").write_text("pragma solidity ^0.8.20; contract A {}", encoding="utf-8")
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("# scope\n\nsrc/A.sol\n// comment\n", encoding="utf-8")
    scope = Scope.from_file(scope_file, tmp_path)
    assert len(scope) == 1
    assert scope.contains(tmp_path / "src" / "A.sol")
    assert scope.relative_paths == ["src/A.sol"]

    (tmp_path / "missing.txt").write_text("src/Missing.sol\n", encoding="utf-8")
    with pytest.raises(ValueError):
        Scope.from_file(tmp_path / "missing.txt", tmp_path)
    (tmp_path / "escape.txt").write_text("../Outside.sol\n", encoding="utf-8")
    with pytest.raises(ValueError):
        Scope.from_file(tmp_path / "escape.txt", tmp_path)


def test_triage_pack_generates_confirmed_hot_leads_and_access_matrix(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text(
        """
        pragma solidity ^0.8.20;
        contract Vault {
            address public owner;
            uint256 public total;
            function initialize(address newOwner) external { owner = newOwner; }
            function withdraw() external { payable(msg.sender).call{value: 1}(""); }
        }
        """,
        encoding="utf-8",
    )
    result = {
        "steps": [
            {
                "solguard": {
                    "findings": [
                        {
                            "rule_id": "SOL-126",
                            "severity": "critical",
                            "title": "Unprotected initializer",
                            "file": "src/Vault.sol",
                            "line": 5,
                        }
                    ]
                }
            },
            {},
            {
                "defi_harnesses": {
                    "harnesses": [
                        {
                            "status": "confirmed",
                            "kind": "cross_function_reentrancy",
                            "contract_name": "CenturionCrossFunctionHarness",
                            "title": "Cross-function reentrancy",
                            "attack_class": "callback_bypass",
                            "functions": ["withdraw", "transfer"],
                            "source": "contract CenturionCrossFunctionHarness { function test_centurion_cross_function_reentrancy() public { assertGt(1, 0); } }",
                            "trace": "Suite result: ok",
                        }
                    ]
                },
                "hypothesis_engine": {
                    "hypotheses": [
                        {
                            "id": "hyp-1",
                            "status": "refuted",
                            "severity_estimate": "high",
                            "title": "Unconfirmed accounting drift",
                            "functions": ["withdraw"],
                        }
                    ]
                },
            },
            {"targets": [], "invariant": {"status": "skipped"}},
        ],
        "poc": {},
        "calibration": {},
    }
    surface = {
        "contracts": [
            {
                "name": "Vault",
                "file": "src/Vault.sol",
                "access_control": {
                    "privileged": [{"role": "owner"}],
                    "guards": ["onlyOwner"],
                    "setters_missing_sanity_checks": ["initialize"],
                },
                "state_variables": [
                    {
                        "name": "owner",
                        "line": 3,
                        "anomalies": [{"kind": "unprotected_writer"}],
                    }
                ],
                "entry_points": [
                    {
                        "function": "withdraw",
                        "line": 6,
                        "payable": False,
                        "reasons": ["external_call", "tainted_sink"],
                        "external_calls": [{"target": "msg.sender", "method": "call"}],
                    }
                ],
            }
        ]
    }
    pack = build_triage_pack(result, tmp_path, tmp_path / "centurion_output", surface=surface)
    output = tmp_path / "centurion_output"
    assert (output / "HOT_LEADS.md").is_file()
    assert (output / "ACCESS_MATRIX.md").is_file()
    assert (output / "TRIAGE_PACK.json").is_file()
    assert (output / "CONFIRMED_POCS").is_dir()
    hot = (output / "HOT_LEADS.md").read_text(encoding="utf-8")
    assert "Unprotected initializer" in hot
    assert "unprotected_writer" in hot
    assert "src/Vault.sol" in hot
    access = (output / "ACCESS_MATRIX.md").read_text(encoding="utf-8")
    assert "owner" in access
    assert "onlyOwner" in access
    manifest = json.loads((output / "TRIAGE_PACK.json").read_text(encoding="utf-8"))
    assert manifest["hot_leads"] >= 2
    assert pack["confirmed_pocs_dir"].endswith("CONFIRMED_POCS")


def test_triage_pack_does_not_export_without_explicit_green_verification(
    tmp_path: Path,
) -> None:
    source = "contract Candidate { function test_candidate() public {} }"
    result = {
        "poc": {
            "source": source,
            "judge": {
                "status": "unverified_lead",
                "valid": True,
                "export_to_confirmed_pocs": True,
            },
        },
        "calibration": {"passed": True},
        "steps": [],
    }

    pack = build_triage_pack(result, tmp_path, tmp_path / "out")

    assert pack["confirmed_pocs"] == []
    assert not list((tmp_path / "out" / "CONFIRMED_POCS").glob("*.t.sol"))

    # Legacy data with no verification evidence must also fail closed.
    result["poc"]["judge"] = {"valid": True}
    build_triage_pack(result, tmp_path, tmp_path / "out-legacy")
    assert not list((tmp_path / "out-legacy" / "CONFIRMED_POCS").glob("*.t.sol"))
