"""Stage 22: exploit-chain assembly and amplification tests."""

from __future__ import annotations

from vuln_forge.core.chain_engine import (
    build_chain_candidates,
    extract_primitives,
    render_chain_candidates,
)


def _surface() -> dict:
    return {
        "contracts": [
            {
                "name": "Lending",
                "file": "src/Lending.sol",
                "state_variables": [
                    {
                        "name": "totalAssets",
                        "type": "uint256",
                        "visibility": "public",
                        "anomalies": [],
                        "informational": [
                            {
                                "kind": "coupled_state_anomaly",
                                "functions": ["poke"],
                                "detail": "guarded accrual writers but a direct poke",
                            }
                        ],
                    }
                ],
                "entry_points": [
                    {
                        "function": "accrue",
                        "signature": "accrue()",
                        "reasons": ["state_writer"],
                        "writes": ["totalAssets"],
                        "reads": ["totalDebt"],
                        "modifiers": [],
                    },
                    {
                        "function": "updateState",
                        "signature": "updateState()",
                        "reasons": ["state_writer"],
                        "writes": ["totalDebt"],
                        "reads": ["totalAssets"],
                        "modifiers": [],
                    },
                    {
                        "function": "withdraw",
                        "signature": "withdraw(uint256)",
                        "reasons": ["state_writer"],
                        "writes": ["balances"],
                        "reads": ["totalAssets"],
                        "modifiers": [],
                    },
                    {
                        "function": "liquidate",
                        "signature": "liquidate(address)",
                        "reasons": ["state_writer"],
                        "writes": ["debt"],
                        "reads": ["totalAssets", "totalDebt", "health"],
                        "modifiers": [],
                    },
                ],
            }
        ]
    }


def test_extracts_amplifiable_primitive_and_coupled_state_lead() -> None:
    primitives = extract_primitives(_surface())
    accrue = next(item for item in primitives if item.function == "accrue")
    assert accrue.effect_type == "stale_accrual"
    assert accrue.amplifiable is True
    assert "loopability" in accrue.amplifiers
    assert "non_linear_multiplier" in accrue.amplifiers
    coupled = [
        item for item in primitives if item.kind == "coupled_state_anomaly"
    ]
    assert coupled and coupled[0].amplifiable


def test_links_low_primitives_to_liquidation_sink() -> None:
    candidates = build_chain_candidates(_surface(), max_candidates=30)
    paths = {candidate.path for candidate in candidates}
    assert ("accrue", "withdraw") in paths
    assert ("accrue", "liquidate") in paths
    assert ("accrue", "updateState", "liquidate") in paths
    top = candidates[0]
    assert top.score >= 6
    assert top.overlap_vars
    assert top.questions


def test_renders_chain_candidates_handoff() -> None:
    primitives = extract_primitives(_surface())
    candidates = build_chain_candidates(_surface(), max_candidates=30)
    markdown = render_chain_candidates(
        candidates,
        primitives,
        project="/tmp/lending",
        contract="Lending",
    )
    for expected in (
        "CHAIN CANDIDATES (Stage 22)",
        "AMPLIFIABLE_PRIMITIVE",
        "coupled_state_anomaly",
        "accrue",
        "liquidate",
        "idleLiquidity",
        "Guard-Bypass",
    ):
        assert expected in markdown, expected
