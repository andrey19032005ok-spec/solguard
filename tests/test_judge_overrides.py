"""Stage 22: scale-break, spec-violation and escalation judge overrides."""

from __future__ import annotations

from vuln_forge.core.judge_calibration import calibrate_submission


def _poc(**overrides):
    payload = {
        "source": "function test_CenturionAttack() public { assertGt(profit, 0); }",
        "trace": 'emit log_named_uint("profit (wei)", 5000000)',
        "impact_verified": True,
        "verification_status": "passed",
        "verification_kind": "verify-poc",
    }
    payload.update(overrides)
    return payload


def test_scale_break_override_beats_slight_and_dust() -> None:
    result = calibrate_submission(
        _poc(),
        {"severity": "medium", "description": "rounding was documented as slightly bounded"},
        natspec_documented=True,
        documented_as_slight=True,
        forced_liquidation=True,
        unbounded_loop=True,
        scale_break_override=True,
    )
    assert result["valid"] is True
    assert result["calibrated_severity"] in {"medium", "high"}
    assert any(
        item["rule"] == "scale_break_override" for item in result["overrides"]
    )
    assert result["status"] == "confirmed"


def test_spec_violation_override_keeps_medium_despite_dust() -> None:
    result = calibrate_submission(
        _poc(trace='emit log_named_uint("profit (wei)", 1)'),
        {"severity": "medium", "description": "rounding direction violates the spec"},
        dust_unprofitable=True,
        spec_invariant_violation=True,
        rounding_direction_violation=True,
        spec_violation_override=True,
    )
    assert result["valid"] is True
    assert result["calibrated_severity"] in {"medium", "high"}
    assert any(
        item["rule"] == "spec_violation_override" for item in result["overrides"]
    )


def test_leans_accepted_requires_escalation_before_low_qa() -> None:
    result = calibrate_submission(
        _poc(),
        {"severity": "medium", "description": "bounded single-step rounding"},
        natspec_documented=True,
        leans_accepted=True,
    )
    assert result["status"] == "needs_escalation"
    assert result["confirmed"] is False
    assert result["export_to_confirmed_pocs"] is False
    assert result["primary_reason"] == "needs_escalation"
    assert "idleLiquidity" in result["verdict"]

    checked = calibrate_submission(
        _poc(),
        {"severity": "medium", "description": "bounded single-step rounding"},
        natspec_documented=True,
        leans_accepted=True,
        escalation_checked=True,
    )
    assert checked["status"] == "low_qa"
    assert checked["confirmed"] is False
