"""Stage 19.2: judge calibration rules and submission report."""

from __future__ import annotations

from vuln_forge.core.judge_calibration import (
    calibrate_invariant,
    calibrate_submission,
    parse_impact,
    render_invariant_report,
    render_submission_report,
)


def _poc(**overrides):
    payload = {
        "source": "function test_CenturionAttack() public { assertGt(profit, 0); }",
        "trace": 'emit log_named_uint("profit (wei)", 1000000000000000000)',
        "impact_verified": True,
        "verification_status": "passed",
        "verification_kind": "verify-poc",
    }
    payload.update(overrides)
    return payload


def test_parse_impact_reads_forge_numbers():
    metrics = parse_impact(
        'log_named_uint("profit (wei)", 1234)\nvictimLoss: 99\nattack capital: 500',
        "",
    )
    assert metrics["profit_wei"] == 1234
    assert metrics["victim_loss_wei"] == 99
    assert metrics["capital_wei"] == 500


def test_admin_only_is_low_qa_without_access_escalation():
    result = calibrate_submission(
        _poc(
            source="vm.prank(owner); target.adminWithdraw(); assertGt(profit, 0);",
            trace='profit (wei): 1000',
        ),
        {"description": "owner drains the vault", "severity": "high"},
    )
    assert result["calibrated_severity"] == "low"
    assert result["valid"] is False
    assert result["primary_reason"] == "privileged_role_dependency"
    assert "without proven access escalation" in result["verdict"]


def test_proven_access_escalation_is_allowed():
    result = calibrate_submission(
        _poc(
            source="vm.prank(attacker); target.takeOwnership(); assertEq(target.owner(), attacker);",
            trace='profit (wei): 1000',
        ),
        {"severity": "high", "attack_class": "access_escalation"},
        access_escalation_proven=True,
    )
    assert result["valid"] is True
    assert result["calibrated_severity"] in {"high", "medium"}


def test_dust_profit_is_low_qa_unless_spec_violation_or_scalable():
    result = calibrate_submission(
        _poc(trace='profit (wei): 1'),
        {"severity": "high"},
    )
    assert result["calibrated_severity"] == "low"
    assert result["valid"] is False
    assert any("dust" in reason.lower() for reason in result["reasons"])
    assert result["qa_downgrades"][0]["rule"] == "dust_unprofitable"

    repeatable = calibrate_submission(
        _poc(trace="profit (wei): 1"),
        {"severity": "high"},
        repeatable=True,
        scalable_free=True,
    )
    assert repeatable["calibrated_severity"] == "high"
    specified = calibrate_submission(
        _poc(trace="profit (wei): 1"),
        {"severity": "high"},
        spec_invariant_violation=True,
    )
    assert specified["calibrated_severity"] == "high"


def test_verified_gate_requires_explicit_green_test_evidence():
    result = calibrate_submission(
        {
            "source": "assertGt(attackerProfit, 0);",
            "trace": "profit (wei): 1000000",
            "impact_verified": True,
        },
        {"severity": "high"},
    )
    assert result["status"] == "unverified_lead"
    assert result["confirmed"] is False
    assert result["export_to_confirmed_pocs"] is False
    assert result["primary_reason"] == "unverified_lead"


def test_natspec_admin_misconfiguration_and_chainlink_judge_rules():
    natspec = calibrate_submission(
        _poc(natspec="@notice This accepted behavior is by design."),
        {"severity": "high"},
    )
    assert natspec["calibrated_severity"] == "low"
    assert natspec["qa_downgrades"][0]["rule"] == "natspec_documented"

    target_natspec = calibrate_submission(
        _poc(
            target_source=(
                "contract Vault {\n"
                "    /// @notice Withdraw rounding intentionally rounds down shares.\n"
                "    function withdraw(uint256 assets) external {}\n"
                "}"
            ),
            target_function="withdraw",
        ),
        {"severity": "high", "title": "withdraw rounding direction"},
    )
    assert target_natspec["calibrated_severity"] == "low"

    admin_error = calibrate_submission(
        _poc(summary="An updater error sets the wrong fee without escalation."),
        {"severity": "high"},
    )
    assert admin_error["calibrated_severity"] == "low"
    assert any(item["rule"] == "admin_misconfig" for item in admin_error["qa_downgrades"])

    chainlink_zero = calibrate_submission(
        _poc(summary="Chainlink feed returns 0 and the caller accepts zero price."),
        {"severity": "high"},
    )
    assert chainlink_zero["calibrated_severity"] == "low"
    assert any(item["rule"] == "chainlink_zero_only" for item in chainlink_zero["qa_downgrades"])

    onchain_zero = calibrate_submission(
        _poc(
            summary="Chainlink feed returns 0, but the on-chain VaultSharePriceNode "
            "also reaches zero for an empty ERC-4626 vault."
        ),
        {"severity": "high"},
    )
    assert onchain_zero["calibrated_severity"] == "high"
    assert not any(
        item["rule"] == "chainlink_zero_only" for item in onchain_zero["qa_downgrades"]
    )


def test_capital_above_profit_downgrades():
    result = calibrate_submission(
        _poc(trace='profit (wei): 1000'),
        {"severity": "critical"},
        capital_usd=None,
    )
    # capital parsed from trace is absent; add it explicitly
    result = calibrate_submission(
        _poc(trace='profit (wei): 1000\nattack capital: 5000'),
        {"severity": "critical"},
    )
    assert result["calibrated_severity"] == "high"
    assert result["valid"] is True
    assert any("capital" in reason.lower() for reason in result["reasons"])


def test_valid_high_and_medium_pass():
    high = calibrate_submission(_poc(), {"severity": "high"})
    assert high["valid"] is True
    assert high["calibrated_severity"] == "high"
    medium = calibrate_submission(_poc(), {"severity": "medium"})
    assert medium["valid"] is True
    assert medium["calibrated_severity"] == "medium"


def test_invariant_replay_is_calibrated_and_reported(tmp_path) -> None:
    attack = tmp_path / "CenturionAttack_Vault.t.sol"
    attack.write_text(
        "contract CenturionAttack_Vault { function test_replay_invariant_breach() public {} }",
        encoding="utf-8",
    )
    invariant = {
        "broken_invariant": "lending: debt exceeds collateral",
        "runner": "forge-invariant",
        "sequence": ["call_0_deposit(uint256(1))", "call_1_borrow(uint256(2))"],
        "trace": "Suite result: FAILED",
        "replay": {"status": "passed", "source": str(attack)},
    }
    judge = calibrate_invariant(invariant, {"severity": "high"})
    assert judge["valid"] is True
    assert judge["calibrated_severity"] == "high"
    report = render_invariant_report(invariant, judge, target="Vault")
    for heading in (
        "Calibrated Severity",
        "Summary",
        "Root Cause",
        "Attack Path",
        "Proof of Concept",
        "Mitigation",
    ):
        assert f"## {heading}" in report
    assert "test_replay_invariant_breach" in report


def test_submission_report_has_all_sections():
    judge = calibrate_submission(_poc(), {"severity": "high"})
    report = render_submission_report(
        title="Vault drain",
        severity="high",
        summary="A reentrant withdraw drains the vault.",
        root_cause="- **File:** `src/Vault.sol:10`\n- **Function:** `withdraw()`",
        attack_path=["deposit()", "withdraw()", "callback -> transfer()"],
        impact=parse_impact('profit (wei): 1000'),
        poc_source="contract CenturionAttack {}",
        command="forge test --match-contract CenturionAttack -j 4 -vvvv",
        mitigation="Zero shares before the external call.",
        judge=judge,
    )
    for heading in (
        "Calibrated Severity",
        "Summary",
        "Root Cause",
        "Attack Path",
        "Impact",
        "Proof of Concept",
        "Mitigation",
    ):
        assert f"## {heading}" in report
    assert "1000" in report
    assert "forge test" in report
