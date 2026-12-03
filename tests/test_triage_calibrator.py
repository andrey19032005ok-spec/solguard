"""Pytest coverage for the four judge-calibration rules."""

from __future__ import annotations

from vuln_forge.core.triage_calibrator import calibrate_triage


def base(**overrides):
    payload = {
        "profit_usd": 1000,
        "attack_capital_usd": 100,
        "victim_loss_usd": 1000,
        "tvl_usd": 100_000,
        "is_repeatable": False,
        "affects_principal_or_yield": "principal",
        "requires_frontrun": False,
        "target_chain": "Arbitrum",
        "platform": "immunefi",
        "scope_excludes": [],
        "poc_passed": True,
    }
    payload.update(overrides)
    return payload


def test_rule1_attack_capital_above_profit_downgrades_and_warns():
    result = calibrate_triage(**base(profit_usd=100, attack_capital_usd=1000))
    assert result["severity"] == "high"
    assert result["base_severity"] == "critical"
    assert result["valid"] is True
    assert "Attack Investment > Profit" in result["verdict"]
    assert any("Attack Investment" in warning for warning in result["warnings"])


def test_rule1_rounding_dust_is_qa_without_repeatability():
    result = calibrate_triage(
        **base(
            platform="sherlock",
            victim_loss_usd=5,
            tvl_usd=100_000,
            is_repeatable=False,
            poc_passed=True,
        )
    )
    assert result["severity"] == "qa"
    assert result["valid"] is False
    assert "Rounding Dust" in result["verdict"]


def test_rule1_sherlock_free_repeat_makes_dust_effective_100_percent():
    result = calibrate_triage(
        **base(
            platform="sherlock",
            victim_loss_usd=5,
            tvl_usd=100_000,
            is_repeatable=True,
            scalable_free=True,
            poc_passed=True,
        )
    )
    assert result["valid"] is True
    assert result["severity"] in {"high", "medium"}
    assert result["metrics"]["effective_loss_pct"] == 100.0
    assert "free-repeat" in " ".join(result["warnings"]).lower()


def test_rule2_sherlock_high_and_medium_thresholds():
    high = calibrate_triage(**base(platform="sherlock", victim_loss_usd=2000, tvl_usd=100_000))
    assert high["severity"] == "high"
    assert high["valid"] is True

    medium = calibrate_triage(
        **base(
            platform="sherlock",
            victim_loss_usd=20,
            tvl_usd=100_000,
            requires_external_conditions=True,
        )
    )
    assert medium["severity"] == "medium"
    assert medium["valid"] is True

    below = calibrate_triage(
        **base(
            platform="sherlock",
            victim_loss_usd=20,
            tvl_usd=100_000,
            requires_external_conditions=False,
        )
    )
    assert below["severity"] == "invalid"


def test_rule2_immunefi_unclaimed_yield_is_never_critical():
    result = calibrate_triage(
        **base(
            platform="immunefi",
            affects_principal_or_yield="unclaimed_yield",
            victim_loss_usd=1000,
        )
    )
    assert result["severity"] == "high"
    assert result["valid"] is True
    assert "Unclaimed Yield" in result["primary_reason"]


def test_rule2_code4rena_matured_vs_unmatured_yield():
    matured = calibrate_triage(
        **base(
            platform="c4",
            affects_principal_or_yield="matured_yield",
            yield_matured=True,
            victim_loss_usd=1000,
        )
    )
    assert matured["severity"] == "high"
    assert matured["valid"] is True

    unmatured = calibrate_triage(
        **base(
            platform="c4",
            affects_principal_or_yield="unclaimed_yield",
            yield_matured=False,
            victim_loss_usd=1000,
        )
    )
    assert unmatured["severity"] == "medium"
    assert unmatured["valid"] is True


def test_rule3_oos_categories_are_rejected():
    result = calibrate_triage(
        **base(scope_excludes=["external stablecoin depeg"])
    )
    assert result["severity"] == "invalid"
    assert result["valid"] is False
    assert "Out of scope" in result["primary_reason"]


def test_rule3_trusted_admin_bypass_is_not_oos():
    result = calibrate_triage(
        **base(scope_excludes=["trusted admin key timelock bypass"])
    )
    assert result["severity"] == "critical"
    assert result["valid"] is True


def test_rule3_private_mempool_frontrun_downgrades_sherlock():
    high = calibrate_triage(
        **base(
            platform="sherlock",
            requires_frontrun=True,
            target_chain="Base",
            victim_loss_usd=2000,
            tvl_usd=100_000,
        )
    )
    assert high["severity"] == "medium"
    assert high["base_severity"] == "high"
    assert "Private Mempool Front-run" in high["verdict"]

    medium = calibrate_triage(
        **base(
            platform="sherlock",
            requires_frontrun=True,
            target_chain="Optimism",
            victim_loss_usd=20,
            tvl_usd=100_000,
            requires_external_conditions=True,
        )
    )
    assert medium["severity"] == "invalid"
    assert medium["valid"] is False


def test_rule4_mandatory_poc_gate():
    result = calibrate_triage(**base(poc_passed=False))
    assert result["severity"] == "invalid"
    assert result["valid"] is False
    assert "Mandatory PoC" in result["primary_reason"]


def test_rule4_generic_class_requires_max_severity_path():
    result = calibrate_triage(**base(bug_class="reentrancy", max_severity_path=""))
    assert result["severity"] == "invalid"
    assert "Max-Severity" in result["primary_reason"]

    valid = calibrate_triage(
        **base(bug_class="reentrancy", max_severity_path="withdraw() -> callback -> drain")
    )
    assert valid["valid"] is True


def test_rule4_duplicate_and_known_issue_are_invalid():
    duplicate = calibrate_triage(**base(duplicate=True))
    known = calibrate_triage(**base(known_issue=True))
    assert duplicate["severity"] == "invalid"
    assert known["severity"] == "invalid"


def test_workbench_and_ui_integration():
    from tempfile import TemporaryDirectory
    from pathlib import Path
    from vuln_forge.api.workbench import STATIC_DIR, Workbench
    from vuln_forge.generators.defihacklabs_poc import DeFiHackLabsPoCBuilder
    with TemporaryDirectory() as directory:
        workbench = Workbench(
            Path(directory),
            target="0x0000000000000000000000000000000000001234",
            rpc_url="http://127.0.0.1:8545",
            fork_block=1,
            platform="immunefi",
            target_chain="Mainnet",
        )
        triage = workbench.triage(
            {
                "profit_usd": 1000,
                "attack_capital_usd": 100,
                "victim_loss_usd": 1000,
                "tvl_usd": 100_000,
                "is_repeatable": False,
                "affects_principal_or_yield": True,
                "requires_frontrun": False,
                "poc_passed": True,
            }
        )
        assert triage["severity"] == "critical"
        assert "VALID CRITICAL" in triage["verdict"]

    ui = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    assert "Immunefi v2.3" in ui
    assert "Sherlock" in ui
    assert "Cantina" in ui
    assert "Guardian" in ui
    assert "Remedy" in ui
    assert "Code4rena (legacy" in ui
    assert "Judge calibration" in ui

    built = DeFiHackLabsPoCBuilder(
        target="0x0000000000000000000000000000000000001234",
        rpc_url="http://127.0.0.1:8545",
        fork_block=1,
        judge_verdict="VALID CRITICAL (Immunefi v2.3: Direct Principal Theft)",
    ).build()
    assert "VALID CRITICAL" in built["report"]


def test_code4rena_is_closed_and_new_platforms_are_active():
    c4 = calibrate_triage(**base(platform="c4"))
    assert c4["platform_status"] == "closed_may_2026"
    assert c4["platform_closed"] is True
    assert any("Code4rena closed" in warning for warning in c4["warnings"])
    assert any(item["id"] == "cantina" for item in c4["recommended_platforms"])

    for platform in ("cantina", "guardian", "remedy"):
        result = calibrate_triage(**base(platform=platform))
        assert result["platform_status"] == "active"
        assert result["platform_closed"] is False
        assert result["platform_label"]
