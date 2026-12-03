"""Judge calibration for Immunefi v2.3, Sherlock and Code4rena.

The four hard rules are applied in order:

1. Economic viability / reproducibility (attack capital, ROI, rounding dust).
2. Platform severity thresholds and principal-vs-yield boundaries.
3. Out-of-scope exclusions and private-mempool front-run correction.
4. Deduplication and the mandatory Forge PoC gate.
"""

from __future__ import annotations

from typing import Any, Literal, Sequence

Platform = Literal["immunefi", "sherlock", "c4", "cantina", "guardian", "remedy"]
Severity = Literal["critical", "high", "medium", "low", "qa", "invalid"]

PLATFORM_LABELS = {
    "immunefi": "Immunefi v2.3",
    "sherlock": "Sherlock",
    "c4": "Code4rena (legacy — closed May 2026)",
    "cantina": "Cantina",
    "guardian": "Guardian",
    "remedy": "Remedy",
}
PLATFORM_STATUS = {
    "immunefi": "active",
    "sherlock": "active",
    "c4": "closed_may_2026",
    "cantina": "active",
    "guardian": "active",
    "remedy": "active",
}
RECOMMENDED_PLATFORMS = ["cantina", "guardian", "remedy", "immunefi", "sherlock"]
SEVERITY_ORDER = ["critical", "high", "medium", "low", "qa", "invalid"]
REPORTABLE = {"critical", "high", "medium"}
PRIVATE_MEMPOOL_CHAINS = {
    "mainnet",
    "ethereum",
    "eth",
    "arbitrum",
    "optimism",
    "base",
    "zksync",
    "zksync era",
    "l2",
}
GENERAL_CLASSES = {"reentrancy", "access control", "front-running", "front running", "frontrun"}


def _normalize_platform(platform: str) -> Platform:
    value = (platform or "").strip().lower()
    if value in {"immunefi", "immunefi v2.3", "immunefi-v2.3"}:
        return "immunefi"
    if value in {"sherlock", "sherlock.xyz"}:
        return "sherlock"
    if value in {"c4", "code4rena", "code4rena (standard)", "code4rena-standard"}:
        return "c4"
    if value in {"cantina", "cantina.xyz"}:
        return "cantina"
    if value in {"guardian", "guardian audits", "guardian security"}:
        return "guardian"
    if value in {"remedy", "remedy.xyz"}:
        return "remedy"
    return "immunefi"


def _normalize_asset(value: bool | str) -> str:
    if isinstance(value, bool):
        return "principal" if value else "unclaimed_yield"
    lower = str(value).strip().lower().replace("-", "_").replace(" ", "_")
    if lower in {"true", "yes"}:
        return "principal"
    if lower in {"false", "no"}:
        return "unclaimed_yield"
    if lower in {"yield", "unclaimed", "unclaimed_yield", "unmatured_yield"}:
        return "unclaimed_yield"
    if lower in {"matured", "matured_yield"}:
        return "matured_yield"
    if lower in {"fee", "fees", "commission"}:
        return "fees"
    if "principal" in lower or "deposit" in lower or "nft" in lower:
        return "principal"
    if "insolv" in lower or "freeze" in lower or "governance" in lower or "nft" in lower:
        return lower
    return lower or "principal"


def _downgrade(severity: str, steps: int = 1) -> str:
    if severity not in SEVERITY_ORDER:
        return severity
    index = SEVERITY_ORDER.index(severity)
    return SEVERITY_ORDER[min(len(SEVERITY_ORDER) - 1, index + steps)]


def _pct(victim_loss_usd: float, tvl_usd: float) -> float:
    return (victim_loss_usd / tvl_usd * 100.0) if tvl_usd > 0 else 0.0


def _roi(profit_usd: float, capital_usd: float) -> float | None:
    if capital_usd <= 0:
        return None
    return profit_usd / capital_usd


def _oos_reason(scope_excludes: Sequence[str] | str | None) -> str | None:
    if not scope_excludes:
        return None
    values = [scope_excludes] if isinstance(scope_excludes, str) else list(scope_excludes)
    checks = {
        "third_party_oracle": ("oracle failure", "third-party oracle", "oracle outage", "data provider"),
        "external_stablecoin_depeg": ("stablecoin depeg", "external depeg", "depeg"),
        "liquidity_shortage": ("liquidity shortage", "pool liquidity", "insufficient liquidity"),
        "sybil_51": ("sybil", "51%", "51 percent", "own capital"),
        "trusted_admin": ("trusted admin", "admin key", "privileged key", "compromised key"),
    }
    for raw in values:
        lower = str(raw).strip().lower()
        if not lower:
            continue
        if any(marker in lower for marker in ("timelock", "cap bypass", "bypass")):
            # Timelock/cap bypass is an explicit exception to trusted-admin OOS.
            continue
        for category, needles in checks.items():
            if any(needle in lower for needle in needles):
                return category
    return None


def _base_impact(asset: str, impact_type: str) -> str:
    if impact_type:
        return impact_type.strip().lower()
    return asset


def _base_severity(
    platform: Platform,
    asset: str,
    impact: str,
    pct: float,
    usd: float,
    external_conditions: bool,
) -> Severity:
    if platform == "immunefi":
        if any(key in impact for key in ("principal", "nft", "freeze", "insolv", "governance", "theft")):
            return "critical" if usd > 0 or impact else "high"
        if asset in {"unclaimed_yield", "yield", "fees"}:
            return "high"
        if pct > 1 and usd > 10:
            return "high"
        return "medium" if usd > 0 else "invalid"
    if platform == "sherlock":
        if pct > 1 and usd > 10:
            return "high"
        if pct > 0.01 and usd > 10 and external_conditions:
            return "medium"
        return "invalid"
    # Code4rena legacy and current contest platforms. Cantina/Remedy use the
    # High/Medium contest vocabulary; Guardian keeps a Critical bucket for
    # direct principal loss and insolvency.
    if platform == "guardian":
        if any(key in impact for key in ("principal", "nft", "freeze", "insolv", "governance", "theft")):
            return "critical" if usd > 0 or impact else "high"
        if asset in {"unclaimed_yield", "yield", "fees"}:
            return "high"
        if pct > 1 and usd > 10:
            return "high"
        return "medium" if usd > 0 else "invalid"
    if platform in {"c4", "cantina", "remedy"}:
        if asset == "matured_yield" or "principal" in impact:
            return "high" if usd > 0 else "medium"
        if asset in {"unclaimed_yield", "yield"}:
            return "medium"
        if asset == "fees":
            return "high" if usd > 0 else "medium"
        if pct > 0.01 and usd > 10:
            return "medium"
        return "invalid"


def _primary_reason(asset: str, impact: str, platform: Platform) -> str:
    if "principal" in impact or asset == "principal":
        return "Direct Principal Theft"
    if "nft" in impact:
        return "NFT Theft or Permanent Freeze"
    if "freeze" in impact:
        return "Permanent Freeze"
    if "insolv" in impact:
        return "Protocol Insolvency"
    if "governance" in impact or "vote" in impact:
        return "Governance Outcome Manipulation"
    if asset == "matured_yield":
        return "Matured Yield Treated as Principal"
    if asset in {"unclaimed_yield", "yield", "fees"}:
        return "Unclaimed Yield / Fees"
    return "Valid Impact"


def calibrate_triage(
    *,
    profit_usd: float,
    attack_capital_usd: float,
    victim_loss_usd: float,
    tvl_usd: float,
    is_repeatable: bool,
    affects_principal_or_yield: bool | str,
    requires_frontrun: bool,
    target_chain: str,
    platform: Platform | str,
    scope_excludes: Sequence[str] | str | None = None,
    poc_passed: bool = True,
    bug_class: str = "",
    max_severity_path: str | bool = "",
    requires_external_conditions: bool = False,
    scalable_free: bool = False,
    yield_matured: bool | None = None,
    impact_type: str = "",
    duplicate: bool = False,
    known_issue: bool = False,
) -> dict[str, Any]:
    platform_code = _normalize_platform(platform)
    platform_label = PLATFORM_LABELS[platform_code]
    asset = _normalize_asset(affects_principal_or_yield)
    if yield_matured is True:
        asset = "matured_yield"
    elif yield_matured is False and asset not in {"principal", "matured_yield"}:
        asset = "unclaimed_yield"
    impact = _base_impact(asset, impact_type)
    raw_pct = _pct(victim_loss_usd, tvl_usd)
    effective_pct = raw_pct
    effective_usd = victim_loss_usd
    reasons: list[str] = []
    warnings: list[str] = []

    # Rule 1: 0.01% dust. Sherlock's free-repeat exception promotes a one-time
    # dust loss to 100% effective loss when repeatability is free.
    if raw_pct < 0.01 and victim_loss_usd < 10:
        if platform_code == "sherlock" and is_repeatable:
            effective_pct = 100.0
            effective_usd = max(tvl_usd, victim_loss_usd)
            warnings.append("Sherlock free-repeat exception: effective loss set to 100%")
        elif not is_repeatable:
            return _result(
                platform_code,
                platform_label,
                "qa",
                invalid=True,
                primary_reason="Rounding Dust",
                reasons=["victim loss < 0.01% and < $10 without repeatability"],
                warnings=warnings,
                profit_usd=profit_usd,
                attack_capital_usd=attack_capital_usd,
                victim_loss_usd=victim_loss_usd,
                tvl_usd=tvl_usd,
                raw_pct=raw_pct,
                effective_pct=effective_pct,
                poc_required=False,
                poc_passed=poc_passed,
                target_chain=target_chain,
                asset=asset,
            )

    oos = _oos_reason(scope_excludes)
    if oos:
        return _result(
            platform_code,
            platform_label,
            "invalid",
            invalid=True,
            primary_reason=f"Out of scope: {oos}",
            reasons=[f"scope_excludes contains {oos}"],
            warnings=warnings,
            profit_usd=profit_usd,
            attack_capital_usd=attack_capital_usd,
            victim_loss_usd=victim_loss_usd,
            tvl_usd=tvl_usd,
            raw_pct=raw_pct,
            effective_pct=effective_pct,
            poc_required=False,
            poc_passed=poc_passed,
            target_chain=target_chain,
            asset=asset,
        )

    severity = _base_severity(platform_code, asset, impact, effective_pct, effective_usd, requires_external_conditions)
    base_severity = severity
    downgrades: list[str] = []
    primary_reason = _primary_reason(asset, impact, platform_code)

    if severity == "invalid":
        return _result(
            platform_code,
            platform_label,
            "invalid",
            invalid=True,
            primary_reason=primary_reason if victim_loss_usd > 0 else "No measurable impact",
            reasons=["below platform threshold"],
            warnings=warnings,
            profit_usd=profit_usd,
            attack_capital_usd=attack_capital_usd,
            victim_loss_usd=victim_loss_usd,
            tvl_usd=tvl_usd,
            raw_pct=raw_pct,
            effective_pct=effective_pct,
            poc_required=False,
            poc_passed=poc_passed,
            target_chain=target_chain,
            asset=asset,
            base_severity=base_severity,
        )

    # Rule 1: unprofitable attacks are not automatically Critical/High.
    if attack_capital_usd > profit_usd and not scalable_free:
        previous = severity
        severity = _downgrade(severity)
        if severity != previous:
            downgrades.append(f"Attack Investment > Profit ({previous} -> {severity})")
            warnings.append("Attack Investment > Profit")
            primary_reason = "Attack Investment > Profit"

    # Rule 3: Sherlock private-mempool front-run correction.
    chain = (target_chain or "").strip().lower()
    if (
        platform_code == "sherlock"
        and requires_frontrun
        and chain in PRIVATE_MEMPOOL_CHAINS
        and severity in REPORTABLE
    ):
        previous = severity
        severity = {"critical": "high", "high": "medium", "medium": "invalid"}.get(severity, severity)
        downgrades.append(f"Private Mempool Front-run ({previous} -> {severity})")
        primary_reason = "Private Mempool Front-run"

    # Rule 4: dedup and mandatory execution gate.
    if duplicate or known_issue:
        return _result(
            platform_code,
            platform_label,
            "invalid",
            invalid=True,
            primary_reason="Duplicate / Known Issue",
            reasons=["deduplication gate"],
            warnings=warnings,
            profit_usd=profit_usd,
            attack_capital_usd=attack_capital_usd,
            victim_loss_usd=victim_loss_usd,
            tvl_usd=tvl_usd,
            raw_pct=raw_pct,
            effective_pct=effective_pct,
            poc_required=base_severity in REPORTABLE,
            poc_passed=poc_passed,
            target_chain=target_chain,
            asset=asset,
            base_severity=base_severity,
        )
    poc_required = severity in REPORTABLE
    if poc_required and not poc_passed:
        return _result(
            platform_code,
            platform_label,
            "invalid",
            invalid=True,
            primary_reason="Mandatory PoC Gate",
            reasons=["no reproducible PASS in forge test"],
            warnings=warnings,
            profit_usd=profit_usd,
            attack_capital_usd=attack_capital_usd,
            victim_loss_usd=victim_loss_usd,
            tvl_usd=tvl_usd,
            raw_pct=raw_pct,
            effective_pct=effective_pct,
            poc_required=True,
            poc_passed=False,
            target_chain=target_chain,
            asset=asset,
            base_severity=base_severity,
        )
    if str(bug_class).strip().lower() in GENERAL_CLASSES and not max_severity_path:
        return _result(
            platform_code,
            platform_label,
            "invalid",
            invalid=True,
            primary_reason="Generic Class Without Max-Severity Path",
            reasons=["reentrancy/access-control/front-running reports must identify the highest-impact path"],
            warnings=warnings,
            profit_usd=profit_usd,
            attack_capital_usd=attack_capital_usd,
            victim_loss_usd=victim_loss_usd,
            tvl_usd=tvl_usd,
            raw_pct=raw_pct,
            effective_pct=effective_pct,
            poc_required=poc_required,
            poc_passed=poc_passed,
            target_chain=target_chain,
            asset=asset,
            base_severity=base_severity,
        )

    valid = severity in REPORTABLE
    verdict = _verdict(platform_label, severity, primary_reason, profit_usd, attack_capital_usd, downgrades, valid)
    return _result(
        platform_code,
        platform_label,
        severity,
        invalid=not valid,
        primary_reason=primary_reason,
        reasons=reasons + downgrades,
        warnings=warnings,
        profit_usd=profit_usd,
        attack_capital_usd=attack_capital_usd,
        victim_loss_usd=victim_loss_usd,
        tvl_usd=tvl_usd,
        raw_pct=raw_pct,
        effective_pct=effective_pct,
        poc_required=poc_required,
        poc_passed=poc_passed,
        target_chain=target_chain,
        asset=asset,
        base_severity=base_severity,
        verdict=verdict,
    )


def _result(
    platform: Platform,
    platform_label: str,
    severity: str,
    *,
    invalid: bool,
    primary_reason: str,
    reasons: list[str],
    warnings: list[str],
    profit_usd: float,
    attack_capital_usd: float,
    victim_loss_usd: float,
    tvl_usd: float,
    raw_pct: float,
    effective_pct: float,
    poc_required: bool,
    poc_passed: bool,
    target_chain: str,
    asset: str,
    base_severity: str | None = None,
    verdict: str | None = None,
) -> dict[str, Any]:
    valid = severity in REPORTABLE and not invalid
    if verdict is None:
        verdict = _verdict(platform_label, severity, primary_reason, profit_usd, attack_capital_usd, [], valid)
    status = PLATFORM_STATUS.get(platform, "unknown")
    notes = list(warnings)
    if platform == "c4":
        note = "Code4rena closed in May 2026; use Cantina, Guardian or Remedy for new reports"
        if not any("Code4rena closed" in warning for warning in notes):
            notes.append(note)
    return {
        "platform": platform,
        "platform_label": platform_label,
        "platform_status": status,
        "platform_closed": status.startswith("closed"),
        "recommended_platforms": [
            {"id": key, "label": PLATFORM_LABELS[key]} for key in RECOMMENDED_PLATFORMS
        ],
        "target_chain": target_chain,
        "severity": severity,
        "base_severity": base_severity or severity,
        "valid": valid,
        "verdict": verdict,
        "primary_reason": primary_reason,
        "reasons": reasons,
        "warnings": notes,
        "asset_kind": asset,
        "metrics": {
            "roi": _roi(profit_usd, attack_capital_usd),
            "profit_usd": profit_usd,
            "attack_capital_usd": attack_capital_usd,
            "victim_loss_usd": victim_loss_usd,
            "tvl_usd": tvl_usd,
            "victim_loss_pct": round(raw_pct, 6),
            "effective_loss_pct": round(effective_pct, 6),
        },
        "poc_required": poc_required,
        "poc_passed": poc_passed,
    }


def _verdict(
    platform_label: str,
    severity: str,
    reason: str,
    profit_usd: float,
    capital_usd: float,
    downgrades: list[str],
    valid: bool,
) -> str:
    roi = _roi(profit_usd, capital_usd)
    suffix = f"; ROI {roi:.1f}x" if roi is not None else ""
    if severity in {"invalid", "qa"} or not valid:
        label = "QA" if severity == "qa" else "INVALID"
        return f"{label} ({platform_label}: {reason})"
    if downgrades:
        return f"DOWNGRADED TO {severity.upper()} ({platform_label}: {reason}{suffix})"
    return f"VALID {severity.upper()} ({platform_label}: {reason}{suffix})"


def calibrate_to_markdown(result: dict[str, Any]) -> str:
    lines = [
        f"**Judge verdict:** {result['verdict']}",
        "",
        f"- Platform: {result['platform_label']}",
        f"- Chain: {result['target_chain']}",
        f"- Severity: {result['severity']}",
        f"- Valid: {str(result['valid']).lower()}",
        f"- Primary reason: {result['primary_reason']}",
    ]
    if result.get("warnings"):
        lines.append(f"- Warnings: {', '.join(result['warnings'])}")
    return "\n".join(lines) + "\n"
