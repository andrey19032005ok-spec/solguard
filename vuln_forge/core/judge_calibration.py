"""Stage 19.2: Sherlock / Code4rena judge calibration and report export."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from vuln_forge.core.triage_calibrator import calibrate_triage

REPORTABLE = {"critical", "high", "medium"}
SEVERITIES = ["critical", "high", "medium", "low", "invalid"]
ADMIN_PATTERNS = (
    re.compile(
        r"vm\.(?:startPrank|prank)\s*\([^)]*(?:owner|admin|updater|governance|timelock|multisig|guardian)",
        re.I,
    ),
    re.compile(
        r"\brequires?\s+(?:a\s+)?(?:malicious|compromised|colluding)\s+"
        r"(?:owner|admin|updater|governance|multisig)",
        re.I,
    ),
    re.compile(r"\bowner\s+collusion\b", re.I),
    re.compile(r"\bonlyOwner\b"),
)
ADMIN_MISCONFIG_PATTERNS = (
    re.compile(
        r"\b(?:owner|admin|updater|governance|multisig|guardian)\s+"
        r"(?:misconfigur\w*|mistake|error|sets?\s+wrong|config\s+error)\b",
        re.I,
    ),
    re.compile(
        r"\brequires?\s+(?:an?\s+)?(?:owner|admin|updater|governance)\s+"
        r"(?:error|mistake|misconfigur\w*)\b",
        re.I,
    ),
)
NATSPEC_DOCUMENTED_PATTERNS = (
    re.compile(r"@(?:dev|notice)\b[^\n]{0,160}\b(?:known|intended|accepted\s+risk|not\s+rejected|by\s+design|documented)\b", re.I),
    re.compile(r"\b(?:explicitly\s+)?documented\s+in\s+natspec\b", re.I),
    re.compile(r"\bknown\s+(?:limitation|tradeoff|behavior)\s+in\s+@(?:dev|notice)\b", re.I),
)
CHAINLINK_ZERO_PATTERNS = (
    re.compile(
        r"\bchainlink\b[^\n]{0,120}\b(?:returns?\s+0|answer\s*==\s*0|zero\s+price)\b",
        re.I,
    ),
    re.compile(r"\bexternal\s+chainlink\s+(?:feed\s+)?returns?\s+0\b", re.I),
)
ONCHAIN_ZERO_PRICE_PATTERNS = (
    re.compile(r"\bVaultSharePriceNode\b", re.I),
    re.compile(
        r"\b(?:empty\s+vault|zero[- ]?supply|totalSupply\s*==\s*0)\b"
        r".{0,100}\b(?:ERC-?4626|vault|share[- ]?price)\b",
        re.I,
    ),
    re.compile(
        r"\b(?:ERC-?4626|vault|share[- ]?price)\b"
        r".{0,100}\b(?:empty\s+vault|zero[- ]?supply|totalSupply\s*==\s*0)\b",
        re.I,
    ),
    re.compile(r"\b(?:silent|unchecked)\s+(?:coercion|cast)\s+of\s+answer\s*<=\s*0\b", re.I),
    re.compile(r"\banswer\s*<=\s*0\b.{0,100}\b(?:return|coerc\w*|cast\w*)\s*(?:\(?\s*)?0\b", re.I),
    re.compile(r"\bif\s*\(\s*answer\s*<=\s*0\s*\)\s*(?:\{\s*)?return\s+0\b", re.I),
)
DUST_WEI = 2
PLATFORM_MATRIX_VERSION = "stage25.1"
PLATFORM_ORDER = ["invalid", "low", "medium", "high", "critical"]


def _cap(severity: str, maximum: str) -> str:
    if severity not in PLATFORM_ORDER or maximum not in PLATFORM_ORDER:
        return severity
    return PLATFORM_ORDER[min(PLATFORM_ORDER.index(severity), PLATFORM_ORDER.index(maximum))]


def platform_severity_matrix(
    platform: str,
    severity: str,
    *,
    dos: bool = False,
    dos_duration_hours: float = 0.0,
    admin_only: bool = False,
    dust: bool = False,
    victim_loss_usd: float | None = None,
    tvl_usd: float | None = None,
    profit_usd: float | None = None,
    no_funds_at_risk: bool = False,
    promise_only: bool = False,
) -> dict[str, Any]:
    """Apply the venue-specific severity matrix used by the Pre-Submit Gate.

    Immunefi (per the Stage 25 rules):
      * a temporary DoS lasting >= 24h is High;
      * a temporary DoS lasting >= 1h is Medium;
      * no loss of funds / promise-only impact is Low.

    Sherlock:
      * admin-only and dust without >1% and >$10 losses are Invalid/Low.
    """
    code = str(platform or "sherlock").strip().casefold()
    original = severity
    rules: list[str] = []
    reasons: list[str] = []

    if admin_only:
        severity = _cap(severity, "low")
        rules.append("admin_only_low")
        reasons.append(
            f"{code}: privileged/admin-only action without proven escalation is Low"
        )

    if code == "immunefi":
        if dos and not admin_only:
            if dos_duration_hours >= 24:
                severity = _cap(_raise_to(severity, "high"), "high")
                rules.append("immunefi_dos_24h_high")
                reasons.append("immunefi: temporary DoS >= 24h -> High")
            elif dos_duration_hours >= 1:
                severity = "medium"
                rules.append("immunefi_dos_1h_medium")
                reasons.append("immunefi: temporary DoS >= 1h -> Medium")
            else:
                severity = _cap(severity, "low")
                rules.append("immunefi_dos_short_low")
                reasons.append(
                    "immunefi: temporary DoS below 1h without material loss -> Low"
                )
        if (no_funds_at_risk or promise_only) and not (
            dos and dos_duration_hours >= 24 and not admin_only
        ):
            severity = _cap(severity, "low")
            rules.append("immunefi_no_funds_low")
            reasons.append("immunefi: no loss of funds / promise-only impact -> Low")
    elif code in {"sherlock", "c4", "cantina", "codehawks", "hats"}:
        if dust and not admin_only:
            pct = None
            if victim_loss_usd is not None and tvl_usd and tvl_usd > 0:
                pct = victim_loss_usd / tvl_usd * 100.0
            trivial = (
                pct is not None
                and pct <= 1.0
                and (victim_loss_usd or 0) <= 10
            )
            if code == "sherlock" and trivial:
                severity = "invalid"
                rules.append("sherlock_dust_under_1pct_under_10usd_invalid")
                reasons.append(
                    "sherlock: dust loss <= 1% and <= $10 without repeatability -> Invalid"
                )
            else:
                severity = _cap(severity, "low")
                rules.append(f"{code}_dust_low")
                reasons.append(
                    f"{code}: dust/bounded loss without material funds at risk -> Low"
                )
        if (
            victim_loss_usd is not None
            and tvl_usd
            and tvl_usd > 0
            and victim_loss_usd / tvl_usd * 100.0 <= 1.0
            and victim_loss_usd <= 10
        ):
            severity = "low" if code != "sherlock" else "invalid"
            rules.append(f"{code}_sub_1pct_sub_10usd")
            reasons.append(
                f"{code}: victim loss <= 1% of TVL and <= $10 -> Invalid/Low"
            )

    return {
        "version": PLATFORM_MATRIX_VERSION,
        "platform": code,
        "original_severity": original,
        "severity": severity,
        "rules": list(dict.fromkeys(rules)),
        "reasons": list(dict.fromkeys(reasons)),
        "changed": severity != original,
    }


def _passing_verification(poc: dict[str, Any], finding: dict[str, Any] | None) -> bool:
    """Only explicit green PoC/replay evidence may pass the status gate."""
    for payload in (poc, finding or {}):
        if payload.get("verified") is True:
            return True
        if str(payload.get("verify_poc_status") or "").lower() == "confirmed":
            return True
        if str(payload.get("replay_status") or "").lower() == "passed":
            return True
        if (
            str(payload.get("verification_status") or "").lower()
            in {"passed", "confirmed"}
            and str(payload.get("verification_kind") or "").lower()
            in {"verify-poc", "replay", "forge-replay", "invariant-replay"}
        ):
            return True
    return False


def _target_natspec(source: str, function: str, contract: str) -> str:
    """Return only the NatSpec comment immediately attached to the target."""
    lines = source.splitlines()
    target_pattern = (
        re.compile(rf"\bfunction\s+{re.escape(function)}\s*\(")
        if function
        else re.compile(rf"\bcontract\s+{re.escape(contract)}\b")
        if contract
        else None
    )
    if target_pattern is None:
        return ""
    for index, line in enumerate(lines):
        if not target_pattern.search(line):
            continue
        start = index - 1
        docs: list[str] = []
        while start >= 0 and lines[start].strip().startswith("///"):
            docs.append(lines[start].strip())
            start -= 1
        if docs:
            return "\n".join(reversed(docs))
        if start >= 0 and lines[start].strip().endswith("*/"):
            while start >= 0:
                docs.append(lines[start].strip())
                if "/**" in lines[start]:
                    break
                start -= 1
            if docs and "/**" in docs[-1]:
                return "\n".join(reversed(docs))
    return ""


def _natspec_documents_finding(natspec: str, finding_text: str) -> bool:
    if not re.search(r"@(?:dev|notice)\b", natspec, re.I):
        return False
    if any(pattern.search(natspec) for pattern in NATSPEC_DOCUMENTED_PATTERNS):
        return True
    ignored = {
        "this",
        "that",
        "with",
        "from",
        "when",
        "must",
        "will",
        "only",
        "function",
        "contract",
        "returns",
        "return",
        "should",
    }
    doc_terms = {
        word for word in re.findall(r"[a-z][a-z0-9_]{3,}", natspec.lower())
        if word not in ignored and not word.startswith(("notice", "dev"))
    }
    finding_terms = {
        word for word in re.findall(r"[a-z][a-z0-9_]{3,}", finding_text.lower())
        if word not in ignored
    }
    shared = doc_terms & finding_terms
    return len(shared) >= 2 and bool(
        shared.intersection(
            {
                "rounding",
                "rounded",
                "withdraw",
                "deposit",
                "liquidation",
                "collateral",
                "interest",
                "oracle",
                "price",
                "shares",
                "debt",
                "fee",
                "transfer",
                "health",
                "reward",
            }
        )
    )


def _downgrade(severity: str, steps: int = 1) -> str:
    if severity not in SEVERITIES:
        return severity
    index = SEVERITIES.index(severity)
    return SEVERITIES[min(len(SEVERITIES) - 1, index + steps)]


def _raise_to(severity: str, minimum: str) -> str:
    order = ["invalid", "low", "medium", "high", "critical"]
    if severity not in order or minimum not in order:
        return severity
    return order[max(order.index(severity), order.index(minimum))]


def _bounded_claim(text: str) -> bool:
    return bool(
        re.search(
            r"\b(?:slightly|dust|negligible|bounded\s+single[- ]step|"
            r"single[- ]step\s+bound|only\s+dust)\b",
            text,
            re.I,
        )
    )


def parse_impact(trace: str, source: str = "") -> dict[str, Any]:
    """Parse real profit/loss/capital numbers from forge output or source."""
    text = f"{trace}\n{source}"
    metrics: dict[str, Any] = {
        "profit_wei": None,
        "victim_loss_wei": None,
        "capital_wei": None,
        "stolen_shares": None,
        "source": "trace" if trace else "source",
    }
    patterns = {
        "profit_wei": [
            r"profit\s*\(wei\)[^0-9]*(\d+)",
            r'"profit \(wei\)"\s*,\s*(\d+)',
            r"\bprofit\s*=\s*(\d+)",
        ],
        "victim_loss_wei": [
            r"victim[_ ]?loss[^0-9]*(\d+)",
            r"victimLoss\s*[:=]\s*(\d+)",
            r"stolen\s+funds?[^0-9]*(\d+)",
        ],
        "capital_wei": [
            r"(?:attack\s+)?capital[^0-9]*(\d+)",
            r"MINIMAL_CAPITAL\s*=\s*(\d+)",
        ],
        "stolen_shares": [
            r"stolenShares\s*[:=]\s*(\d+)",
            r'"stolen shares"[^0-9]*(\d+)',
        ],
    }
    for key, candidates in patterns.items():
        for pattern in candidates:
            match = re.search(pattern, text, re.I)
            if match:
                metrics[key] = int(match.group(1))
                break
    if metrics["profit_wei"] is None and metrics["victim_loss_wei"] is None:
        metrics["source"] = "none"
    return metrics


def admin_dependency(
    poc: dict[str, Any],
    finding: dict[str, Any] | None = None,
    *,
    access_escalation_proven: bool = False,
) -> tuple[bool, list[str]]:
    """Return (requires_admin, evidence) for the trust-model filter."""
    text = " ".join(
        [
            str(poc.get("source") or ""),
            str(poc.get("trace") or ""),
            str(poc.get("summary") or ""),
            str(poc.get("title") or ""),
            str((finding or {}).get("description") or ""),
            " ".join(str(item) for item in (poc.get("preconditions") or [])),
        ]
    )
    evidence = [pattern.pattern for pattern in ADMIN_PATTERNS if pattern.search(text)]
    explicit = bool(poc.get("requires_admin") or (finding or {}).get("requires_admin"))
    attack_class = str((finding or {}).get("attack_class") or poc.get("attack_class") or "")
    if explicit or evidence:
        if access_escalation_proven or poc.get("access_escalation_proven"):
            return False, evidence
        if attack_class == "access_escalation" and not access_escalation_proven:
            return True, evidence + ["access_escalation_not_proven"]
        return True, evidence
    return False, []


def calibrate_submission(
    poc: dict[str, Any],
    finding: dict[str, Any] | None = None,
    *,
    platform: str = "sherlock",
    bug_class: str = "",
    repeatable: bool = False,
    scalable_free: bool = False,
    dos: bool = False,
    dos_duration_hours: float | None = None,
    no_funds_at_risk: bool = False,
    promise_only: bool = False,
    access_escalation_proven: bool = False,
    natspec_documented: bool = False,
    admin_misconfig: bool = False,
    dust_unprofitable: bool = False,
    gas_cost_wei: int | None = None,
    spec_invariant_violation: bool = False,
    scale_break_override: bool = False,
    forced_liquidation: bool = False,
    unbounded_loop: bool = False,
    loop_iterations: int = 0,
    documented_as_slight: bool = False,
    spec_violation_override: bool = False,
    rounding_direction_violation: bool = False,
    leans_accepted: bool = False,
    escalation_checked: bool = False,
    idle_liquidity_drained: bool = False,
    chainlink_zero_only: bool = False,
    onchain_zero_price_path: bool = False,
    verified: bool | None = None,
    profit_usd: float | None = None,
    capital_usd: float | None = None,
    victim_loss_usd: float | None = None,
    tvl_usd: float | None = None,
) -> dict[str, Any]:
    """Calibrate a confirmed PoC to a submission-safe severity.

    Stage 21.5 enforces explicit Sherlock/C4 Low/QA downgrades (NatSpec-documented
    behavior, privileged-role misconfiguration without escalation, gas-unprofitable
    dust, and Chainlink-only external zero price) plus a strict ``unverified_lead``
    gate blocking any unverified finding from ``CONFIRMED_POCS/``.
    """
    source = str(poc.get("source") or "")
    trace = str(poc.get("trace") or "")
    metrics = parse_impact(trace, source)
    base = str(
        poc.get("severity")
        or (finding or {}).get("severity")
        or poc.get("severity_hint")
        or "high"
    ).lower()
    if base not in SEVERITIES:
        base = "high"
    combined_text = " ".join(
        [
            source,
            str(poc.get("target_source") or ""),
            trace,
            str(poc.get("summary") or ""),
            str(poc.get("title") or ""),
            str((finding or {}).get("description") or ""),
            " ".join(str(item) for item in (poc.get("preconditions") or [])),
        ]
    )
    target_source = str(
        poc.get("target_source") or (finding or {}).get("target_source") or ""
    )
    target_function = str(
        poc.get("target_function") or (finding or {}).get("function") or ""
    )
    target_contract = str(
        poc.get("target_contract") or (finding or {}).get("contract") or ""
    )
    natspec_text = " ".join(
        [
            str(poc.get("natspec") or ""),
            str((finding or {}).get("natspec") or ""),
            str(poc.get("target_natspec") or ""),
            str((finding or {}).get("target_natspec") or ""),
            _target_natspec(target_source, target_function, target_contract),
        ]
    )
    reasons: list[str] = [f"base severity: {base}"]
    qa_downgrades: list[dict[str, str]] = []

    if verified is not None:
        is_verified = bool(verified)
    else:
        is_verified = _passing_verification(poc, finding)

    if not is_verified:
        reason = "no passing verify-poc or replay test; marked unverified_lead and blocked from CONFIRMED_POCS/"
        reasons.append(reason)
        return {
            "status": "unverified_lead",
            "confirmed": False,
            "export_to_confirmed_pocs": False,
            "calibrated_severity": "low",
            "valid": False,
            "base_severity": base,
            "primary_reason": "unverified_lead",
            "verification": {"passed": False, "kind": ""},
            "reasons": reasons,
            "qa_downgrades": [{"rule": "unverified_lead", "reason": reason}],
            "trust_model": {"requires_admin": False, "evidence": []},
            "economic": metrics,
            "platform": platform,
            "verdict": f"UNVERIFIED_LEAD ({platform}: {reason})",
        }

    verification_kind = str(
        poc.get("verification_kind")
        or ("verify-poc" if poc.get("verify_poc_status") == "confirmed" else "")
        or ("replay" if poc.get("replay_status") == "passed" else "")
        or "explicit_green_test"
    )
    requires_admin, admin_evidence = admin_dependency(
        poc, finding, access_escalation_proven=access_escalation_proven
    )
    is_admin_misconfig = bool(
        admin_misconfig
        or poc.get("admin_misconfig")
        or (finding or {}).get("admin_misconfig")
        or any(pattern.search(combined_text) for pattern in ADMIN_MISCONFIG_PATTERNS)
    )
    has_escalation = bool(
        access_escalation_proven or poc.get("access_escalation_proven")
    )
    if requires_admin and not has_escalation:
        reason = (
            "scenario requires privileged owner/admin/updater/governance action "
            "without proven access escalation"
        )
        qa_downgrades.append({"rule": "privileged_role_dependency", "reason": reason})
        reasons.append(reason)
    if is_admin_misconfig and not has_escalation:
        reason = (
            "requires privileged role (owner/admin/updater/governance) error or "
            "misconfiguration without access escalation"
        )
        qa_downgrades.append({"rule": "admin_misconfig", "reason": reason})
        reasons.append(reason)
    if (not requires_admin and not is_admin_misconfig) or has_escalation:
        reasons.append("trust model: permissionless/user-triggered path")

    is_natspec_documented = bool(
        natspec_documented
        or poc.get("natspec_documented")
        or (finding or {}).get("natspec_documented")
        or _natspec_documents_finding(
            natspec_text,
            " ".join(
                [
                    str(poc.get("title") or ""),
                    str(poc.get("summary") or ""),
                    str((finding or {}).get("title") or ""),
                    str((finding or {}).get("description") or ""),
                ]
            ),
        )
    )
    if is_natspec_documented:
        reason = "behavior is explicitly documented in NatSpec (@dev/@notice)"
        qa_downgrades.append({"rule": "natspec_documented", "reason": reason})
        reasons.append(reason)

    has_onchain_zero = bool(
        onchain_zero_price_path
        or poc.get("onchain_zero_price_path")
        or (finding or {}).get("onchain_zero_price_path")
        or any(pattern.search(combined_text) for pattern in ONCHAIN_ZERO_PRICE_PATTERNS)
    )
    is_chainlink_zero_only = bool(
        (
            chainlink_zero_only
            or poc.get("chainlink_zero_only")
            or (finding or {}).get("chainlink_zero_only")
            or any(pattern.search(combined_text) for pattern in CHAINLINK_ZERO_PATTERNS)
        )
        and not has_onchain_zero
    )
    if is_chainlink_zero_only:
        reason = (
            "relies solely on external Chainlink returning 0 without a realistic "
            "on-chain zero-price path (VaultSharePriceNode / empty ERC-4626 / "
            "silent answer <= 0 coercion)"
        )
        qa_downgrades.append({"rule": "chainlink_zero_only", "reason": reason})
        reasons.append(reason)

    profit = metrics.get("profit_wei")
    loss = metrics.get("victim_loss_wei")
    capital = metrics.get("capital_wei")
    economic_reasons: list[str] = []
    calibrated = base
    dust_impact = bool(
        (profit is not None and profit <= DUST_WEI)
        or (loss is not None and loss <= DUST_WEI)
    )
    is_dust_unprofitable = bool(
        dust_unprofitable
        or poc.get("dust_unprofitable")
        or (finding or {}).get("dust_unprofitable")
        or (
            profit is not None
            and gas_cost_wei is not None
            and profit <= gas_cost_wei
        )
        or dust_impact
    )
    has_spec_invariant_violation = bool(
        spec_invariant_violation
        or poc.get("spec_invariant_violation")
        or (finding or {}).get("spec_invariant_violation")
    )
    is_repeatable = bool(repeatable or poc.get("repeatable") or (finding or {}).get("repeatable"))
    is_scalable = bool(scalable_free or poc.get("scalable_free") or (finding or {}).get("scalable_free"))
    material_impact = bool(
        (profit is not None and profit > 1000)
        or (loss is not None and loss > 1000)
        or poc.get("material_damage")
        or (finding or {}).get("material_damage")
    )
    forced_liquidation = bool(
        forced_liquidation
        or poc.get("forced_liquidation")
        or (finding or {}).get("forced_liquidation")
    )
    unbounded_loop = bool(
        unbounded_loop
        or poc.get("unbounded_loop")
        or (finding or {}).get("unbounded_loop")
        or loop_iterations >= 2
        or (is_repeatable and bool(poc.get("amplifiable") or poc.get("ping_pong")))
    )
    documented_slight = bool(
        documented_as_slight
        or poc.get("documented_as_slight")
        or (finding or {}).get("documented_as_slight")
        or _bounded_claim(natspec_text)
        or _bounded_claim(combined_text)
    )
    is_scale_break = bool(
        scale_break_override
        or poc.get("scale_break_override")
        or (finding or {}).get("scale_break_override")
        or (
            documented_slight
            and material_impact
            and (forced_liquidation or unbounded_loop or idle_liquidity_drained)
        )
    )
    is_spec_override = bool(
        spec_violation_override
        or poc.get("spec_violation_override")
        or (finding or {}).get("spec_violation_override")
        or (
            has_spec_invariant_violation
            and bool(
                rounding_direction_violation
                or poc.get("rounding_direction_violation")
                or (finding or {}).get("rounding_direction_violation")
            )
        )
    )
    escalation_required = bool(
        leans_accepted
        or poc.get("leans_accepted")
        or (finding or {}).get("leans_accepted")
    ) and not escalation_checked and not (is_scale_break or is_spec_override)
    overrides: list[dict[str, str]] = []
    if (
        is_dust_unprofitable
        and not (is_repeatable or is_scalable or has_spec_invariant_violation)
    ):
        reason = (
            "dust loss (1-2 wei / rounding dust) without a scalable "
            "gas-profitable cycle or explicit specification-invariant violation"
        )
        qa_downgrades.append({"rule": "dust_unprofitable", "reason": reason})
        economic_reasons.append(reason)
    if (
        capital is not None
        and profit is not None
        and capital > profit
        and not dos
        and not is_scalable
    ):
        calibrated = _downgrade(calibrated)
        economic_reasons.append("attack capital exceeds profit")
    if (
        profit is None
        and loss is None
        and not dos
        and not poc.get("impact_verified")
    ):
        calibrated = "invalid"
        economic_reasons.append("no measurable profit/loss in forge trace")
    if dos:
        economic_reasons.append("cheap DoS/griefing exception")
        if calibrated == "invalid":
            calibrated = "medium"

    if (
        profit_usd is not None
        and capital_usd is not None
        and victim_loss_usd is not None
        and tvl_usd is not None
    ):
        triage = calibrate_triage(
            profit_usd=profit_usd,
            attack_capital_usd=capital_usd,
            victim_loss_usd=victim_loss_usd,
            tvl_usd=tvl_usd,
            is_repeatable=repeatable,
            affects_principal_or_yield=True,
            requires_frontrun=False,
            target_chain="mainnet",
            platform=platform,
            poc_passed=True,
            bug_class=bug_class,
        )
        triage_severity = str(triage.get("severity") or "invalid")
        if triage_severity == "qa":
            triage_severity = "low"
        if triage_severity in SEVERITIES:
            calibrated = triage_severity
            reasons.append(f"platform threshold: {triage.get('verdict')}")
    reasons.extend(economic_reasons)
    if is_scale_break:
        removed = {"natspec_documented", "dust_unprofitable"}
        qa_downgrades = [item for item in qa_downgrades if item.get("rule") not in removed]
        calibrated = _raise_to(calibrated, "medium")
        reason = (
            "scale_break_override: the bounded/slight/dust statement is contradicted by "
            "material, forced or looped impact in the verified PoC"
        )
        overrides.append({"rule": "scale_break_override", "reason": reason})
        reasons.append(reason)
    if is_spec_override:
        removed = {"natspec_documented", "dust_unprofitable"}
        qa_downgrades = [item for item in qa_downgrades if item.get("rule") not in removed]
        calibrated = _raise_to(calibrated, "medium")
        reason = (
            "spec_violation_override: the code/NatSpec contradicts the written invariant "
            "in the attacker/liquidator's favour; gas or dust does not erase the violation"
        )
        overrides.append({"rule": "spec_violation_override", "reason": reason})
        reasons.append(reason)
    if escalation_required and (qa_downgrades or calibrated in {"low", "invalid"}):
        reason = (
            "escalation_required: a working PoC is hitting a leans_accepted/single-step/"
            "low-profit bound; run one loop/ping-pong and LP idleLiquidity escalation before Low/QA"
        )
        reasons.append(reason)
        return {
            "status": "needs_escalation",
            "confirmed": False,
            "export_to_confirmed_pocs": False,
            "calibrated_severity": _raise_to(base, "medium"),
            "valid": False,
            "base_severity": base,
            "primary_reason": "needs_escalation",
            "verification": {"passed": True, "kind": verification_kind},
            "reasons": reasons,
            "qa_downgrades": qa_downgrades,
            "overrides": overrides
            + [
                {
                    "rule": "escalation_required",
                    "reason": reason,
                }
            ],
            "trust_model": {
                "requires_admin": bool(requires_admin),
                "evidence": admin_evidence,
            },
            "economic": metrics,
            "platform": platform,
            "verdict": f"NEEDS_ESCALATION ({platform}: {reason})",
        }
    if qa_downgrades and calibrated != "invalid":
        calibrated = "low"
    if dos_duration_hours is None:
        if dos:
            from vuln_forge.core.reality_gate import detect_dos_duration_hours

            dos_duration_hours = detect_dos_duration_hours(combined_text)
        else:
            dos_duration_hours = 0.0
    matrix = platform_severity_matrix(
        platform,
        calibrated,
        dos=bool(dos),
        dos_duration_hours=float(dos_duration_hours or 0.0),
        admin_only=bool(requires_admin and not has_escalation),
        dust=bool(
            is_dust_unprofitable
            and not (is_repeatable or is_scalable or has_spec_invariant_violation)
        ),
        victim_loss_usd=victim_loss_usd,
        tvl_usd=tvl_usd,
        profit_usd=profit_usd,
        no_funds_at_risk=no_funds_at_risk,
        promise_only=promise_only,
    )
    if matrix["reasons"]:
        reasons.extend(matrix["reasons"])
    calibrated = str(matrix["severity"])
    valid = calibrated in REPORTABLE
    status = "confirmed" if valid else ("low_qa" if calibrated == "low" else "invalid")
    primary_reason = (
        qa_downgrades[0]["rule"]
        if qa_downgrades and calibrated == "low"
        else (reasons[-1] if reasons else "valid impact")
    )
    return {
        "status": status,
        "confirmed": valid,
        "export_to_confirmed_pocs": valid,
        "calibrated_severity": calibrated,
        "valid": valid,
        "base_severity": base,
        "primary_reason": primary_reason,
        "verification": {"passed": True, "kind": verification_kind},
        "reasons": reasons,
        "qa_downgrades": qa_downgrades,
        "overrides": overrides,
        "platform_matrix": matrix,
        "trust_model": {
                "requires_admin": bool(requires_admin),
                "evidence": admin_evidence,
            },
        "economic": metrics,
        "platform": platform,
        "verdict": (
            f"{calibrated.upper()} ({platform}: {reasons[-1]})"
            if valid
            else (
                f"LOW/QA ({platform}: {qa_downgrades[0]['reason']})"
                if calibrated == "low" and qa_downgrades
                else f"INVALID ({platform}: {reasons[-1]})"
            )
        ),
    }


def calibrate_invariant(
    invariant: dict[str, Any],
    finding: dict[str, Any] | None = None,
    *,
    platform: str = "sherlock",
) -> dict[str, Any]:
    """Calibrate an invariant-only confirmation using its verified replay."""
    replay = invariant.get("replay") or {}
    source = ""
    source_path = replay.get("source")
    if source_path:
        try:
            from pathlib import Path

            path = Path(str(source_path))
            if path.is_file():
                source = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            source = ""
    replay_passed = replay.get("status") == "passed"
    poc = {
        "source": source,
        "trace": str(invariant.get("trace") or ""),
        "impact_verified": replay_passed,
        "verified": replay_passed,
        "severity": "high",
        "attack_class": "invariant_violation",
    }
    description = str(
        invariant.get("broken_invariant")
        or invariant.get("reason")
        or "stateful invariant violation"
    )
    return calibrate_submission(
        poc,
        finding or {"severity": "high", "description": description},
        platform=platform,
        verified=replay_passed,
    )


def render_invariant_report(
    invariant: dict[str, Any],
    judge: dict[str, Any],
    *,
    target: str = "",
    command: str = "forge test --match-test test_replay_invariant_breach -j 4 -vvvv",
) -> str:
    """Render a submission-ready report for an invariant-only finding."""
    replay = invariant.get("replay") or {}
    source = ""
    source_path = replay.get("source")
    if source_path:
        try:
            from pathlib import Path

            path = Path(str(source_path))
            if path.is_file():
                source = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            source = ""
    sequence = [str(item) for item in invariant.get("sequence") or []]
    title = (
        f"Stateful invariant breach"
        + (f" in {target}" if target else "")
    )
    summary = str(
        invariant.get("broken_invariant")
        or invariant.get("reason")
        or "The shrunk stateful sequence breaks a protocol invariant."
    )
    return render_submission_report(
        title=title,
        severity=str(judge.get("calibrated_severity") or "high"),
        summary=summary,
        root_cause=(
            f"- **Invariant:** `{invariant.get('broken_invariant', '')}`\n"
            f"- **Runner:** `{invariant.get('runner', 'forge-invariant')}`\n"
            f"- **Replay:** `{replay.get('status', 'skipped')}`"
        ),
        attack_path=sequence or ["see replay source"],
        impact={},
        poc_source=source,
        command=command,
        mitigation=(
            "Enforce the violated accounting invariant in the state transition, "
            "update all dependent state before external calls, and add a regression "
            "invariant test."
        ),
        judge=judge,
    )


def render_submission_report(
    *,
    title: str,
    severity: str,
    summary: str,
    root_cause: str,
    attack_path: list[str],
    impact: dict[str, Any],
    poc_source: str,
    command: str,
    mitigation: str,
    judge: dict[str, Any] | None = None,
) -> str:
    judge = judge or {}
    impact_lines = []
    if impact.get("profit_wei") is not None:
        impact_lines.append(f"- Attacker profit: `{impact['profit_wei']}` wei")
    if impact.get("victim_loss_wei") is not None:
        impact_lines.append(f"- Victim loss: `{impact['victim_loss_wei']}` wei")
    if impact.get("capital_wei") is not None:
        impact_lines.append(f"- Attack capital: `{impact['capital_wei']}` wei")
    if impact.get("stolen_shares") is not None:
        impact_lines.append(f"- Stolen shares: `{impact['stolen_shares']}`")
    if not impact_lines:
        impact_lines.append("- No numeric impact parsed from the trace.")
    path = "\n".join(
        f"{index + 1}. `{step}`" for index, step in enumerate(attack_path)
    ) or "1. See the Foundry trace below."
    reasons = "\n".join(f"- {reason}" for reason in judge.get("reasons", []))
    return f"""# {title}

## Calibrated Severity

**{severity.upper()}** — {judge.get('verdict', 'Pending judge calibration')}

{reasons or '- Base severity retained after judge calibration.'}

## Summary

{summary}

## Root Cause

{root_cause}

## Attack Path

{path}

## Impact

{chr(10).join(impact_lines)}

## Proof of Concept

```solidity
{poc_source}
```

```powershell
{command}
```

## Mitigation

{mitigation}
"""
