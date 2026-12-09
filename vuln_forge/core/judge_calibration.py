"""Stage 19.2: Sherlock / Code4rena judge calibration and report export."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from vuln_forge.core.triage_calibrator import calibrate_triage

REPORTABLE = {"critical", "high", "medium"}
SEVERITIES = ["critical", "high", "medium", "low", "invalid"]
ADMIN_PATTERNS = (
    re.compile(r"vm\.(?:startPrank|prank)\s*\([^)]*(?:owner|admin|governance|timelock|multisig|guardian)", re.I),
    re.compile(r"\brequires?\s+(?:a\s+)?(?:malicious|compromised|colluding)\s+(?:owner|admin|governance|multisig)", re.I),
    re.compile(r"\bowner\s+collusion\b", re.I),
    re.compile(r"\bonlyOwner\b"),
)
DUST_WEI = 2


def _downgrade(severity: str, steps: int = 1) -> str:
    if severity not in SEVERITIES:
        return severity
    index = SEVERITIES.index(severity)
    return SEVERITIES[min(len(SEVERITIES) - 1, index + steps)]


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
    access_escalation_proven: bool = False,
    profit_usd: float | None = None,
    capital_usd: float | None = None,
    victim_loss_usd: float | None = None,
    tvl_usd: float | None = None,
) -> dict[str, Any]:
    """Calibrate a confirmed PoC to a submission-safe severity."""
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
    requires_admin, admin_evidence = admin_dependency(
        poc, finding, access_escalation_proven=access_escalation_proven
    )
    reasons: list[str] = [f"base severity: {base}"]
    if requires_admin:
        reasons.append("requires a malicious owner/admin/multisig")
        return {
            "calibrated_severity": "invalid",
            "valid": False,
            "base_severity": base,
            "primary_reason": "out_of_scope_admin",
            "reasons": reasons,
            "trust_model": {"requires_admin": True, "evidence": admin_evidence},
            "economic": metrics,
            "platform": platform,
            "verdict": "INVALID (out_of_scope_admin)",
        }
    reasons.append("trust model: permissionless/user-triggered path")

    profit = metrics.get("profit_wei")
    loss = metrics.get("victim_loss_wei")
    capital = metrics.get("capital_wei")
    economic_reasons: list[str] = []
    calibrated = base
    if profit is not None and profit <= DUST_WEI and not repeatable and not scalable_free:
        if loss is None or loss <= DUST_WEI:
            calibrated = "invalid"
        else:
            calibrated = _downgrade(base, 2)
        economic_reasons.append("dust profit <= 2 wei without repeatability")
    if (
        capital is not None
        and profit is not None
        and capital > profit
        and not dos
        and not scalable_free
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
    valid = calibrated in REPORTABLE
    return {
        "calibrated_severity": calibrated,
        "valid": valid,
        "base_severity": base,
        "primary_reason": reasons[-1] if reasons else "valid impact",
        "reasons": reasons,
        "trust_model": {"requires_admin": False, "evidence": []},
        "economic": metrics,
        "platform": platform,
        "verdict": (
            f"{calibrated.upper()} ({platform}: {reasons[-1]})"
            if valid
            else f"INVALID ({platform}: {reasons[-1]})"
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
    poc = {
        "source": source,
        "trace": str(invariant.get("trace") or ""),
        "impact_verified": replay.get("status") == "passed",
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
    )


def render_invariant_report(
    invariant: dict[str, Any],
    judge: dict[str, Any],
    *,
    target: str = "",
    command: str = "forge test --match-test test_replay_invariant_breach -vvvv",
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
