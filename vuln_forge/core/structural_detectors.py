"""Stage 25: structural chain detectors for ``CHAIN_CANDIDATES.md``.

Two classes of bugs repeatedly survive a normal surface review:

* ``ASYNC_FREE_OPTION`` — a commit/request/queue step and an execute/settle/
  claim/expire step leave the caller a free choice after a price or state is
  public.
* ``ASYMMETRIC_ACCOUNTING`` — an accumulator ratchets up but never down, a
  local debit is silently clamped while the global pool is debited in full, or
  an oracle/vault rotation forgets its watermarks.

Both detectors are deterministic, source-backed and deliberately emit review
leads only: a green ``verify-poc`` is still required.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from vuln_forge.core.test_harvester import _mask_non_code

STEP1_TOKENS = (
    "commit",
    "request",
    "queue",
    "createorder",
    "submit",
    "placeorder",
    "openorder",
    "initiate",
    "propose",
    "schedule",
    "enqueue",
)
STEP2_TOKENS = (
    "execute",
    "settle",
    "claim",
    "cancel",
    "retry",
    "expire",
    "fill",
    "finalize",
    "process",
    "redeem",
    "refund",
    "reject",
)
STEM_TOKENS = (
    "order",
    "request",
    "queue",
    "epoch",
    "redemption",
    "withdraw",
    "deposit",
    "margin",
    "position",
    "close",
    "increase",
    "decrease",
    "tranche",
    "round",
)
PAYOUT_TOKENS = (
    "payout",
    "withdraw",
    "claim",
    "redeem",
    "pay",
    "settle",
    "refund",
    "release",
    "collect",
)
ACCUMULATOR_TOKENS = (
    "pending",
    "reserve",
    "accrued",
    "bucket",
    "unassigned",
    "claimable",
    "owed",
)
ROTATION_TOKENS = (
    "setoracle",
    "finalizeoracle",
    "setvault",
    "setfeed",
    "rotateoracle",
    "updateoracle",
    "setpricefeed",
    "upgradeoracle",
    "replaceoracle",
    "setoraclefor",
)
WATERMARK_TOKENS = (
    "watermark",
    "publishtime",
    "timestamp",
    "checkpoint",
    "lastupdate",
    "lastprice",
    "acceptedprices",
    "stale",
    "lastpublish",
    "roundid",
)

ASYNC_CHECKLIST = [
    "Shift the pool cache / totalAssets / idleLiquidity between step 1 and step 2; "
    "require LP NAV or the shared pool not to fall.",
    "Add or withdraw margin (and free settlement) after step 1; recompute liquidation "
    "health immediately before step 2.",
    "Self-liquidate a canary/own position to cancel or revive a pending step 1 order; "
    "check whether the owner pays for the option.",
    "Shorten or race `executionWindow`; compare a T+1 fill against the post-release tick "
    "and keeper latency.",
    "Rotate the oracle or price feed between the two steps; verify per-feed publishTime, "
    "basket watermarks and checkpoints survived the rotation.",
    "Insert a dust/zero-value queue head in front of a fundable step 2; a zero head must "
    "not block the queue or freeze a later exit.",
]


def _report(surface: dict[str, Any] | None) -> dict[str, Any]:
    if not surface:
        return {}
    report = surface.get("report") if isinstance(surface.get("report"), dict) else surface
    return report if isinstance(report, dict) else {}


def _normalized(value: str) -> str:
    return re.sub(r"[^a-z0-9_]+", "", str(value).casefold())


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _strings(value: Any) -> tuple[str, ...]:
    return tuple(str(item) for item in _as_list(value) if str(item).strip())


def _has_token(normalized: str, tokens: tuple[str, ...]) -> bool:
    return any(token in normalized for token in tokens)


def _entries(report: dict[str, Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for contract in report.get("contracts", []) or []:
        if not isinstance(contract, dict):
            continue
        for entry in contract.get("entry_points", []) or []:
            if not isinstance(entry, dict) or not str(entry.get("function") or ""):
                continue
            result.append(
                {
                    **entry,
                    "contract": str(contract.get("name") or ""),
                    "contract_file": str(contract.get("file") or ""),
                }
            )
    return result


def _shared_vars(left: dict[str, Any], right: dict[str, Any]) -> list[str]:
    left_writes = set(_strings(left.get("writes")))
    right_state = set(_strings(right.get("reads"))) | set(_strings(right.get("writes")))
    right_writes = set(_strings(right.get("writes")))
    left_state = set(_strings(left.get("reads"))) | set(_strings(left.get("writes")))
    return sorted((left_writes & right_state) | (right_writes & left_state))


def _stem_overlap(left: dict[str, Any], right: dict[str, Any]) -> list[str]:
    left_name = _normalized(str(left.get("function") or ""))
    right_name = _normalized(str(right.get("function") or ""))
    return [token for token in STEM_TOKENS if token in left_name and token in right_name]


def _async_score(left: dict[str, Any], right: dict[str, Any]) -> tuple[int, list[str], list[str]]:
    shared = _shared_vars(left, right)
    stems = _stem_overlap(left, right)
    reasons: list[str] = []
    score = 2
    if shared:
        score += min(12, 4 * len(shared))
        reasons.append("shared accounting state")
    if stems:
        score += 3
        reasons.append("same lifecycle noun")
    if left.get("contract") == right.get("contract"):
        score += 2
        reasons.append("same contract")
    else:
        score += 3
        reasons.append("cross-contract lifecycle")
    if any(
        bool(call.get("transfers_eth"))
        or not bool(call.get("read_only"))
        for entry in (left, right)
        for call in entry.get("external_calls", []) or []
        if isinstance(call, dict)
    ):
        score += 2
        reasons.append("value/external-call boundary")
    if any(
        token in _normalized(str(left.get("function") or ""))
        + _normalized(str(right.get("function") or ""))
        for token in ("window", "deadline", "expiry", "expire", "retry", "cancel")
    ):
        score += 2
        reasons.append("execution window / cancellation surface")
    return score, reasons, shared


def detect_async_free_options(
    surface: dict[str, Any] | None, *, max_candidates: int = 20
) -> list[dict[str, Any]]:
    """Find commit/request/queue -> execute/settle/claim two-step cycles."""
    report = _report(surface)
    entries = _entries(report)
    first = [
        item
        for item in entries
        if _has_token(_normalized(str(item.get("function") or "")), STEP1_TOKENS)
    ]
    second = [
        item
        for item in entries
        if _has_token(_normalized(str(item.get("function") or "")), STEP2_TOKENS)
    ]
    candidates: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for left in first:
        for right in second:
            if left is right:
                continue
            score, reasons, shared = _async_score(left, right)
            if score < 5:
                continue
            if left.get("contract") != right.get("contract") and not shared:
                continue
            key = (
                str(left.get("contract") or ""),
                str(left.get("function") or ""),
                str(right.get("contract") or ""),
                str(right.get("function") or ""),
            )
            if key in candidates:
                continue
            candidates[key] = {
                "id": f"async-{len(candidates) + 1:03d}",
                "kind": "ASYNC_FREE_OPTION",
                "title": (
                    f"{left.get('contract')}.{left.get('function')} -> "
                    f"{right.get('contract')}.{right.get('function')}"
                ),
                "score": score,
                "severity_guess": "high" if score >= 10 else "medium",
                "reasons": reasons,
                "shared_vars": shared,
                "step1": {
                    "contract": str(left.get("contract") or ""),
                    "function": str(left.get("function") or ""),
                    "signature": str(left.get("signature") or ""),
                    "file": str(left.get("file") or left.get("contract_file") or ""),
                    "line": int(left.get("line") or 0),
                },
                "step2": {
                    "contract": str(right.get("contract") or ""),
                    "function": str(right.get("function") or ""),
                    "signature": str(right.get("signature") or ""),
                    "file": str(right.get("file") or right.get("contract_file") or ""),
                    "line": int(right.get("line") or 0),
                },
                "cross_contract": left.get("contract") != right.get("contract"),
                "checklist": list(ASYNC_CHECKLIST),
            }
    return sorted(
        candidates.values(),
        key=lambda item: (-int(item["score"]), str(item["title"])),
    )[:max_candidates]


# ---------------------------------------------------------------------------
# ASYMMETRIC_ACCOUNTING
# ---------------------------------------------------------------------------


def _read_source(root: Path, file_name: str) -> str:
    path = Path(file_name)
    if not path.is_absolute():
        path = root / path
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _function_body(source: str, function: str, line: int = 0) -> str:
    if not source or not function:
        return ""
    masked = _mask_non_code(source)
    pattern = re.compile(rf"\bfunction\s+{re.escape(function)}\s*\(")
    match = None
    if line > 0:
        offset = sum(len(item) + 1 for item in source.splitlines()[: max(0, line - 1)])
        match = pattern.search(masked, max(0, offset - 500))
    if match is None:
        match = pattern.search(masked)
    if match is None:
        return ""
    open_index = masked.find("{", match.end())
    if open_index == -1:
        return ""
    depth = 0
    for index in range(open_index, len(masked)):
        if masked[index] == "{":
            depth += 1
        elif masked[index] == "}":
            depth -= 1
            if depth == 0:
                return source[open_index + 1 : index]
    return source[open_index + 1 :]


def _entry_bodies(report: dict[str, Any], root: Path) -> list[dict[str, Any]]:
    cache: dict[str, str] = {}
    bodies: list[dict[str, Any]] = []
    for entry in _entries(report):
        file_name = str(entry.get("file") or entry.get("contract_file") or "")
        if file_name not in cache:
            cache[file_name] = _read_source(root, file_name)
        function = str(entry.get("function") or "")
        body = _function_body(
            cache[file_name], function, int(entry.get("line") or 0)
        )
        bodies.append({**entry, "body": body, "source_file": file_name})
    return bodies


def _accumulator(name: str) -> bool:
    normalized = _normalized(name)
    return any(token in normalized for token in ACCUMULATOR_TOKENS)


def _has_add(body: str, variable: str) -> bool:
    escaped = re.escape(variable)
    return bool(
        re.search(rf"\b{escaped}\s*\+=", body)
        or re.search(rf"\b{escaped}\s*=\s*[^;]*\+", body)
        or re.search(rf"\b{escaped}\s*=\s*(?:Math\.)?max\s*\(", body)
        or re.search(rf"\b{escaped}\s*=\s*[^;]*\bmax\s*\(", body)
    )


def _has_sub(body: str, variable: str) -> bool:
    escaped = re.escape(variable)
    return bool(
        re.search(rf"\b{escaped}\s*-=", body)
        or re.search(rf"\b{escaped}\s*=\s*[^;]*-", body)
    )


def _clamp_patterns(body: str) -> list[tuple[str, str]]:
    """Return (local variable, clamped upper bound) pairs."""
    result: list[tuple[str, str]] = []
    for match in re.finditer(
        r"\b(\w+)\s*=\s*(?:Math\.)?min\s*\(\s*([^,;]+?)\s*,\s*([^,;()]+?)\s*\)",
        body,
    ):
        local = match.group(1)
        candidates = [match.group(2), match.group(3)]
        if any("balance" in item for item in candidates):
            result.append((local, next(item for item in candidates if "balance" in item)))
    for match in re.finditer(
        r"if\s*\(\s*(\w+)\s*>\s*([^)]+?)\s*\)\s*\{?\s*\1\s*=\s*\2\s*;?",
        body,
    ):
        result.append((match.group(1), match.group(2).strip()))
    return result


def detect_asymmetric_accounting(
    surface: dict[str, Any] | None, project_root: str | Path
) -> list[dict[str, Any]]:
    """Find accumulator ratchets, silent local clamps and rotation resets."""
    report = _report(surface)
    root = Path(project_root)
    bodies = _entry_bodies(report, root)
    by_contract: dict[str, list[dict[str, Any]]] = {}
    for body in bodies:
        by_contract.setdefault(str(body.get("contract") or ""), []).append(body)

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()

    def add(finding: dict[str, Any]) -> None:
        key = (
            str(finding.get("kind") or ""),
            str(finding.get("contract") or ""),
            str(finding.get("function") or ""),
            str(finding.get("variable") or ""),
        )
        if key in seen:
            return
        seen.add(key)
        findings.append(finding)

    for contract in report.get("contracts", []) or []:
        if not isinstance(contract, dict):
            continue
        contract_name = str(contract.get("name") or "")
        contract_bodies = by_contract.get(contract_name, [])
        for variable in contract.get("state_variables", []) or []:
            if not isinstance(variable, dict):
                continue
            name = str(variable.get("name") or "")
            if not name or not _accumulator(name):
                continue
            writer_names = {
                str(item.get("function") or "")
                for item in variable.get("writers", []) or []
                if isinstance(item, dict)
            }
            adders = [
                body
                for body in contract_bodies
                if str(body.get("function") or "") in writer_names
                and _has_add(str(body.get("body") or ""), name)
            ]
            if not adders:
                continue
            payout_bodies = [
                body
                for body in contract_bodies
                if _has_token(
                    _normalized(str(body.get("function") or "")), PAYOUT_TOKENS
                )
                and re.search(rf"\b{re.escape(name)}\b", str(body.get("body") or ""))
            ]
            mirrored = [body for body in payout_bodies if _has_sub(str(body.get("body") or ""), name)]
            if mirrored:
                continue
            any_mirror = any(_has_sub(str(body.get("body") or ""), name) for body in contract_bodies)
            first = adders[0]
            add(
                {
                    "id": f"asym-{len(findings) + 1:03d}",
                    "kind": "accumulator_without_mirror",
                    "title": f"{contract_name}.{name} ratchets without a payout debit",
                    "severity_guess": "high" if not any_mirror else "medium",
                    "contract": contract_name,
                    "function": str(first.get("function") or ""),
                    "file": str(first.get("source_file") or first.get("file") or ""),
                    "line": int(first.get("line") or 0),
                    "variable": name,
                    "detail": (
                        f"`{name}` is increased by {', '.join(sorted(str(item.get('function') or '') for item in adders))} "
                        f"but no payout path "
                        f"({', '.join(sorted(str(item.get('function') or '') for item in payout_bodies)) or 'no payout mentions it'}) "
                        "decrements it. Reconcile the accumulator against actual cash after every payout."
                    ),
                    "checklist": [
                        "Require accumulator <= unencumbered cash after every payout/withdraw/claim.",
                        "Run offsetting wins/losses without a settlement, then settle; the bucket must not outlive its cash.",
                        "Check whether a second reconcile pass re-subtracts the same residual.",
                    ],
                }
            )

    for body in bodies:
        function = str(body.get("function") or "")
        contract_name = str(body.get("contract") or "")
        source = str(body.get("body") or "")
        if not source:
            continue
        for local, bound in _clamp_patterns(source):
            global_writes = [
                match.group(1)
                for match in re.finditer(
                    r"\b(\w*(?:total|pool|reserve|pending|bucket|accrued|assets|supply|debt)\w*)\s*-=\s*([^;]+)",
                    source,
                    re.I,
                )
            ]
            if not global_writes:
                continue
            add(
                {
                    "id": f"asym-{len(findings) + 1:03d}",
                    "kind": "local_clamp_global_full_debit",
                    "title": f"{contract_name}.{function} clamps `{local}` but debits global state",
                    "severity_guess": "high",
                    "contract": contract_name,
                    "function": function,
                    "file": str(body.get("source_file") or body.get("file") or ""),
                    "line": int(body.get("line") or 0),
                    "variable": local,
                    "detail": (
                        f"Local debit `{local}` is silently clamped to `{bound}` while global "
                        f"state ({', '.join(sorted(set(global_writes)))}) is debited in the same "
                        "path. The difference stays unbacked; check who absorbs it."
                    ),
                    "checklist": [
                        "Debit the global pool by the same clamped amount, or revert instead of truncating.",
                        "Require sum(local balances) == global pool after every clamp path.",
                        "Test a user whose balance is below the requested debit and then exit everyone else.",
                    ],
                }
            )
        normalized = _normalized(function)
        if _has_token(normalized, ROTATION_TOKENS):
            assignment = re.search(
                r"\b(?:oracle|priceFeed|feed|vault|oracleVault)\s*=\s*[^=]",
                source,
            )
            if assignment and not _has_token(_normalized(source), WATERMARK_TOKENS):
                add(
                    {
                        "id": f"asym-{len(findings) + 1:03d}",
                        "kind": "rotation_without_watermark",
                        "title": f"{contract_name}.{function} rotates state without watermarks",
                        "severity_guess": "high",
                        "contract": contract_name,
                        "function": function,
                        "file": str(body.get("source_file") or body.get("file") or ""),
                        "line": int(body.get("line") or 0),
                        "variable": "oracle/vault",
                        "detail": (
                            "Oracle/vault replacement assigns the new component but the body has "
                            "no watermark/publishTime/checkpoint migration. The first post-rotation "
                            "update can bypass per-feed ordering or freshness checks."
                        ),
                        "checklist": [
                            "Migrate per-feed publishTime/basket watermarks or re-seed from a trusted fresh update.",
                            "Test a mixed old/new basket as the first update after rotation.",
                            "Check stop-loss and liquidation thresholds with a regressed mark.",
                        ],
                    }
                )
    return sorted(
        findings,
        key=lambda item: (
            0 if item["severity_guess"] == "high" else 1,
            str(item.get("contract") or ""),
            str(item.get("function") or ""),
            str(item.get("variable") or ""),
        ),
    )


def render_structural_sections(
    async_candidates: list[dict[str, Any]],
    asymmetric_findings: list[dict[str, Any]],
) -> str:
    """Render the two Stage 25 detector sections for CHAIN_CANDIDATES.md."""
    lines = [
        "## ASYNC_FREE_OPTION — high-priority two-step cycles",
        "",
        "Detected commit/request/queue -> execute/settle/claim/cancel/retry/expire "
        "pairs. The caller may choose whether to complete step 2 after the price or "
        "pool state is public; prove the option value with a real PoC.",
        "",
    ]
    if async_candidates:
        for item in async_candidates:
            step1 = item["step1"]
            step2 = item["step2"]
            lines.extend(
                [
                    f"### {item['id']} — {item['title']}",
                    "",
                    f"- **Priority:** `{item['severity_guess']}` (score {item['score']})",
                    f"- **Step 1 (commit):** `{step1['contract']}.{step1['function']}` "
                    f"(`{step1['file']}:{step1['line']}`)",
                    f"- **Step 2 (execute/settle):** `{step2['contract']}.{step2['function']}` "
                    f"(`{step2['file']}:{step2['line']}`)",
                    f"- **Shared state:** "
                    f"{', '.join(f'`{name}`' for name in item['shared_vars']) or 'lifecycle noun only'}",
                    f"- **Why it matched:** {', '.join(item['reasons'])}",
                    "",
                    "**Window checklist:**",
                    "",
                ]
            )
            for check in item["checklist"]:
                lines.append(f"- [ ] {check}")
            lines.append("")
    else:
        lines.append(
            "No commit/request/queue -> execute/settle/claim lifecycle pair with shared "
            "state was found in scope."
        )
        lines.append("")

    lines.extend(
        [
            "## ASYMMETRIC_ACCOUNTING — one-sided clamps and forgotten debits",
            "",
            "Deterministic accumulator, clamp and rotation checks. Each finding is a "
            "review lead until a `verify-poc` trace shows the unbacked delta.",
            "",
        ]
    )
    if asymmetric_findings:
        for item in asymmetric_findings:
            lines.extend(
                [
                    f"### {item['id']} — {item['title']}",
                    "",
                    f"- **Kind:** `{item['kind']}`",
                    f"- **Severity guess:** `{item['severity_guess']}`",
                    f"- **Anchor:** `{item['file']}:{item['line']}` "
                    f"(`{item['contract']}.{item['function']}`)",
                    f"- **Variable:** `{item['variable']}`",
                    f"- **Why it matched:** {item['detail']}",
                    "",
                    "**Checklist:**",
                    "",
                ]
            )
            for check in item["checklist"]:
                lines.append(f"- [ ] {check}")
            lines.append("")
    else:
        lines.append(
            "No accumulator ratchet, silent local clamp or watermark-less rotation was "
            "found in the in-scope sources."
        )
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
