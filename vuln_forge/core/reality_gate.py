"""Stage 25: Pre-Submit Reality Gate helpers.

Before a verified PoC is exported, the verifier must answer three questions:

1. Does the project's own documentation already call this a known issue,
   accepted risk or out-of-scope behaviour (``spec_risk_warnings``)?
2. Is the finding a high-signal stateful/economic bug or a commodity pattern
   that a judge will dismiss (``novelty_tier``)?
3. Does the selected platform's severity matrix accept the impact?

This module owns (1) and (2); the platform matrix lives next to the judge
calibration in :mod:`vuln_forge.core.judge_calibration`.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable

SPEC_MARKERS = (
    "known issue",
    "by design",
    "intentional",
    "out of scope",
    "trusted",
    "admin only",
    "phase-wide",
    "accepted risk",
    "dust",
)
BLOCKING_MARKERS = {"known issue", "out of scope"}
DOC_NAMES = ("README.md", "SECURITY.md", "ACCOUNTING_SPEC.md")
MARKER_PATTERNS = tuple(
    (marker, re.compile(marker.replace(" ", r"[\s-]+"), re.IGNORECASE))
    for marker in SPEC_MARKERS
)
KEYWORDS = {
    "abstract",
    "address",
    "anonymous",
    "assert",
    "assertEq",
    "assertGe",
    "assertGt",
    "assertLe",
    "assertLt",
    "block",
    "bool",
    "break",
    "bytes",
    "calldata",
    "catch",
    "constant",
    "constructor",
    "continue",
    "contract",
    "delete",
    "do",
    "else",
    "emit",
    "enum",
    "error",
    "event",
    "external",
    "false",
    "for",
    "function",
    "if",
    "immutable",
    "import",
    "indexed",
    "interface",
    "internal",
    "is",
    "library",
    "mapping",
    "memory",
    "modifier",
    "new",
    "override",
    "payable",
    "pragma",
    "private",
    "public",
    "pure",
    "receive",
    "return",
    "returns",
    "revert",
    "storage",
    "string",
    "struct",
    "super",
    "this",
    "throw",
    "true",
    "try",
    "type",
    "uint",
    "uint256",
    "unchecked",
    "using",
    "view",
    "virtual",
    "while",
    "abi",
    "deal",
    "expectRevert",
    "label",
    "prank",
    "record",
    "roll",
    "skip",
    "startPrank",
    "stopPrank",
    "store",
    "warp",
    "setup",
    "setUp",
    "test",
    "Centurion",
    "CenturionAttack",
    "CenturionHypothesis",
    "Test",
}
ECONOMIC_CLASSES = {
    "accounting_desync",
    "rounding_drain",
    "oracle_manipulation",
    "liquidation_bypass",
    "flashloan_manipulation",
    "invariant_violation",
    "price_manipulation",
}


def _docs(project_root: Path) -> list[Path]:
    docs: list[Path] = []
    for name in DOC_NAMES:
        path = project_root / name
        if path.is_file():
            docs.append(path)
    docs_dir = project_root / "docs"
    if docs_dir.is_dir():
        docs.extend(
            sorted(
                path
                for path in docs_dir.rglob("*.md")
                if path.is_file() and not path.name.startswith(".")
            )
        )
    # Deduplicate while preserving order.
    seen: set[Path] = set()
    unique: list[Path] = []
    for path in docs:
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        unique.append(path)
    return unique


def extract_target_symbols(source: str, *, limit: int = 60) -> list[str]:
    """Extract likely target functions/variables/contracts from a PoC."""
    symbols: list[str] = []
    for match in re.finditer(
        r"\b(?:target|targetRef|\w+Target|\w+Vault|\w+Engine|\w+Pool)\s*\.\s*(\w+)\s*\(",
        source,
    ):
        symbols.append(match.group(1))
    for match in re.finditer(
        r"abi\.encodeWithSignature\s*\(\s*[\"'](\w+)\s*\(", source
    ):
        symbols.append(match.group(1))
    for match in re.finditer(r"\b(?:contract|interface)\s+([A-Za-z_]\w*)", source):
        if match.group(1) not in KEYWORDS:
            symbols.append(match.group(1))
    for match in re.finditer(r"\b[A-Za-z_]\w{3,}\b", source):
        value = match.group(0)
        if value in KEYWORDS or value.startswith(("assert", "vm", "test")):
            continue
        if value.isupper() and len(value) > 3:
            continue
        symbols.append(value)
    result: list[str] = []
    seen: set[str] = set()
    for value in symbols:
        key = value.casefold()
        if key in seen or len(value) < 4:
            continue
        seen.add(key)
        result.append(value)
    return result[:limit]


def scan_spec_risks(
    project_root: str | Path,
    source: str,
    *,
    extra_symbols: Iterable[str] = (),
) -> dict[str, Any]:
    """Scan local specs for known-issue / by-design / out-of-scope markers."""
    root = Path(project_root)
    symbols = list(dict.fromkeys([*extract_target_symbols(source), *extra_symbols]))
    symbol_patterns = [
        (symbol, re.compile(rf"\b{re.escape(symbol)}\b", re.IGNORECASE))
        for symbol in symbols
    ]
    warnings: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, str]] = set()
    docs = _docs(root)
    for doc in docs:
        try:
            text = doc.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for marker, marker_pattern in MARKER_PATTERNS:
            for marker_match in marker_pattern.finditer(text):
                window_start = max(0, marker_match.start() - 360)
                window_end = min(len(text), marker_match.end() + 360)
                window = text[window_start:window_end]
                matched_symbols = [
                    symbol
                    for symbol, pattern in symbol_patterns
                    if pattern.search(window)
                ]
                if not matched_symbols:
                    continue
                line = text[: marker_match.start()].count("\n") + 1
                snippet = " ".join(window.split())[:420]
                severity = "blocking" if marker.casefold() in BLOCKING_MARKERS else "warning"
                key = (str(doc), line, marker.casefold(), ",".join(sorted(matched_symbols)))
                if key in seen:
                    continue
                seen.add(key)
                warnings.append(
                    {
                        "doc": str(doc),
                        "line": line,
                        "marker": marker,
                        "severity": severity,
                        "symbols": matched_symbols[:8],
                        "snippet": snippet,
                    }
                )
    needs_manual_override = any(
        item["severity"] == "blocking" for item in warnings
    )
    return {
        "docs_scanned": [str(path) for path in docs],
        "warnings": warnings[:20],
        "needs_manual_override": needs_manual_override,
        "status": "blocking" if needs_manual_override else ("warning" if warnings else "clear"),
    }


def detect_dos_duration_hours(text: str) -> float:
    """Best-effort DoS duration parser for the Immunefi matrix."""
    best = 0.0
    multipliers = {
        "second": 1 / 3600,
        "seconds": 1 / 3600,
        "minute": 1 / 60,
        "minutes": 1 / 60,
        "hour": 1.0,
        "hours": 1.0,
        "day": 24.0,
        "days": 24.0,
        "week": 168.0,
        "weeks": 168.0,
    }
    for match in re.finditer(
        r"(\d+(?:\.\d+)?)\s*(seconds?|minutes?|hours?|days?|weeks?)\b",
        text,
        re.IGNORECASE,
    ):
        best = max(best, float(match.group(1)) * multipliers[match.group(2).casefold()])
    for match in re.finditer(r"(\d+(?:\.\d+)?)\s*h\b", text, re.IGNORECASE):
        best = max(best, float(match.group(1)))
    return best


def classify_novelty(
    source: str,
    trace: str = "",
    *,
    attack_class: str = "",
    judge: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Classify a PoC as high-signal logic or a commodity collision pattern."""
    judge = judge or {}
    text = f"{source}\n{trace}"
    lowered = text.casefold()
    high: list[str] = []
    commodity: list[str] = []

    from vuln_forge.core.judge_calibration import parse_impact

    metrics = parse_impact(trace, source)
    if (
        (metrics.get("profit_wei") or 0) > 0
        or (metrics.get("victim_loss_wei") or 0) > 0
        or (metrics.get("stolen_shares") or 0) > 0
    ):
        high.append("measured economic delta")
    elif attack_class in ECONOMIC_CLASSES:
        high.append("economic attack class")

    state_calls = len(re.findall(r"\btarget\s*\.\s*\w+\s*\(", source))
    if state_calls >= 3 or re.search(r"\b(?:for|while)\s*\(", source):
        high.append("multi-step or looped sequence")
    if re.search(r"\bvm\.(?:warp|roll)\b", source) or len(re.findall(r"\bvm\.prank\b", source)) >= 2:
        high.append("stateful time/actor sequence")

    receivers = set(
        match.group(1).casefold()
        for match in re.finditer(r"\b([A-Za-z_]\w*)\s*\.\s*\w+\s*\(", source)
        if match.group(1).casefold() not in {"vm", "abi", "console", "assert", "super"}
    )
    if len(receivers) >= 2 or len(re.findall(r"\bimport\s+\{", source)) >= 2:
        high.append("cross-contract call surface")

    trust = judge.get("trust_model") or {}
    if trust.get("requires_admin"):
        commodity.append("privileged admin action")
    if re.search(
        r"vm\.(?:startPrank|prank)\s*\([^)]*(?:owner|admin|governance|timelock|multisig|guardian)",
        source,
        re.IGNORECASE,
    ):
        commodity.append("admin-only vm.prank")
    if re.search(r"\bnonReentrant\b", source) and not re.search(
        r"(?:fallback|receive\s*\(|onERC\w+|\.call\{|callback)", source, re.IGNORECASE
    ):
        commodity.append("nonReentrant claim without a callback")
    if attack_class in {"reentrancy", "read_only_reentrancy", "unchecked_callback"} and not re.search(
        r"(?:fallback|receive\s*\(|onERC\w+|\.call\{|callback)", source, re.IGNORECASE
    ):
        commodity.append("reentrancy class without a callback")
    if re.search(r"(?:fee[- ]?on[- ]?transfer|feeOnTransfer)", text, re.IGNORECASE) and re.search(
        r"\b(?:standard|plain)\s+(?:ERC-?20|token)\b", text, re.IGNORECASE
    ):
        commodity.append("fee-on-transfer on a standard token")

    if len(high) >= 2 or (
        "measured economic delta" in high
        and any(item != "measured economic delta" for item in high)
    ):
        tier = "high_signal_logic"
        confidence = "high"
    elif high and not commodity:
        tier = "high_signal_logic"
        confidence = "medium"
    elif commodity and not high:
        tier = "commodity_pattern"
        confidence = "high"
    elif commodity and high:
        tier = "high_signal_logic"
        confidence = "low"
    else:
        tier = "high_signal_logic"
        confidence = "low"
    rationale = (
        [f"high: {item}" for item in high]
        + [f"commodity: {item}" for item in commodity]
        or ["no strong structural marker; keep as a lead until the trace shows impact"]
    )
    return {
        "tier": tier,
        "confidence": confidence,
        "high_signal": high,
        "commodity": commodity,
        "rationale": rationale,
        "attack_class": attack_class,
    }
