"""Stage 16.2: surface-driven LLM hypothesis and PoC loop.

The engine consumes the same ``solguard surface`` report as the deterministic
invariant engine, cuts it into compact source slices, asks a provider for
strictly validated hypotheses, then synthesises and repairs a Foundry PoC.
Every PoC is run with real ``forge test``; a model response never becomes a
finding by itself.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from vuln_forge.core.ai_filler import MARKER, AIConfig, AIFiller
from vuln_forge.core.chain_engine import (
    ChainCandidate,
    Primitive,
    build_chain_candidates,
    extract_primitives,
    render_chain_candidates,
)
from vuln_forge.core.execution import ForgeExecutor
from vuln_forge.core.invariant_engine import (
    _constructor_call,
    _normalize_surface,
    _relative_import,
    _select_contract,
    _target_pragma,
)
from vuln_forge.core.test_harvester import (
    FixtureMatch,
    _mask_non_code,
    discover_fixtures,
    match_fixture,
    render_shell,
)

ALLOWED_SEVERITIES = {"critical", "high", "medium"}
ALLOWED_ATTACK_CLASSES = {
    "accounting_desync",
    "read_only_reentrancy",
    "rounding_drain",
    "callback_bypass",
    "flashloan_manipulation",
    "access_escalation",
    "oracle_manipulation",
    "liquidation_bypass",
    "signature_replay",
    "unchecked_callback",
}
HYPOTHESIS_STATUSES = (
    "unverified_lead",
    "poc_ready",
    "confirmed",
    "low_qa",
    "refuted",
)
GUARD_FIELDS = ("barrier", "bypass_attempt", "escalation_check")

ACCOUNTING_KEYWORDS = (
    "balance",
    "balances",
    "share",
    "shares",
    "debt",
    "credit",
    "deposit",
    "deposits",
    "withdraw",
    "withdrawn",
    "pool",
    "pools",
    "reserve",
    "asset",
    "assets",
    "supply",
    "collateral",
    "borrow",
    "lend",
    "stake",
    "staked",
    "reward",
    "rewards",
    "fee",
    "fees",
    "liquidity",
    "total",
    "amount",
    "account",
    "position",
    "principal",
    "yield",
)

ORACLE_METRICS = (
    "balance",
    "total",
    "supply",
    "debt",
    "share",
    "asset",
    "profit",
    "stolen",
    "collateral",
    "health",
    "reserve",
    "pool",
    "reward",
    "deposit",
    "withdraw",
    "claim",
    "credit",
    "liquidity",
    "funds",
    "loss",
    "owner",
    "role",
    "permission",
    "allowance",
    "position",
)

ORACLE_COMPARATORS = (
    ">",
    "<",
    ">=",
    "<=",
    "increase",
    "decrease",
    "exceed",
    "more than",
    "less than",
    "greater",
    "lower",
    "profit",
    "loss",
    "drain",
    "steal",
    "stolen",
    "mint",
    "withdraw",
    "taken",
    "lost",
)

# Human-review invariants included in SLICES.md, not injected into autonomous
# hypothesis/PoC generation.
DEFENSIVE_REVIEW_PATTERNS = (
    (
        "State / IRM Ping-Pong Loops",
        "At a fixed timestamp, repeated synchronization and rate-mode transitions "
        "must not increase totalDebt or reduce another LP's idleLiquidity.",
    ),
    (
        "Liquidation / Seize Rounding Direction & Spec Compliance",
        "Compare rounding in _seizeCollateral/liquidate with the protocol README "
        "and specification; distinguish protocol-favouring rounding from any "
        "explicitly violated invariant.",
    ),
    (
        "Multi-Position Liquidation Health Deterioration",
        "Review portfolios with multiple collateral factors (cf) or borrow factors "
        "(bf); after a valid partial liquidation, healthAfter must not fall below "
        "healthBefore. Reconcile maxBonus and writeOffDebt with the specification.",
    ),
    (
        "Oracle Circuit-Breaker Eager Evaluation",
        "Check whether parent and fallback feeds are evaluated before circuit-breaker "
        "selection; fallback behavior must remain defined when either feed reverts.",
    ),
    (
        "Oracle Zero-Price Path",
        "Check realistic on-chain zero-price paths (vault/share-price nodes, empty "
        "ERC-4626, and non-positive aggregator answers coerced to zero) and ensure "
        "zero cannot silently erase debt or bypass collateral requirements.",
    ),
)

OWNER_ONLY_PATTERNS = (
    re.compile(
        r"\b(?:malicious|compromised|colluding|attacker[- ]controlled)\s+"
        r"(?:owner|admin|administrator|governance|multisig|timelock)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:owner|admin|administrator|governance|multisig)\s+"
        r"(?:is|becomes|calls|drains|withdraws)\s+(?:the\s+)?attacker\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\brequires?\s+(?:a\s+)?(?:malicious|compromised|colluding)\s+"
        r"(?:owner|admin|governance|multisig)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bowner\s+collusion\b", re.IGNORECASE),
    re.compile(r"\bзлонамеренн\w*\s+(?:owner|владел\w*|админ\w*)", re.IGNORECASE),
)


@dataclass
class SurfaceSlice:
    id: str
    kind: str
    title: str
    contract: str
    variables: tuple[str, ...]
    functions: tuple[str, ...]
    payload: dict[str, Any]
    truncated: bool = False

    def render(self) -> str:
        return json.dumps(self.payload, ensure_ascii=False, separators=(",", ":"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "title": self.title,
            "contract": self.contract,
            "variables": list(self.variables),
            "functions": list(self.functions),
            "truncated": self.truncated,
            "size": len(self.render()),
            "payload": self.payload,
        }


@dataclass
class HypothesisSpec:
    id: str
    slice_id: str
    title: str
    severity_estimate: str
    contract: str
    functions: tuple[str, ...]
    attack_class: str
    preconditions: tuple[str, ...]
    exploit_steps: tuple[str, ...]
    expected_oracle: str
    raw: dict[str, Any] = field(default_factory=dict)
    barrier: str = ""
    bypass_attempt: str = ""
    escalation_check: str = ""
    status: str = "unverified_lead"
    poc_path: str = ""
    report_path: str = ""

    @property
    def missing_guard_fields(self) -> tuple[str, ...]:
        return tuple(name for name in GUARD_FIELDS if not str(getattr(self, name, "")).strip())

    @property
    def guard_fields_complete(self) -> bool:
        return not self.missing_guard_fields

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "slice_id": self.slice_id,
            "title": self.title,
            "severity_estimate": self.severity_estimate,
            "contract": self.contract,
            "functions": list(self.functions),
            "attack_class": self.attack_class,
            "preconditions": list(self.preconditions),
            "exploit_steps": list(self.exploit_steps),
            "expected_oracle": self.expected_oracle,
            "barrier": self.barrier,
            "bypass_attempt": self.bypass_attempt,
            "escalation_check": self.escalation_check,
            "status": self.status,
            "poc_path": self.poc_path,
            "report_path": self.report_path,
            "guard_fields_complete": self.guard_fields_complete,
            "missing_guard_fields": list(self.missing_guard_fields),
        }


# ---------------------------------------------------------------------------
# Surface slicing
# ---------------------------------------------------------------------------


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return [value]


def _strings(value: Any) -> tuple[str, ...]:
    return tuple(str(item) for item in _as_list(value) if str(item).strip())


def _entry_functions(contract: dict[str, Any]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for entry in contract.get("entry_points", []) or []:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("function") or "")
        if name:
            result[name] = entry
    for variable in contract.get("state_variables", []) or []:
        if not isinstance(variable, dict):
            continue
        for key in ("readers", "writers"):
            for item in variable.get(key, []) or []:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("function") or "")
                if name:
                    result.setdefault(name, item)
    return result


def _variable_score(variable: dict[str, Any]) -> int:
    name = str(variable.get("name") or "").lower()
    type_name = str(variable.get("type") or "").lower()
    score = 3 * len(_as_list(variable.get("writers"))) + len(
        _as_list(variable.get("readers"))
    )
    if any(keyword in name for keyword in ACCOUNTING_KEYWORDS):
        score += 12
    if type_name.startswith(("uint", "int")):
        score += 3
    if "mapping" in type_name:
        score += 2
    return score


def _source_text(
    project_root: Path | None,
    file_name: str,
    line: int,
    limit: int = 3500,
) -> str:
    if project_root is None or not file_name:
        return ""
    path = Path(file_name)
    if not path.is_absolute():
        path = project_root / path
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    start = max(0, line - 1)
    if start >= len(lines):
        return ""
    text = "\n".join(lines[start : start + 160])
    open_index = text.find("{")
    if open_index == -1:
        return text[:limit]
    depth = 0
    end_index = len(text)
    quote = ""
    index = open_index
    while index < len(text):
        char = text[index]
        if quote:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                quote = ""
        elif char in {'"', "'"}:
            quote = char
        elif text.startswith("//", index):
            newline = text.find("\n", index)
            index = len(text) if newline == -1 else newline
            continue
        elif text.startswith("/*", index):
            close = text.find("*/", index + 2)
            index = len(text) if close == -1 else close + 2
            continue
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                end_index = index + 1
                break
        index += 1
    return text[:end_index][:limit]


def _function_block(
    entry: dict[str, Any],
    role: str,
    project_root: Path | None,
    seen_sources: set[tuple[str, int, str]],
) -> dict[str, Any] | None:
    function = str(entry.get("function") or "")
    if not function:
        return None
    file_name = str(entry.get("file") or "")
    try:
        line = int(entry.get("line") or 0)
    except (TypeError, ValueError):
        line = 0
    key = (file_name, line, function)
    source = ""
    if key not in seen_sources:
        source = _source_text(project_root, file_name, line)
        seen_sources.add(key)
    return {
        "function": function,
        "signature": str(entry.get("signature") or ""),
        "role": role,
        "file": file_name,
        "line": line,
        "source": source,
    }


def _make_slice(
    slice_id: str,
    kind: str,
    title: str,
    contract_name: str,
    variables: tuple[str, ...],
    entries: list[tuple[dict[str, Any], str]],
    extra: dict[str, Any],
    project_root: Path | None,
    seen_sources: set[tuple[str, int, str]],
    max_chars: int,
) -> SurfaceSlice:
    payload: dict[str, Any] = {
        "id": slice_id,
        "kind": kind,
        "title": title,
        "contract": contract_name,
        "variables": list(variables),
        **extra,
        "source": [],
    }
    truncated = False
    for entry, role in entries:
        block = _function_block(entry, role, project_root, seen_sources)
        if block is None:
            continue
        candidate = {
            **payload,
            "source": [*payload["source"], block],
        }
        if len(json.dumps(candidate, ensure_ascii=False, separators=(",", ":"))) > max_chars:
            remaining = (
                max_chars
                - len(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
                - 220
            )
            if remaining > 320 and block.get("source"):
                block = {
                    **block,
                    "source": block["source"][:remaining].rstrip()
                    + "\n// ... truncated by Centurion slicer",
                    "truncated": True,
                }
                payload["source"].append(block)
            truncated = True
            break
        payload["source"].append(block)
    functions = tuple(block["function"] for block in payload["source"])
    if len(payload["source"]) < len(entries):
        truncated = True
    return SurfaceSlice(
        id=slice_id,
        kind=kind,
        title=title,
        contract=contract_name,
        variables=variables,
        functions=functions,
        payload=payload,
        truncated=truncated,
    )


def slice_attack_surface(
    surface: dict[str, Any] | None,
    classification: dict[str, Any] | None = None,
    knowledge: list[dict[str, Any]] | None = None,
    project_root: str | Path | None = None,
    max_slices: int = 4,
    max_chars: int = 12_000,
    contract: str = "",
) -> list[SurfaceSlice]:
    """Cut a surface report into compact, source-backed LLM slices."""
    report = _normalize_surface(surface)
    target = _select_contract(report, contract)
    if target is None:
        return []
    root = Path(project_root).resolve() if project_root else None
    contract_name = str(target.get("name") or "")
    variables = [
        item for item in target.get("state_variables", []) or [] if isinstance(item, dict)
    ]
    entries = [item for item in target.get("entry_points", []) or [] if isinstance(item, dict)]
    by_function = _entry_functions(target)
    seen_sources: set[tuple[str, int, str]] = set()
    slices: list[SurfaceSlice] = []

    # 1. State-cluster slices: the accounting variables with the largest
    #    writer/reader surface. Source is attached only once across all slices.
    ranked = sorted(variables, key=_variable_score, reverse=True)
    state_count = 0
    for variable in ranked:
        if len(slices) >= max_slices or state_count >= 2:
            break
        writers = [item for item in _as_list(variable.get("writers")) if isinstance(item, dict)]
        readers = [item for item in _as_list(variable.get("readers")) if isinstance(item, dict)]
        if not writers and not readers:
            continue
        selected: list[tuple[dict[str, Any], str]] = []
        seen_names: set[str] = set()
        for item in writers:
            name = str(item.get("function") or "")
            if name and name not in seen_names:
                seen_names.add(name)
                selected.append((by_function.get(name, item), "writer"))
        for item in readers:
            name = str(item.get("function") or "")
            if name and name not in seen_names:
                seen_names.add(name)
                selected.append((by_function.get(name, item), "reader"))
        variable_name = str(variable.get("name") or "")
        state_count += 1
        slices.append(
            _make_slice(
                f"state-{state_count}",
                "state_cluster",
                f"{variable_name} accounting cluster",
                contract_name,
                (variable_name,),
                selected,
                {
                    "variable": {
                        "name": variable_name,
                        "type": str(variable.get("type") or ""),
                        "visibility": str(variable.get("visibility") or ""),
                        "writers": [str(item.get("function") or "") for item in writers],
                        "readers": [str(item.get("function") or "") for item in readers],
                        "anomalies": [
                            str(item) for item in _as_list(variable.get("anomalies"))
                        ],
                    },
                },
                root,
                seen_sources,
                max_chars,
            )
        )

    # 2. External/callback boundary slice.
    boundary: list[tuple[int, dict[str, Any]]] = []
    for entry in entries:
        reasons = set(str(item) for item in _as_list(entry.get("reasons")))
        score = 0
        if "tainted_sink" in reasons:
            score += 6
        if "external_call" in reasons:
            score += 5
        if entry.get("payable"):
            score += 2
        if _as_list(entry.get("external_calls")):
            score += 4
        if score:
            boundary.append((score, entry))
    boundary.sort(key=lambda item: item[0], reverse=True)
    if boundary and len(slices) < max_slices:
        boundary_entries = [entry for _, entry in boundary[:6]]
        touched: list[str] = []
        for entry in boundary_entries:
            for name in (
                *_strings(entry.get("writes")),
                *_strings(entry.get("reads")),
            ):
                if name not in touched:
                    touched.append(name)
        slices.append(
            _make_slice(
                "boundary-1",
                "external_boundary",
                "external call / callback boundary",
                contract_name,
                tuple(touched[:12]),
                [(entry, "boundary") for entry in boundary_entries],
                {
                    "entry_points": [
                        {
                            "function": str(entry.get("function") or ""),
                            "signature": str(entry.get("signature") or ""),
                            "reasons": [str(item) for item in _as_list(entry.get("reasons"))],
                            "modifiers": [str(item) for item in _as_list(entry.get("modifiers"))],
                            "external_calls": _as_list(entry.get("external_calls")),
                            "taint": entry.get("taint") or {},
                        }
                        for entry in boundary_entries
                    ],
                },
                root,
                seen_sources,
                max_chars,
            )
        )

    # 3. Mixed/privilege slice: unprotected writers, mixed access and admin
    #    setters that can change accounting state.
    access = target.get("access_control") if isinstance(target.get("access_control"), dict) else {}
    privileged_names: set[str] = set()
    for item in _as_list(access.get("privileged")):
        if isinstance(item, dict):
            for function in _as_list(item.get("functions")):
                if isinstance(function, dict):
                    name = str(function.get("function") or "")
                else:
                    name = str(function)
                if name:
                    privileged_names.add(name)
        elif str(item).strip():
            privileged_names.add(str(item))
    for name in _strings(access.get("setters_missing_sanity_checks")):
        privileged_names.add(name)
    mixed_variables: list[str] = []
    for variable in variables:
        name = str(variable.get("name") or "")
        anomalies = " ".join(str(item) for item in _as_list(variable.get("anomalies"))).lower()
        if "unprotected" in anomalies or "mixed_access" in anomalies:
            mixed_variables.append(name)
    mixed_entries: list[dict[str, Any]] = []
    for entry in entries:
        name = str(entry.get("function") or "")
        reasons = set(str(item) for item in _as_list(entry.get("reasons")))
        if (
            name in privileged_names
            or name in mixed_variables
            or entry.get("auth")
            or reasons.intersection({"unprotected_writer", "mixed_access_core_state"})
        ):
            mixed_entries.append(entry)
    for variable in variables:
        name = str(variable.get("name") or "")
        if name in mixed_variables:
            for item in (
                _as_list(variable.get("writers")) + _as_list(variable.get("readers"))
            ):
                if isinstance(item, dict):
                    mixed_entries.append(item)
    if mixed_entries and len(slices) < max_slices:
        unique: dict[str, dict[str, Any]] = {}
        for entry in mixed_entries:
            name = str(entry.get("function") or "")
            if name:
                unique.setdefault(name, by_function.get(name, entry))
        slices.append(
            _make_slice(
                "privilege-1",
                "mixed_privilege",
                "mixed access / privileged accounting surface",
                contract_name,
                tuple(mixed_variables),
                [(entry, "privilege") for entry in unique.values()],
                {
                    "access_control": access,
                    "privileged_functions": sorted(privileged_names),
                    "mixed_variables": mixed_variables,
                },
                root,
                seen_sources,
                max_chars,
            )
        )

    # 4. Fallback entry overview so every target yields at least one slice.
    if len(slices) < max_slices:
        remaining = [entry for entry in entries if str(entry.get("function") or "")]
        if remaining:
            slices.append(
                _make_slice(
                    "entry-1",
                    "entry_overview",
                    "entry point overview",
                    contract_name,
                    (),
                    [(entry, "entry") for entry in remaining[:6]],
                    {
                        "entry_points": [
                            {
                                "function": str(entry.get("function") or ""),
                                "signature": str(entry.get("signature") or ""),
                                "reasons": [str(item) for item in _as_list(entry.get("reasons"))],
                                "writes": [str(item) for item in _as_list(entry.get("writes"))],
                                "reads": [str(item) for item in _as_list(entry.get("reads"))],
                            }
                            for entry in remaining[:6]
                        ],
                    },
                    root,
                    seen_sources,
                    max_chars,
                )
            )
    return slices[:max_slices]


# ---------------------------------------------------------------------------
# Hypothesis validation
# ---------------------------------------------------------------------------


def _parse_json_response(raw: str) -> Any:
    text = (raw or "").strip()
    fenced = re.search(r"```(?:json)?\s*(.*?)```", text, re.DOTALL | re.IGNORECASE)
    if fenced:
        text = fenced.group(1).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    for opening, closing in (("{", "}"), ("[", "]")):
        start = text.find(opening)
        end = text.rfind(closing)
        if start != -1 and end > start:
            try:
                return json.loads(text[start : end + 1])
            except json.JSONDecodeError:
                continue
    return None


def _oracle_is_measurable(oracle: str) -> bool:
    lowered = oracle.lower()
    return any(metric in lowered for metric in ORACLE_METRICS) and any(
        comparator in lowered for comparator in ORACLE_COMPARATORS
    )


def _requires_malicious_owner(hypothesis: dict[str, Any]) -> bool:
    attack_class = str(hypothesis.get("attack_class") or "")
    if attack_class == "access_escalation":
        return False
    text = " ".join(
        [
            str(hypothesis.get("title") or ""),
            *[str(item) for item in _as_list(hypothesis.get("preconditions"))],
            *[str(item) for item in _as_list(hypothesis.get("exploit_steps"))],
        ]
    )
    return any(pattern.search(text) for pattern in OWNER_ONLY_PATTERNS)


def _safe_id(value: str, prefix: str = "hyp") -> str:
    safe = re.sub(r"[^A-Za-z0-9_]", "_", value or "")
    safe = re.sub(r"_+", "_", safe).strip("_")
    if not safe:
        safe = prefix
    if safe[0].isdigit():
        safe = f"{prefix}_{safe}"
    return safe[:80]


def validate_hypotheses(
    raw: Any,
    slices: list[SurfaceSlice],
    surface: dict[str, Any] | None,
    max_per_slice: int = 2,
) -> dict[str, Any]:
    """Strictly validate an LLM JSON response against the surface report."""
    report = _normalize_surface(surface)
    contracts = {
        str(item.get("name") or ""): item
        for item in report.get("contracts", [])
        if isinstance(item, dict)
    }
    by_slice = {item.id: item for item in slices}
    items: list[Any]
    if isinstance(raw, dict):
        items = raw.get("hypotheses") if isinstance(raw.get("hypotheses"), list) else []
    elif isinstance(raw, list):
        items = raw
    else:
        items = []
    accepted: list[HypothesisSpec] = []
    rejected: list[dict[str, Any]] = []
    per_slice: dict[str, int] = {}
    used_ids: set[str] = set()
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            rejected.append({"index": index, "reason": "hypothesis is not an object"})
            continue
        slice_id = str(item.get("slice_id") or "")
        if slice_id not in by_slice:
            rejected.append({"index": index, "reason": f"unknown slice_id: {slice_id or '-'}"})
            continue
        if per_slice.get(slice_id, 0) >= max_per_slice:
            rejected.append(
                {"index": index, "reason": f"too many hypotheses for slice {slice_id}"}
            )
            continue
        title = str(item.get("title") or "").strip()
        severity = str(item.get("severity_estimate") or "").lower().strip()
        contract = str(item.get("contract") or "").strip()
        attack_class = str(item.get("attack_class") or "").strip().lower()
        oracle = str(item.get("expected_oracle") or "").strip()
        functions = _strings(item.get("functions"))
        preconditions = _strings(item.get("preconditions"))
        exploit_steps = _strings(item.get("exploit_steps"))
        barrier = str(item.get("barrier") or "").strip()
        bypass_attempt = str(item.get("bypass_attempt") or "").strip()
        escalation_check = str(item.get("escalation_check") or "").strip()
        status = str(item.get("status") or "unverified_lead").strip().lower()
        if status not in HYPOTHESIS_STATUSES:
            status = "unverified_lead"
        poc_path = str(item.get("poc_path") or "").strip()
        report_path = str(item.get("report_path") or "").strip()
        reason = ""
        if not title:
            reason = "missing title"
        elif severity not in ALLOWED_SEVERITIES:
            reason = f"invalid severity_estimate: {severity or '-'}"
        elif attack_class not in ALLOWED_ATTACK_CLASSES:
            reason = f"invalid attack_class: {attack_class or '-'}"
        elif contract not in contracts:
            reason = f"unknown contract: {contract or '-'}"
        elif not functions:
            reason = "missing functions"
        elif not oracle:
            reason = "missing expected_oracle"
        elif not _oracle_is_measurable(oracle):
            reason = "expected_oracle has no measurable balance/state predicate"
        elif _requires_malicious_owner(item):
            reason = "hypothesis requires a malicious owner/multisig"
        if reason:
            rejected.append({"index": index, "reason": reason, "hypothesis": item})
            continue
        known_functions = set(_entry_functions(contracts[contract]))
        unknown = [name for name in functions if name not in known_functions]
        if unknown:
            rejected.append(
                {
                    "index": index,
                    "reason": f"functions not present in surface: {', '.join(unknown)}",
                    "hypothesis": item,
                }
            )
            continue
        hypothesis_id = _safe_id(str(item.get("id") or f"{slice_id}-{index + 1}"))
        base_id = hypothesis_id
        suffix = 2
        while hypothesis_id in used_ids:
            hypothesis_id = f"{base_id}_{suffix}"
            suffix += 1
        used_ids.add(hypothesis_id)
        per_slice[slice_id] = per_slice.get(slice_id, 0) + 1
        accepted.append(
            HypothesisSpec(
                id=hypothesis_id,
                slice_id=slice_id,
                title=title,
                severity_estimate=severity,
                contract=contract,
                functions=functions,
                attack_class=attack_class,
                preconditions=preconditions,
                exploit_steps=exploit_steps,
                expected_oracle=oracle,
                raw=item,
                barrier=barrier,
                bypass_attempt=bypass_attempt,
                escalation_check=escalation_check,
                status=status,
                poc_path=poc_path,
                report_path=report_path,
            )
        )
    return {"hypotheses": accepted, "rejected": rejected}


# ---------------------------------------------------------------------------
# PoC synthesis and anti-fake filter
# ---------------------------------------------------------------------------


def _extract_solidity_body(raw: str) -> str:
    text = (raw or "").strip()
    fenced = re.search(r"```(?:solidity)?\s*(.*?)```", text, re.DOTALL | re.IGNORECASE)
    if fenced:
        text = fenced.group(1).strip()
    return text.strip()


def _fill_template(template: str, body: str) -> str:
    if MARKER not in template:
        raise RuntimeError(f"template does not contain {MARKER}")
    if MARKER in body or "TODO" in body:
        raise RuntimeError("AI returned a placeholder/TODO")
    if re.search(r"\bpragma\s+solidity\b", body) or re.search(
        r"\bcontract\s+CenturionHypothesis", body
    ):
        raise RuntimeError("AI attempted to modify the immutable shell")
    if not body.strip():
        raise RuntimeError("AI returned an empty PoC body")
    indented = "\n".join(
        "        " + line if line.strip() else "" for line in body.splitlines()
    )
    return template.replace(MARKER, indented)


def _code_body(source: str, function_name: str) -> str:
    match = re.search(
        rf"function\s+{re.escape(function_name)}\s*\([^)]*\)[^{{]*\{{",
        source,
    )
    if match is None:
        return ""
    masked = _mask_non_code(source)
    start = match.end() - 1
    depth = 0
    for index in range(start, len(masked)):
        if masked[index] == "{":
            depth += 1
        elif masked[index] == "}":
            depth -= 1
            if depth == 0:
                return source[start + 1 : index]
    return source[start + 1 :]


def anti_fake_violations(source: str, hypothesis: HypothesisSpec) -> list[str]:
    """Reject PoCs that fake success instead of exercising the target."""
    body = _code_body(source, "test_centurion_hypothesis")
    masked = _mask_non_code(body)
    violations: list[str] = []
    if not re.sub(r"[\s;{}]", "", masked):
        violations.append("empty test body")
    if re.search(r"assertTrue\s*\(\s*(?:true|1|0x1)\s*\)", masked):
        violations.append("assertTrue(true) is not an oracle")
    if re.search(r"\bvm\.store\b", masked):
        violations.append("vm.store tampers with target storage")
    if re.search(r"\bvm\.mockCall\b", masked):
        violations.append("vm.mockCall fakes target behaviour")
    if re.search(r"\bvm\.skip\b", masked):
        violations.append("vm.skip hides the test")
    if hypothesis.attack_class != "access_escalation":
        for match in re.finditer(
            r"\bvm\.(?:startPrank|prank)\s*\(\s*([^)]+)\)", masked
        ):
            argument = match.group(1).lower()
            if re.search(
                r"(?:owner|admin|administrator|governance|timelock|multisig|guardian)",
                argument,
            ):
                violations.append(
                    "privileged vm.prank without an access_escalation hypothesis"
                )
                break
    assertions = re.findall(
        r"assert(?:Gt|Ge|Lt|Le|Eq)\s*\((.*?)\)\s*;", masked, re.DOTALL
    )
    if not assertions:
        violations.append("missing explicit assertGt/assertLt/assertEq oracle")
    else:
        lowered = " ".join(assertions).lower()
        if not any(metric in lowered for metric in ORACLE_METRICS):
            violations.append("oracle does not reference target balance/state")
        if all(
            re.search(r"(\b0x[0-9a-fA-F]+\b|\b\d+\b)\s*,\s*(\b0x[0-9a-fA-F]+\b|\b\d+\b)", item)
            for item in assertions
        ):
            violations.append("oracle compares only constants")
    return violations


def build_hypothesis_shell(
    project_root: str | Path,
    surface: dict[str, Any] | None,
    hypothesis: HypothesisSpec,
    fixture: FixtureMatch | None = None,
    force_super_setup: bool = False,
) -> dict[str, Any]:
    """Build the immutable Foundry shell around the LLM-written body."""
    root = Path(project_root).resolve()
    report = _normalize_surface(surface)
    target = _select_contract(report, hypothesis.contract)
    if target is None:
        return {"supported": False, "reason": "contract not found in surface"}
    contract_name = str(target.get("name") or "")
    target_file = str(target.get("file") or "")
    test_dir = root / "test" / "centurion"
    pragma = _target_pragma(root, target_file, "^0.8.20")
    base_source = ""
    if fixture is not None:
        shell = render_shell(fixture, test_dir, fallback_pragma=pragma)
        pragma = shell.pragma
        base = shell.base_contract
        target_ref = shell.target_variable
        setup = shell.set_up_override
        imports = [f'import {{{base}}} from "{shell.import_path}";']
        mode = "harvested"
    else:
        constructor = _constructor_call(root, target)
        if constructor is None:
            return {
                "supported": False,
                "reason": "standalone target constructor is unsupported",
            }
        import_path = _relative_import(root, target_file, test_dir)
        target_ref = "target"
        if force_super_setup:
            base = "CenturionAgentBase"
            base_source = (
                "contract CenturionAgentBase is Test {\n"
                "    function setUp() public virtual {}\n"
                "}\n\n"
            )
            setup = (
                f"    {contract_name} internal target;\n\n"
                "    function setUp() public override {\n"
                "        super.setUp();\n"
                f"        target = {constructor};\n"
                "    }\n"
            )
        else:
            base = "Test"
            setup = (
                f"    {contract_name} internal target;\n\n"
                "    function setUp() public {\n"
                f"        target = {constructor};\n"
                "    }\n"
            )
        imports = [f'import {{{contract_name}}} from "{import_path}";']
        mode = "standalone"
    contract_identifier = f"CenturionHypothesis_{_safe_id(hypothesis.id)}"
    template = f"""// SPDX-License-Identifier: MIT
pragma solidity {pragma};

import {{Test}} from "forge-std/Test.sol";
{chr(10).join(imports)}

{base_source}/// @notice Centurion Stage 16.2 hypothesis: {hypothesis.title}
contract {contract_identifier} is {base} {{
    address internal constant CENTURION_ATTACKER = address(0xBEEF);
    address internal constant CENTURION_VICTIM = address(0xCAFE);
    uint256 internal centurionProfit;

{setup}
    function test_centurion_hypothesis() public {{
        vm.deal(CENTURION_ATTACKER, 100 ether);
        vm.deal(CENTURION_VICTIM, 100 ether);
        {MARKER}
    }}
}}
"""
    return {
        "supported": True,
        "template": template,
        "contract_name": contract_identifier,
        "target_ref": target_ref,
        "pragma": pragma,
        "mode": mode,
        "target": target,
        "fixture": fixture,
    }


def _hypothesis_prompt(
    slices: list[SurfaceSlice],
    classification: dict[str, Any] | None,
    knowledge: list[dict[str, Any]] | None,
    max_per_slice: int,
) -> str:
    cards = json.dumps((knowledge or [])[:4], ensure_ascii=False)[:8000]
    archetype = ""
    if classification:
        archetype = (
            f"{classification.get('primary_name') or classification.get('primary') or ''} "
            f"(confidence {classification.get('confidence', 'unknown')})"
        )
    slice_text = "\n\n".join(
        f"SLICE {item.id} ({item.kind}, {len(item.render())} chars):\n{item.render()}"
        for item in slices
    )
    return f"""You are Centurion, a smart-contract audit hypothesis engine.

Analyse only the supplied attack-surface slices. Return JSON only, no prose,
no markdown fences. The schema is:

{{
  "hypotheses": [
    {{
      "id": "short-stable-id",
      "slice_id": "state-1",
      "title": "one-sentence bug statement",
      "severity_estimate": "critical|high|medium",
      "contract": "ExactContractName",
      "functions": ["functionName"],
      "attack_class": "accounting_desync|read_only_reentrancy|rounding_drain|callback_bypass|flashloan_manipulation|access_escalation|oracle_manipulation|liquidation_bypass|signature_replay|unchecked_callback",
      "preconditions": ["concrete precondition"],
      "exploit_steps": ["step 1", "step 2", "step 3"],
      "expected_oracle": "a measurable predicate over attacker balance, victim loss, totalSupply/totalAssets/debt, or target state",
      "barrier": "file:line and the exact require/condition that protects the path",
      "bypass_attempt": "what you tried to bypass the barrier, and why it held or failed",
      "escalation_check": "how you tried to amplify impact before lowering the finding"
    }}
  ]
}}

Rules:
- At most {max_per_slice} hypotheses per slice and only for the listed slices.
- Use only functions and contracts that occur in the slices.
- Do not propose bugs that require a malicious/compromised owner, multisig or
  admin, unless attack_class is access_escalation.
- expected_oracle must contain a concrete metric (balance, totalAssets,
  totalSupply, debt, shares, collateral, profit, owner) and a comparator
  (increase, decrease, >, <, >=, <=). "Could be unsafe" is invalid.
- barrier, bypass_attempt and escalation_check are mandatory and must be
  concrete. barrier must contain a `file:line`; bypass_attempt and
  escalation_check must describe an actual attempt, not "not checked".
- Prefer multi-step accounting desynchronisation, callback/reentrancy and
  share/reward/debt mismatches that a single call cannot expose.
- If `CHAIN_CANDIDATES.md` exists, treat its `A -> B` links as review leads:
  check whether the first primitive can be looped and whether the sink drains
  `idleLiquidity`, debt, shares or health. Do not report a chain without a
  green `verify-poc`.

ARCHETYPE: {archetype}

RELEVANT KB CARDS:
{cards}

{slice_text}
"""


def _poc_prompt(
    shell: dict[str, Any],
    hypothesis: HypothesisSpec,
    slice_payload: dict[str, Any] | None,
    previous_body: str = "",
    error: str = "",
) -> str:
    previous = ""
    if previous_body:
        previous = (
            "\nPREVIOUS BODY (rejected by forge):\n```solidity\n"
            + previous_body.strip()
            + "\n```\n"
        )
    failure = ""
    if error:
        failure = "\nFORGE ERROR:\n```text\n" + error[-6000:].strip() + "\n```\n"
    fixture_note = (
        "The harvested fixture already deployed the target in setUp(). "
        "Use the target variable directly; do not redeploy it."
        if shell["mode"] == "harvested"
        else "The shell already deploys `target` in setUp(). Do not redeploy it."
    )
    return f"""Write only the Solidity statements that replace the marker
`{MARKER}` inside `test_centurion_hypothesis()`. Return no markdown fences,
no imports, no contract or function wrapper.

TARGET VARIABLE: `{shell['target_ref']}`
FIXTURE MODE: {shell['mode']}
{fixture_note}

HYPOTHESIS:
{json.dumps(hypothesis.to_dict(), indent=2, ensure_ascii=False)}

RELEVANT SLICE:
{json.dumps(slice_payload or {}, ensure_ascii=False)[:10000]}

IMMUTABLE FOUNDRY SHELL:
```solidity
{shell['template']}
```

Requirements:
- Exercise `{shell['target_ref']}` through real calls; use vm.deal/vm.prank for
  attacker and victim actors, and vm.warp if the hypothesis needs time.
- Do not use vm.store, vm.mockCall, vm.skip, assertTrue(true), or a privileged
  vm.prank(owner/admin) unless this hypothesis is access_escalation.
- End with an explicit assertGt/assertGe/assertLt/assertLe/assertEq that checks
  attacker profit, victim loss, or target accounting state. The assertion must
  fail on the safe implementation and pass only when the bug is real.
- Keep every identifier declared; this body must compile.
{previous}{failure}
"""


def _report(
    hypothesis: HypothesisSpec,
    shell: dict[str, Any],
    source: str,
    trace: str,
    status: str,
    reason: str,
) -> str:
    return f"""# Centurion Hypothesis — {hypothesis.id}

## Verdict

**{status.upper()}** — {reason}

## Hypothesis

- **Title:** {hypothesis.title}
- **Severity estimate:** {hypothesis.severity_estimate}
- **Attack class:** `{hypothesis.attack_class}`
- **Contract:** `{hypothesis.contract}`
- **Functions:** {", ".join(hypothesis.functions)}
- **Fixtures:** {shell.get('mode', 'unknown')}

### Preconditions

{chr(10).join(f"- {item}" for item in hypothesis.preconditions) or "- none"}

### Exploit steps

{chr(10).join(f"{index + 1}. {item}" for index, item in enumerate(hypothesis.exploit_steps)) or "- none"}

### Expected oracle

{hypothesis.expected_oracle}

### Guard-Bypass discipline

- **Barrier:** {hypothesis.barrier or "not supplied"}
- **Bypass attempt:** {hypothesis.bypass_attempt or "not supplied"}
- **Escalation check:** {hypothesis.escalation_check or "not supplied"}
- **Status:** `{status}`

## Reproduction

```powershell
forge test --match-contract {shell['contract_name']} --match-test test_centurion_hypothesis -j 4 -vvvv
```

## Forge trace (tail)

```text
{trace[-4000:]}
```

## PoC

```solidity
{source}
```
"""


def _write_artifacts(
    out_dir: Path,
    hypothesis: HypothesisSpec,
    shell: dict[str, Any],
    source: str,
    trace: str,
    status: str,
    reason: str,
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "CenturionAttack.t.sol").write_text(source, encoding="utf-8")
    (out_dir / "EXPORTED_REPORT.md").write_text(
        _report(hypothesis, shell, source, trace, status, reason),
        encoding="utf-8",
    )


def _forge_status(result: dict[str, Any]) -> tuple[str, str]:
    status = str(result.get("status") or "unknown")
    trace = str(result.get("trace") or "")
    reason = str(result.get("reason") or "")
    if status == "compiler_error":
        return status, str(result.get("compiler_error") or trace[-3000:])
    return status, reason or trace[-3000:]


def run_hypothesis_loop(
    project_root: str | Path,
    surface: dict[str, Any] | None,
    classification: dict[str, Any] | None = None,
    knowledge: list[dict[str, Any]] | None = None,
    *,
    ai_config: AIConfig | None = None,
    ai_transport: Callable[[str], str] | None = None,
    forge_runner: Any | None = None,
    fixtures: Iterable[Any] | None = None,
    max_slices: int = 4,
    max_hypotheses: int = 3,
    max_per_slice: int = 2,
    attempts: int = 3,
    max_chars: int = 12_000,
    out_dir: str | Path | None = None,
    contract: str = "",
) -> dict[str, Any]:
    """Run the full surface -> hypothesis -> PoC -> forge loop."""
    root = Path(project_root).resolve()
    report = _normalize_surface(surface)
    slices = slice_attack_surface(
        report,
        classification,
        knowledge,
        root,
        max_slices=max_slices,
        max_chars=max_chars,
        contract=contract,
    )
    if not slices:
        return {
            "status": "skipped",
            "reason": "no attack-surface slices",
            "slices": [],
            "hypotheses": [],
        }
    if ai_config is not None and ai_config.is_agent:
        from vuln_forge.core.agent_handoff import build_agent_handoff

        handoff = build_agent_handoff(
            root,
            report,
            classification,
            knowledge,
            contract=contract,
            out_dir=out_dir,
        )
        if out_dir:
            destination = Path(out_dir)
            destination.mkdir(parents=True, exist_ok=True)
            (destination / "hypothesis_result.json").write_text(
                json.dumps(handoff, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        return handoff
    if ai_config is None and ai_transport is None:
        return {
            "status": "skipped",
            "reason": "AI provider disabled",
            "slices": [item.to_dict() for item in slices],
            "hypotheses": [],
        }
    if (
        ai_config is not None
        and not ai_config.enabled
        and ai_transport is None
    ):
        return {
            "status": "skipped",
            "reason": f"AI provider '{ai_config.provider}' is not configured",
            "slices": [item.to_dict() for item in slices],
            "hypotheses": [],
        }
    filler = AIFiller(ai_config or AIConfig(provider="mock"), transport=ai_transport)
    prompt = _hypothesis_prompt(slices, classification, knowledge, max_per_slice)
    try:
        raw = filler.chat(prompt)
    except Exception as error:  # noqa: BLE001 - provider failures are audited
        return {
            "status": "error",
            "reason": f"hypothesis generation failed: {error}",
            "slices": [item.to_dict() for item in slices],
            "hypotheses": [],
            "prompt_chars": len(prompt),
        }
    parsed = _parse_json_response(raw)
    validation = validate_hypotheses(parsed, slices, report, max_per_slice=max_per_slice)
    selected = validation["hypotheses"][: max(0, max_hypotheses)]
    if fixtures is None:
        try:
            fixture_list = discover_fixtures(root)
        except Exception:  # noqa: BLE001 - fixture discovery is auxiliary
            fixture_list = []
    else:
        fixture_list = list(fixtures)
    if forge_runner is None:
        forge_runner = ForgeExecutor(root)
    slice_map = {item.id: item for item in slices}
    results: list[dict[str, Any]] = []
    confirmed = 0
    refuted = 0
    rejected = 0
    errors = 0
    target_contract = _select_contract(report, contract)
    target_file = str((target_contract or {}).get("file") or "")
    target_name = str((target_contract or {}).get("name") or "")
    for spec in selected:
        fixture = match_fixture(
            fixture_list,
            spec.contract or target_name,
            target_file,
            purpose="adapter",
        )
        shell = build_hypothesis_shell(root, report, spec, fixture=fixture)
        if not shell.get("supported"):
            errors += 1
            results.append(
                {
                    **spec.to_dict(),
                    "status": "error",
                    "reason": str(shell.get("reason") or "could not build PoC shell"),
                    "attempts": 0,
                }
            )
            continue
        slice_payload = (
            slice_map[spec.slice_id].payload if spec.slice_id in slice_map else None
        )
        try:
            body_raw = filler.chat(
                _poc_prompt(shell, spec, slice_payload)
            )
            body = _extract_solidity_body(body_raw)
            source = _fill_template(shell["template"], body)
        except Exception as error:  # noqa: BLE001 - provider/shell failure
            errors += 1
            results.append(
                {
                    **spec.to_dict(),
                    "status": "error",
                    "reason": f"PoC generation failed: {error}",
                    "attempts": 0,
                }
            )
            continue
        record: dict[str, Any] = {
            **spec.to_dict(),
            "attempts": 0,
            "mode": shell["mode"],
            "contract_name": shell["contract_name"],
        }
        last_status = "error"
        last_reason = ""
        last_trace = ""
        for attempt in range(1, max(1, attempts) + 1):
            record["attempts"] = attempt
            violations = anti_fake_violations(source, spec)
            if violations:
                record.update(
                    status="rejected",
                    reason="anti-fake filter: " + "; ".join(violations),
                    source=source,
                    trace="",
                )
                rejected += 1
                break
            result = forge_runner.run_test_filtered(
                source,
                shell["contract_name"],
                match_contract=shell["contract_name"],
                match_test="test_centurion_hypothesis",
            )
            status, reason = _forge_status(result)
            last_status = status
            last_reason = reason
            last_trace = str(result.get("trace") or "")
            if status == "passed":
                record.update(
                    status="confirmed",
                    reason="forge test passed with a concrete loss/profit oracle",
                    source=source,
                    trace=last_trace,
                )
                confirmed += 1
                _write_artifacts(
                    Path(out_dir) if out_dir else root / "centurion_output",
                    spec,
                    shell,
                    source,
                    last_trace,
                    "confirmed",
                    record["reason"],
                )
                break
            if status == "skipped":
                record.update(
                    status="skipped",
                    reason=reason or "forge unavailable",
                    source=source,
                    trace=last_trace,
                )
                break
            if attempt >= attempts:
                if status == "failed":
                    record.update(
                        status="refuted",
                        reason="oracle did not trigger; protocol resisted the PoC",
                        source=source,
                        trace=last_trace,
                    )
                    refuted += 1
                else:
                    record.update(
                        status="error",
                        reason=reason or "forge did not produce a verdict",
                        source=source,
                        trace=last_trace,
                    )
                    errors += 1
                break
            try:
                repaired_raw = filler.chat(
                    _poc_prompt(
                        shell,
                        spec,
                        slice_payload,
                        previous_body=_code_body(source, "test_centurion_hypothesis"),
                        error=reason,
                    )
                )
                body = _extract_solidity_body(repaired_raw)
                source = _fill_template(shell["template"], body)
            except Exception as error:  # noqa: BLE001 - report the forge failure
                record.update(
                    status="error",
                    reason=f"forge failed and repair failed: {error}",
                    source=source,
                    trace=last_trace,
                )
                errors += 1
                break
        else:
            record.update(
                status="error",
                reason="no verdict after repair attempts",
                source=source,
                trace=last_trace,
            )
            errors += 1
        record.setdefault("status", "error")
        record.setdefault("reason", last_reason)
        record.setdefault("trace", last_trace)
        record.setdefault("source", source)
        results.append(record)
    payload = {
        "status": "complete",
        "provider": (ai_config.provider if ai_config else "mock"),
        "model": (ai_config.model if ai_config else ""),
        "slices": [item.to_dict() for item in slices],
        "prompt_chars": len(prompt),
        "validated": len(validation["hypotheses"]),
        "rejected_hypotheses": validation["rejected"],
        "hypotheses": results,
        "confirmed": confirmed,
        "refuted": refuted,
        "rejected": rejected,
        "errors": errors,
    }
    destination = Path(out_dir) if out_dir else root / "centurion_output"
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "hypothesis_result.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return payload


def build_exploit_chain_candidates(
    surface: dict[str, Any] | None,
    findings: Iterable[dict[str, Any]] | None = None,
    hypotheses: Iterable[Any] | None = None,
    leads: Iterable[dict[str, Any]] | None = None,
) -> tuple[list[ChainCandidate], list[Primitive]]:
    """Stage 22 integration point for the deterministic chain engine."""
    primitives = extract_primitives(surface, findings, hypotheses, leads)
    return build_chain_candidates(surface, findings, hypotheses, leads), primitives


def build_past_lessons_brief(
    project_root: str | Path,
    surface: dict[str, Any] | None,
    classification: dict[str, Any] | None = None,
    *,
    out_dir: str | Path | None = None,
    top_n: int = 8,
) -> dict[str, Any]:
    """Stage 23: write ``PAST_LESSONS.md`` for the current audit scope.

    Protocol-type and in-scope function/variable names are matched against the
    local ``kb/history/lessons.jsonl`` ledger.  A missing or empty ledger is not
    an error: the handoff receives a valid file with ``No matching past lessons
    yet`` so the agent always has a stable filename to read.
    """
    from vuln_forge.core.contest_ledger import (
        collect_scope_signals,
        write_past_lessons_brief,
    )

    root = Path(project_root).resolve()
    report = _normalize_surface(surface)
    protocol_types, code_signals = collect_scope_signals(report, classification)
    destination = (
        Path(out_dir).resolve()
        if out_dir
        else root / "centurion_output" / "agent_handoff"
    )
    return write_past_lessons_brief(
        destination,
        protocol_types,
        code_signals,
        top_n=top_n,
    )
