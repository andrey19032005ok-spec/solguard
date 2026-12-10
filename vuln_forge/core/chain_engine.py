"""Stage 22: exploit-chain assembly and amplification scoring.

The engine turns Low/QA/static/triage leads into structured primitives, links
them through shared storage, and flags rounding/dust primitives that can be
amplified by loops, non-linear multipliers or spot leverage.  It is
deliberately deterministic: no model is required and every chain is a review
candidate, never a confirmed finding.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

EFFECT_TYPES = {
    "rounding_up",
    "state_desync",
    "zero_output",
    "revert_on_zero",
    "stale_accrual",
    "other",
}
AMPLIFIABLE_EFFECTS = {
    "rounding_up",
    "state_desync",
    "zero_output",
    "stale_accrual",
}
SINK_FUNCTIONS = {
    "withdraw",
    "redeem",
    "borrow",
    "liquidate",
    "seize",
    "seizecollateral",
    "writeoff",
    "writeoffdebt",
    "claim",
    "claimfeeshares",
    "syncaccount",
    "repay",
    "deposit",
    "mint",
}
SINK_WEIGHT = {
    "liquidate": 4,
    "seizecollateral": 4,
    "seize": 4,
    "withdraw": 3,
    "redeem": 3,
    "borrow": 2,
    "repay": 1,
    "claim": 1,
    "claimfeeshares": 1,
    "syncaccount": 1,
    "writeoff": 2,
    "writeoffdebt": 2,
    "deposit": 1,
    "mint": 1,
}
LOOPABLE_FUNCTIONS = {
    "withdraw",
    "redeem",
    "borrow",
    "repay",
    "liquidate",
    "seize",
    "seizecollateral",
    "claim",
    "claimfeeshares",
    "syncaccount",
    "syncinterestrate",
    "accrueinterest",
    "updatestate",
    "deposit",
    "mint",
}
COOLDOWN_TOKENS = (
    "cooldown",
    "lock",
    "once",
    "deadline",
    "notbefore",
    "nonreentrant",
    "whennotpaused",
    "onlyonce",
)
MULTIPLIER_TOKENS = (
    "index",
    "exchange",
    "rate",
    "totalassets",
    "totalsupply",
    "price",
    "share",
    "debt",
    "borrow",
    "collateral",
    "health",
    "fee",
    "reward",
    "liquidity",
    "reserve",
    "balance",
)
SPOT_TOKENS = (
    "balanceof",
    "reserve",
    "spot",
    "liquidity",
    "getreserves",
    "slot0",
    "price",
)
AUTH_TOKENS = (
    "onlyowner",
    "onlyrole",
    "onlyadmin",
    "onlygov",
    "onlyoperator",
    "onlymanager",
    "onlyguardian",
    "requiresauth",
    "auth",
)
HELPER_TOKENS = ("accrue", "update", "sync", "refresh", "poke")


def _report(surface: dict[str, Any] | None) -> dict[str, Any]:
    if not surface:
        return {}
    report = surface.get("report") if isinstance(surface.get("report"), dict) else surface
    return report if isinstance(report, dict) else {}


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


def _normalized(value: str) -> str:
    return value.lower().replace("_", "").replace("-", "")


def _effect_type(name: str, description: str = "") -> str:
    lowered = f"{name} {description}".lower()
    normalized = _normalized(name)
    if any(token in normalized for token in ("sync", "switch", "ratemode", "updatestate")):
        return "state_desync"
    if any(token in lowered for token in ("accrue", "interest", "borrowindex")):
        return "stale_accrual"
    if any(
        token in lowered
        for token in (
            "round",
            "fee",
            "share",
            "convert",
            "muldiv",
            "toassets",
            "toshares",
            "liquidat",
            "seize",
            "withdraw",
            "redeem",
            "deposit",
            "mint",
        )
    ):
        return "rounding_up"
    if any(token in lowered for token in ("preview", "zero", "empty")):
        return "zero_output"
    return "other"


def _access_level(entry: dict[str, Any]) -> str:
    modifiers = [_normalized(str(item)) for item in _as_list(entry.get("modifiers"))]
    if any(any(token in modifier for token in AUTH_TOKENS) for modifier in modifiers):
        return "privileged"
    access = entry.get("access_control") or {}
    if entry.get("auth") or access.get("auth"):
        return "privileged"
    return "permissionless"


def _has_multiplier(values: Iterable[str]) -> bool:
    text = " ".join(_normalized(value) for value in values)
    return any(token in text for token in MULTIPLIER_TOKENS)


def _has_spot(values: Iterable[str]) -> bool:
    text = " ".join(_normalized(value) for value in values)
    return any(token in text for token in SPOT_TOKENS)


@dataclass
class Primitive:
    id: str
    kind: str
    contract: str
    function: str
    signature: str = ""
    file: str = ""
    line: int = 0
    severity: str = "low"
    attack_class: str = ""
    title: str = ""
    description: str = ""
    mutated_vars: tuple[str, ...] = ()
    read_vars: tuple[str, ...] = ()
    access_level: str = "permissionless"
    effect_type: str = "other"
    repeatable: bool = False
    multiplier: bool = False
    spot_leverage: bool = False
    amplifiable: bool = False
    amplifiers: tuple[str, ...] = ()
    source: str = ""
    preconditions: tuple[str, ...] = ()
    exploit_steps: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "contract": self.contract,
            "function": self.function,
            "signature": self.signature,
            "file": self.file,
            "line": self.line,
            "severity": self.severity,
            "attack_class": self.attack_class,
            "title": self.title,
            "description": self.description,
            "mutated_vars": list(self.mutated_vars),
            "read_vars": list(self.read_vars),
            "access_level": self.access_level,
            "effect_type": self.effect_type,
            "repeatable": self.repeatable,
            "multiplier": self.multiplier,
            "spot_leverage": self.spot_leverage,
            "amplifiable": self.amplifiable,
            "amplifiers": list(self.amplifiers),
            "source": self.source,
            "preconditions": list(self.preconditions),
            "exploit_steps": list(self.exploit_steps),
        }


@dataclass
class ChainCandidate:
    id: str
    title: str
    primitive_ids: tuple[str, ...]
    path: tuple[str, ...]
    contracts: tuple[str, ...]
    overlap_vars: tuple[str, ...]
    effect_types: tuple[str, ...]
    access_levels: tuple[str, ...]
    amplifiers: tuple[str, ...]
    score: int
    severity_guess: str
    questions: tuple[str, ...] = ()
    evidence: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "primitive_ids": list(self.primitive_ids),
            "path": list(self.path),
            "contracts": list(self.contracts),
            "overlap_vars": list(self.overlap_vars),
            "effect_types": list(self.effect_types),
            "access_levels": list(self.access_levels),
            "amplifiers": list(self.amplifiers),
            "score": self.score,
            "severity_guess": self.severity_guess,
            "questions": list(self.questions),
            "evidence": list(self.evidence),
        }


def _amplifiers(
    function: str,
    effect_type: str,
    mutated_vars: tuple[str, ...],
    read_vars: tuple[str, ...],
    modifiers: tuple[str, ...],
    external_methods: tuple[str, ...],
    *,
    access_level: str,
) -> tuple[bool, tuple[str, ...]]:
    normalized = _normalized(function)
    modifier_text = " ".join(_normalized(item) for item in modifiers)
    values = (function, *mutated_vars, *read_vars, *external_methods)
    amplifiers: list[str] = []
    if (
        normalized in LOOPABLE_FUNCTIONS
        or effect_type in {"state_desync", "stale_accrual"}
    ) and not any(token in modifier_text for token in COOLDOWN_TOKENS):
        amplifiers.append("loopability")
    if _has_multiplier(values):
        amplifiers.append("non_linear_multiplier")
    if _has_spot(values) or any(
        _normalized(method) in {"balanceof", "getreserves", "slot0"}
        for method in external_methods
    ):
        amplifiers.append("spot_leverage")
    if access_level == "permissionless" and amplifiers:
        amplifiers.append("permissionless_entry")
    amplifiable = bool(
        effect_type in AMPLIFIABLE_EFFECTS and amplifiers
    )
    return amplifiable, tuple(dict.fromkeys(amplifiers))


def extract_primitives(
    surface: dict[str, Any] | None,
    findings: Iterable[dict[str, Any]] | None = None,
    hypotheses: Iterable[Any] | None = None,
    leads: Iterable[dict[str, Any]] | None = None,
) -> list[Primitive]:
    """Turn surface entries, static leads and hypotheses into primitives."""
    report = _report(surface)
    primitives: list[Primitive] = []
    index = 0
    for contract in report.get("contracts", []) or []:
        if not isinstance(contract, dict):
            continue
        contract_name = str(contract.get("name") or "")
        file_name = str(contract.get("file") or "")
        by_function = {
            str(entry.get("function") or ""): entry
            for entry in contract.get("entry_points", []) or []
            if isinstance(entry, dict)
        }
        for entry in contract.get("entry_points", []) or []:
            if not isinstance(entry, dict):
                continue
            function = str(entry.get("function") or "")
            if not function:
                continue
            mutated = _strings(entry.get("writes"))
            read = _strings(entry.get("reads"))
            if not mutated and "state_writer" not in set(entry.get("reasons") or []):
                continue
            effect = _effect_type(function, str(entry.get("reasons") or ""))
            access = _access_level(entry)
            external_methods = _strings(
                [
                    call.get("method")
                    for call in entry.get("external_calls") or []
                    if isinstance(call, dict)
                ]
            )
            amplifiable, amplifiers = _amplifiers(
                function,
                effect,
                mutated,
                read,
                _strings(entry.get("modifiers")),
                external_methods,
                access_level=access,
            )
            index += 1
            primitives.append(
                Primitive(
                    id=f"prim-{index:03d}",
                    kind="surface",
                    contract=contract_name,
                    function=function,
                    signature=str(entry.get("signature") or ""),
                    file=file_name,
                    line=int(entry.get("line") or 0),
                    severity="info",
                    attack_class="",
                    title=f"{contract_name}.{function}",
                    description=f"{effect} entry point",
                    mutated_vars=mutated,
                    read_vars=read,
                    access_level=access,
                    effect_type=effect,
                    repeatable=(
                        _normalized(function) in LOOPABLE_FUNCTIONS
                        or effect in {"state_desync", "stale_accrual"}
                    ),
                    multiplier=_has_multiplier((function, *mutated, *read)),
                    spot_leverage=_has_spot((function, *mutated, *read)),
                    amplifiable=amplifiable,
                    amplifiers=amplifiers,
                    source="surface",
                )
            )
        for variable in contract.get("state_variables", []) or []:
            if not isinstance(variable, dict):
                continue
            var_name = str(variable.get("name") or "")
            for note in [
                *(variable.get("anomalies") or []),
                *(variable.get("informational") or []),
            ]:
                if not isinstance(note, dict):
                    continue
                if str(note.get("kind") or "") != "coupled_state_anomaly":
                    continue
                functions = _strings(note.get("functions"))
                function = functions[0] if functions else var_name
                index += 1
                primitives.append(
                    Primitive(
                        id=f"prim-{index:03d}",
                        kind="coupled_state_anomaly",
                        contract=contract_name,
                        function=function,
                        signature=f"{function}()",
                        file=file_name,
                        line=int(variable.get("line") or 0),
                        severity="medium",
                        attack_class="state_desync",
                        title=f"coupled_state_anomaly: {contract_name}.{var_name}",
                        description=str(note.get("detail") or ""),
                        mutated_vars=(var_name,),
                        read_vars=(var_name,),
                        access_level="permissionless",
                        effect_type="state_desync",
                        repeatable=True,
                        multiplier=_has_multiplier((var_name,)),
                        spot_leverage=_has_spot((var_name,)),
                        amplifiable=True,
                        amplifiers=("loopability", "coupled_state_asymmetry"),
                        source="surface-info",
                    )
                )
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        title = str(finding.get("title") or finding.get("description") or "")
        function = str(finding.get("function") or finding.get("rule_id") or "finding")
        effect = _effect_type(function, title)
        mutated = _strings(finding.get("writes") or finding.get("mutated_vars"))
        read = _strings(finding.get("reads") or finding.get("read_vars"))
        index += 1
        primitives.append(
            Primitive(
                id=f"prim-{index:03d}",
                kind="static",
                contract=str(finding.get("contract") or ""),
                function=function,
                file=str(finding.get("file") or ""),
                line=int(finding.get("line") or 0),
                severity=str(finding.get("severity") or "low").lower(),
                attack_class=str(finding.get("attack_class") or ""),
                title=title or f"static lead {function}",
                description=str(finding.get("description") or ""),
                mutated_vars=mutated,
                read_vars=read,
                access_level="permissionless",
                effect_type=effect,
                repeatable=effect in {"state_desync", "stale_accrual"},
                multiplier=_has_multiplier((function, *mutated, *read)),
                spot_leverage=_has_spot((function, *mutated, *read)),
                amplifiable=effect in AMPLIFIABLE_EFFECTS,
                amplifiers=("static_triage",) if effect in AMPLIFIABLE_EFFECTS else (),
                source="static",
            )
        )
    for hypothesis in hypotheses or []:
        if hasattr(hypothesis, "to_dict"):
            payload = hypothesis.to_dict()
        elif isinstance(hypothesis, dict):
            payload = hypothesis
        else:
            continue
        function = (_strings(payload.get("functions")) or ("hypothesis",))[0]
        attack_class = str(payload.get("attack_class") or "")
        effect = {
            "rounding_drain": "rounding_up",
            "accounting_desync": "state_desync",
            "liquidation_bypass": "rounding_up",
            "oracle_manipulation": "zero_output",
            "flashloan_manipulation": "zero_output",
        }.get(attack_class, "other")
        index += 1
        primitives.append(
            Primitive(
                id=f"prim-{index:03d}",
                kind="hypothesis",
                contract=str(payload.get("contract") or ""),
                function=function,
                severity=str(payload.get("severity_estimate") or "medium").lower(),
                attack_class=attack_class,
                title=str(payload.get("title") or f"hypothesis {function}"),
                description=str(payload.get("expected_oracle") or ""),
                access_level="permissionless",
                effect_type=effect,
                preconditions=_strings(payload.get("preconditions")),
                exploit_steps=_strings(payload.get("exploit_steps")),
                repeatable=effect in {"state_desync", "stale_accrual"},
                multiplier=_has_multiplier((function,)),
                spot_leverage=_has_spot((function,)),
                amplifiable=effect in AMPLIFIABLE_EFFECTS,
                amplifiers=("hypothesis",) if effect in AMPLIFIABLE_EFFECTS else (),
                source="hypothesis",
            )
        )
    for lead in leads or []:
        if not isinstance(lead, dict):
            continue
        title = str(lead.get("title") or lead.get("reason") or "")
        function = str(lead.get("function") or title.split(":")[-1].strip() or "lead")
        effect = _effect_type(function, title)
        index += 1
        primitives.append(
            Primitive(
                id=f"prim-{index:03d}",
                kind="triage",
                contract=str(lead.get("contract") or ""),
                function=function,
                file=str(lead.get("file") or ""),
                line=int(lead.get("line") or 0),
                severity=str(lead.get("severity") or "low").lower(),
                title=title or f"triage lead {function}",
                description=str(lead.get("reason") or ""),
                effect_type=effect,
                repeatable=effect in {"state_desync", "stale_accrual"},
                multiplier=_has_multiplier((function,)),
                spot_leverage=_has_spot((function,)),
                amplifiable=effect in AMPLIFIABLE_EFFECTS,
                amplifiers=("triage",) if effect in AMPLIFIABLE_EFFECTS else (),
                source="triage",
            )
        )
    return primitives


def _sink_entries(surface: dict[str, Any] | None) -> list[dict[str, Any]]:
    report = _report(surface)
    sinks: list[dict[str, Any]] = []
    for contract in report.get("contracts", []) or []:
        if not isinstance(contract, dict):
            continue
        for entry in contract.get("entry_points", []) or []:
            if not isinstance(entry, dict):
                continue
            function = _normalized(str(entry.get("function") or ""))
            if function in SINK_FUNCTIONS:
                sinks.append(entry)
    return sinks


def _sink_weight(function: str) -> int:
    return SINK_WEIGHT.get(_normalized(function), 0)


def build_chain_candidates(
    surface: dict[str, Any] | None,
    findings: Iterable[dict[str, Any]] | None = None,
    hypotheses: Iterable[Any] | None = None,
    leads: Iterable[dict[str, Any]] | None = None,
    *,
    max_candidates: int = 12,
) -> list[ChainCandidate]:
    """Link primitives to sink functions through shared storage."""
    primitives = extract_primitives(surface, findings, hypotheses, leads)
    entries = _sink_entries(surface)
    if not primitives or not entries:
        return []
    by_function = {
        _normalized(str(entry.get("function") or "")): entry for entry in entries
    }
    candidates: dict[tuple[str, ...], ChainCandidate] = {}
    for primitive in primitives:
        if not primitive.amplifiable:
            continue
        p_mut = set(primitive.mutated_vars)
        p_read = set(primitive.read_vars)
        for entry in entries:
            s_function = str(entry.get("function") or "")
            s_mut = set(_strings(entry.get("writes")))
            s_read = set(_strings(entry.get("reads")))
            overlap = p_mut & (s_mut | s_read)
            if not overlap and _normalized(primitive.function) != _normalized(s_function):
                continue
            if _normalized(primitive.function) == _normalized(s_function) and not (
                p_mut & p_read or p_mut & (s_mut | s_read)
            ):
                continue
            path = [primitive.function, s_function]
            ids = [primitive.id]
            effects = [primitive.effect_type]
            contracts = [primitive.contract]
            amps = list(primitive.amplifiers)
            score = 3 + 2 * len(primitive.amplifiers) + _sink_weight(s_function)
            if primitive.access_level == "permissionless":
                score += 1
            if primitive.repeatable and (p_mut & p_read or p_mut & s_mut):
                path = [primitive.function, primitive.function, s_function]
                amps.append("ping_pong")
                score += 2
            self_loop = tuple(path)
            if self_loop not in candidates:
                candidates[self_loop] = ChainCandidate(
                    id=f"chain-{len(candidates) + 1:03d}",
                    title=f"{primitive.function} -> {' -> '.join(path[1:])}",
                    primitive_ids=tuple(ids),
                    path=tuple(path),
                    contracts=tuple(dict.fromkeys(contracts)),
                    overlap_vars=tuple(sorted(overlap or p_mut)),
                    effect_types=tuple(dict.fromkeys(effects)),
                    access_levels=(primitive.access_level,),
                    amplifiers=tuple(dict.fromkeys(amps)),
                    score=score,
                    severity_guess="high" if score >= 9 else "medium" if score >= 6 else "low",
                    questions=_chain_questions(primitive, s_function, overlap or p_mut),
                    evidence=(primitive.description, f"sink {s_function}"),
                )
        # Low + Low: A writes X, B reads X and writes Y, sink S reads/writes Y.
        for other in primitives:
            if other.id == primitive.id or not other.mutated_vars:
                continue
            if not (p_mut & set(other.read_vars)):
                continue
            if other.effect_type not in {"state_desync", "rounding_up", "stale_accrual"}:
                continue
            for entry in entries:
                s_function = str(entry.get("function") or "")
                s_vars = set(_strings(entry.get("writes"))) | set(_strings(entry.get("reads")))
                if not (set(other.mutated_vars) & s_vars):
                    continue
                path = (primitive.function, other.function, s_function)
                if path in candidates:
                    continue
                score = (
                    4
                    + 2 * len(primitive.amplifiers)
                    + _sink_weight(s_function)
                    + (1 if primitive.access_level == "permissionless" else 0)
                )
                candidates[path] = ChainCandidate(
                    id=f"chain-{len(candidates) + 1:03d}",
                    title=" -> ".join(path),
                    primitive_ids=(primitive.id, other.id),
                    path=path,
                    contracts=tuple(
                        dict.fromkeys(
                            [primitive.contract, other.contract]
                        )
                    ),
                    overlap_vars=tuple(sorted(p_mut & set(other.read_vars))),
                    effect_types=(primitive.effect_type, other.effect_type),
                    access_levels=(primitive.access_level, other.access_level),
                    amplifiers=tuple(
                        dict.fromkeys(
                            [*primitive.amplifiers, *other.amplifiers, "low_plus_low"]
                        )
                    ),
                    score=score,
                    severity_guess="high" if score >= 9 else "medium",
                    questions=_chain_questions(primitive, s_function, p_mut & set(other.read_vars)),
                    evidence=(
                        f"{primitive.function} mutates {', '.join(sorted(p_mut))}",
                        f"{other.function} reads it and reaches {s_function}",
                    ),
                )
    return sorted(
        candidates.values(),
        key=lambda item: (-item.score, item.path),
    )[:max_candidates]


def _chain_questions(
    primitive: Primitive,
    sink: str,
    overlap: Iterable[str],
) -> tuple[str, ...]:
    variables = ", ".join(sorted(overlap)) or "shared state"
    return (
        f"Can `{primitive.function}` be repeated in one transaction or with no cooldown (loop/ping-pong)?",
        f"Does `{variables}` scale with an index, exchange rate, totalAssets/totalSupply or asset price?",
        f"Can `{sink}` move debt, shares, health or idleLiquidity in the attacker's favour after the primitive?",
        "What is the single-step loss vs the looped/amplified loss in `-vvvv`, including gas?",
        "Does a protocol statement call this bounded/slight, and can the PoC break that bound?",
    )


def render_chain_candidates(
    candidates: list[ChainCandidate],
    primitives: list[Primitive] | None = None,
    *,
    project: str = "",
    contract: str = "",
    max_candidates: int = 12,
    structural_sections: str = "",
) -> str:
    """Render the Stage 22 CHAIN_CANDIDATES.md handoff.

    ``structural_sections`` is the Stage 25 block produced by
    :mod:`vuln_forge.core.structural_detectors` (ASYNC_FREE_OPTION and
    ASYMMETRIC_ACCOUNTING).  Keeping it as a string avoids a circular import.
    """
    primitives = primitives or []
    lines = [
        "# CHAIN CANDIDATES (Stage 22)",
        "",
        "Exploit-chain assembly for the Centurion handoff. These are **review candidates**, "
        "not confirmed findings. A chain becomes reportable only after a green `verify-poc`.",
        "",
        f"- project: `{project}`",
        f"- target contract: `{contract or 'unknown'}`",
        f"- primitives: {len(primitives)}",
        f"- chains: {len(candidates)}",
        "",
        "## Amplifiable primitives",
        "",
    ]
    amplifiable = [item for item in primitives if item.amplifiable]
    if amplifiable:
        lines.extend(
            [
                "| id | kind | contract.function | effect | vars | amplifiers | access |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for item in amplifiable:
            lines.append(
                "| `{}` | `{}` | `{}.{}` | `{}` | {} | {} | {} |".format(
                    item.id,
                    item.kind,
                    item.contract,
                    item.function,
                    item.effect_type,
                    ", ".join(f"`{name}`" for name in item.mutated_vars) or "-",
                    ", ".join(item.amplifiers) + " / AMPLIFIABLE_PRIMITIVE",
                    item.access_level,
                )
            )
    else:
        lines.append("No rounding/dust primitive with a loop, multiplier or spot-leverage amplifier was found.")
    lines.extend(["", "## Top chains", ""])
    for candidate in candidates[:max_candidates]:
        lines.extend(
            [
                f"### {candidate.id} — {candidate.title}",
                "",
                f"- **Severity guess:** `{candidate.severity_guess}` (score {candidate.score})",
                f"- **Path:** {' → '.join(f'`{step}`' for step in candidate.path)}",
                f"- **Contracts:** {', '.join(f'`{name}`' for name in candidate.contracts) or '-'}",
                f"- **Overlap:** {', '.join(f'`{name}`' for name in candidate.overlap_vars) or '-'}",
                f"- **Effects:** {', '.join(candidate.effect_types)}",
                f"- **Amplifiers:** {', '.join(candidate.amplifiers) or '-'}",
                "",
                "**Questions for the PoC:**",
                "",
            ]
        )
        for question in candidate.questions:
            lines.append(f"- {question}")
        lines.append("")
    if not candidates:
        lines.append(
            "No chain passed the shared-storage + sink filter. Treat static/surface leads as "
            "individual primitives and do not force a chain."
        )
        lines.append("")
    if structural_sections:
        lines.append(structural_sections.rstrip())
        lines.append("")
    lines.extend(
        [
            "## Use in Stage 2",
            "",
            "1. Prefer a chain whose first primitive is `permissionless` and whose sink moves "
            "`idleLiquidity`, debt, shares, health or liquidation collateral.",
            "2. Prove the single-step bound, then the loop/ping-pong amplification and the LP "
            "`idleLiquidity` drain. A bounded single-step is not the end of the analysis.",
            "3. Guard-Bypass Feedback Loop: if a hypothesis is refuted by a `require(...)`, "
            "check this file for a Low primitive that can mutate a variable inside that guard.",
            "4. Run `verify-poc` for every High/Medium chain; keep the `-vvvv` numbers and gas.",
            "",
        ]
    )
    return "\n".join(lines).rstrip() + "\n"
