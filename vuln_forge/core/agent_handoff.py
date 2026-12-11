"""Zero-API agent handoff for Centurion.

The engine still cuts the attack surface into compact slices, but instead of
calling an HTTP model it writes a deterministic task pack for the OpenCode /
Gemini agent:

* ``SLICES.md`` and ``slices.json`` - prioritised source-backed slices;
* ``CHAIN_CANDIDATES.md`` - Stage 22 chains plus Stage 25 ASYNC_FREE_OPTION
  and ASYMMETRIC_ACCOUNTING detectors;
* ``STATE_BRIDGES.md`` - cross-contract/cross-role writer->reader seams;
* ``MODULE_SHARDS.md`` - 2-4 module audit plan for large in-scope repos;
* ``PAST_LESSONS.md`` - sharp Top-8 lessons plus up to two DISMISSED warnings;
* ``AGENT_HYPOTHESES.md`` - reusable hypothesis table with guard fields and status;
* ``LOW_QA/SECOND_PASS.md`` and ``REFUTED.md`` - strict guard-discipline tables;
* ``CenturionHypothesis_template.t.sol`` - a compilable Foundry shell;
* ``handoff.json`` - machine-readable paths and metadata.

The agent fills the single marker, then ``python -m vuln_forge verify-poc``
runs the real anti-fake filter, Foundry and the judge calibration gate.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from vuln_forge.core.ai_filler import MARKER
from vuln_forge.core.financial_gravity import (
    build_module_shards,
    render_gravity_section,
    render_module_shards,
    score_entry_points,
)
from vuln_forge.core.state_bridges import build_state_bridges, render_state_bridges
from vuln_forge.core.structural_detectors import (
    detect_asymmetric_accounting,
    detect_async_free_options,
    render_structural_sections,
)
from vuln_forge.core.test_harvester import discover_fixtures, match_fixture


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit] + "\n// ... truncated ..."


def _one_line(value: Any) -> str:
    return " ".join(str(value or "").split())


def _hypothesis_payload(item: Any) -> dict[str, Any]:
    """Normalise a HypothesisSpec or dict for the Stage 26 handoff format."""
    from vuln_forge.core.hypothesis_engine import GUARD_FIELDS, HYPOTHESIS_STATUSES

    if hasattr(item, "to_dict"):
        payload = dict(item.to_dict())
    elif isinstance(item, dict):
        payload = dict(item)
    else:
        payload = {}
    for field_name in GUARD_FIELDS:
        payload[field_name] = _one_line(payload.get(field_name))
    status = _one_line(payload.get("status") or "unverified_lead").lower()
    if status not in HYPOTHESIS_STATUSES:
        status = "unverified_lead"
    payload["status"] = status
    payload["functions"] = list(payload.get("functions") or [])
    payload["poc_path"] = _one_line(payload.get("poc_path"))
    payload["report_path"] = _one_line(payload.get("report_path"))
    payload["missing_guard_fields"] = [
        name for name in GUARD_FIELDS if not payload.get(name)
    ]
    payload["guard_fields_complete"] = not payload["missing_guard_fields"]
    return payload


def render_agent_hypotheses(
    project: str,
    contract: str,
    hypotheses: list[Any],
    *,
    handoff_dir: str | Path = "",
    template_path: str | Path = "",
) -> str:
    """Render a compact, reusable ``AGENT_HYPOTHESES.md`` handoff.

    The file is deliberately split into a table (for a quick pass between a
    planning model and a PoC model) and a per-hypothesis file map (for the
    ``verify-poc`` runner).
    """
    from vuln_forge.core.hypothesis_engine import GUARD_FIELDS, HYPOTHESIS_STATUSES

    rows = [_hypothesis_payload(item) for item in hypotheses]
    lines = [
        "# AGENT_HYPOTHESES — Centurion Stage 26 handoff",
        "",
        f"- Project: `{project or 'unknown'}`",
        f"- Target contract: `{contract or 'unknown'}`",
        f"- Handoff dir: `{handoff_dir or 'unknown'}`",
        f"- Template: `{template_path or 'unknown'}`",
        "- Statuses: " + ", ".join(f"`{item}`" for item in HYPOTHESIS_STATUSES),
        "",
        "## How to use this file",
        "",
        "1. **Neon / planning model:** read the table, challenge `barrier`, "
        "`bypass_attempt` and `escalation_check`, then update `status` only when "
        "the evidence changes.",
        "2. **Flash / PoC model:** open the PoC path, write the standalone Foundry "
        "test, run `python -m vuln_forge verify-poc ...`, then set `status` to "
        "`confirmed`, `low_qa` or `refuted` and fill the report path.",
        "3. A `low_qa` row is invalid without a reproduction attempt and an "
        "`escalation_check`; a `refuted` row is invalid without a concrete "
        "`barrier` (`file:line`).",
        "4. Do not edit production contracts; keep the PoC in the project test "
        "tree only until verification, then archive it under `SUBMISSIONS/`.",
        "",
        "## Hypothesis table",
        "",
        "| ID | Status | Contract | Functions | Barrier | Bypass attempt | Escalation check |",
        "|---|---|---|---|---|---|---|",
    ]
    if rows:
        for row in rows:
            lines.append(
                "| `{id}` | `{status}` | `{contract}` | {functions} | {barrier} | "
                "{bypass} | {escalation} |".format(
                    id=row.get("id") or "unknown",
                    status=row.get("status") or "unverified_lead",
                    contract=row.get("contract") or "-",
                    functions=", ".join(f"`{item}`" for item in row["functions"][:6])
                    or "-",
                    barrier=row.get("barrier") or "**MISSING**",
                    bypass=row.get("bypass_attempt") or "**MISSING**",
                    escalation=row.get("escalation_check") or "**MISSING**",
                )
            )
    else:
        lines.append("| — | — | — | — | — | — | — |")
    lines.extend(
        [
            "",
            "## File map",
            "",
            "| ID | PoC | Report |",
            "|---|---|---|",
        ]
    )
    if rows:
        for row in rows:
            lines.append(
                "| `{id}` | {poc} | {report} |".format(
                    id=row.get("id") or "unknown",
                    poc=f"`{row['poc_path']}`" if row.get("poc_path") else "-",
                    report=f"`{row['report_path']}`"
                    if row.get("report_path")
                    else "-",
                )
            )
    else:
        lines.append("| — | — | — |")
    lines.extend(["", "## Reviewed and not escalated", ""])
    if rows:
        for row in rows:
            missing = ", ".join(row.get("missing_guard_fields") or []) or "none"
            lines.append(
                f"- **{row.get('id') or 'unknown'}** — status `{row.get('status')}`; "
                f"barrier `{row.get('barrier') or 'missing'}`; "
                f"bypass `{row.get('bypass_attempt') or 'missing'}`; "
                f"escalation `{row.get('escalation_check') or 'missing'}`; "
                f"missing guard fields: {missing}."
            )
    else:
        lines.append(
            "No hypothesis has been recorded yet. Add one row per candidate before "
            "writing a PoC."
        )
    lines.extend(
        [
            "",
            "## Guard field reference",
            "",
            f"- `barrier`: {GUARD_FIELDS[0]} — exact `file:line` and the require/condition.",
            f"- `bypass_attempt`: {GUARD_FIELDS[1]} — the attempted bypass and why it held/failed.",
            f"- `escalation_check`: {GUARD_FIELDS[2]} — the loop/scale attempt before lowering.",
            "",
        ]
    )
    return "\n".join(lines).rstrip() + "\n"


def validate_guard_row(row: dict[str, Any], *, status: str = "") -> list[str]:
    """Return missing/blocking guard fields for a LOW_QA or Refuted row."""
    from vuln_forge.core.hypothesis_engine import GUARD_FIELDS, HYPOTHESIS_STATUSES

    row_status = _one_line(status or row.get("status") or "").lower()
    if row_status not in HYPOTHESIS_STATUSES:
        row_status = "unverified_lead"
    missing = [name for name in GUARD_FIELDS if not _one_line(row.get(name))]
    if row_status == "low_qa" and not _one_line(row.get("poc_path")):
        missing.append("poc_path")
    return missing


def render_second_pass(rows: list[dict[str, Any]] | None = None) -> str:
    """Render a strict ``LOW_QA/SECOND_PASS.md`` table.

    Each row must carry ``barrier``, ``bypass_attempt`` and
    ``escalation_check``; a ``low_qa`` row additionally needs a PoC path so a
    weak lead cannot be parked without a reproduction attempt.
    """
    rows = rows or []
    for row in rows:
        missing = validate_guard_row(row)
        if missing:
            raise ValueError(
                "LOW_QA row is missing required guard fields: " + ", ".join(missing)
            )
        if _one_line(row.get("status")).lower() != "low_qa":
            raise ValueError("SECOND_PASS rows must use status `low_qa`")
    lines = [
        "# LOW / QA — SECOND_PASS.md (Stage 26)",
        "",
        "A row can enter LOW/QA only after a reproduction attempt and an escalation "
        "check. `barrier` must point at the exact `file:line`; `poc_path` must point "
        "at the attempted PoC (even if it only reaches a dust/refuted result).",
        "",
        "| ID | Status | Barrier (file:line) | Bypass attempt | Escalation check | Reason | PoC |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in rows:
        lines.append(
            "| `{id}` | `low_qa` | `{barrier}` | {bypass} | {escalation} | {reason} | "
            "`{poc}` |".format(
                id=_one_line(row.get("id")) or "unknown",
                barrier=_one_line(row.get("barrier")),
                bypass=_one_line(row.get("bypass_attempt")),
                escalation=_one_line(row.get("escalation_check")),
                reason=_one_line(row.get("reason")) or "-",
                poc=_one_line(row.get("poc_path")),
            )
        )
    if not rows:
        lines.append("| — | — | — | — | — | — | — |")
    lines.extend(
        [
            "",
            "Rule: no unverified-impact lead may be parked in LOW/QA without a real "
            "reproduction attempt; if the impact is still unproven, keep it in "
            "`AGENT_HYPOTHESES.md` as `unverified_lead` instead.",
            "",
        ]
    )
    return "\n".join(lines).rstrip() + "\n"


def render_refuted(rows: list[dict[str, Any]] | None = None) -> str:
    """Render a strict ``REFUTED.md`` table requiring a concrete barrier."""
    rows = rows or []
    for row in rows:
        missing = validate_guard_row(row)
        if missing:
            raise ValueError(
                "REFUTED row is missing required guard fields: " + ", ".join(missing)
            )
        if _one_line(row.get("status")).lower() != "refuted":
            raise ValueError("REFUTED rows must use status `refuted`")
    lines = [
        "# REFUTED — concrete barriers (Stage 26)",
        "",
        "A hypothesis may be marked refuted only with the exact protection that "
        "stopped it: `barrier` (`file:line`) plus the attempted `bypass_attempt`.",
        "",
        "| ID | Status | Barrier (file:line) | Bypass attempt | Reason | PoC |",
        "|---|---|---|---|---|---|",
    ]
    for row in rows:
        lines.append(
            "| `{id}` | `refuted` | `{barrier}` | {bypass} | {reason} | {poc} |".format(
                id=_one_line(row.get("id")) or "unknown",
                barrier=_one_line(row.get("barrier")),
                bypass=_one_line(row.get("bypass_attempt")),
                reason=_one_line(row.get("reason")) or "-",
                poc=f"`{_one_line(row.get('poc_path'))}`"
                if _one_line(row.get("poc_path"))
                else "-",
            )
        )
    if not rows:
        lines.append("| — | — | — | — | — | — |")
    lines.extend(
        [
            "",
            "Rule: `refuted` without a concrete `file:line` barrier is not a valid "
            "closure; keep it as `unverified_lead` until the guard is identified.",
            "",
        ]
    )
    return "\n".join(lines).rstrip() + "\n"


def _barrier_from_slice(slice_obj: Any) -> str:
    """Return a concrete `file:line (function)` anchor from a slice, if possible."""
    payload = getattr(slice_obj, "payload", {}) or {}
    source = payload.get("source")
    blocks: list[dict[str, Any]] = []
    if isinstance(source, list):
        blocks = [item for item in source if isinstance(item, dict)]
    elif isinstance(source, dict):
        blocks = [source]
    for block in blocks:
        file_name = str(block.get("file") or "")
        function = str(block.get("function") or "")
        if file_name:
            try:
                line = int(block.get("line") or 0)
            except (TypeError, ValueError):
                line = 0
            return f"{file_name}:{line} ({function or 'entry'})"
    for entry in payload.get("entry_points", []) or []:
        if not isinstance(entry, dict):
            continue
        file_name = str(entry.get("file") or "")
        function = str(entry.get("function") or "")
        if file_name:
            try:
                line = int(entry.get("line") or 0)
            except (TypeError, ValueError):
                line = 0
            return f"{file_name}:{line} ({function or 'entry'})"
    contract_file = str(getattr(slice_obj, "contract", "") or "")
    functions = list(getattr(slice_obj, "functions", ()) or ())
    if contract_file and functions:
        return f"{contract_file}:0 ({functions[0]})"
    return "not identified yet"


def _write_guard_templates(destination: Path) -> dict[str, str]:
    """Create missing LOW_QA/SECOND_PASS.md and REFUTED.md templates."""
    root = destination.parent
    low_qa = root / "LOW_QA"
    low_qa.mkdir(parents=True, exist_ok=True)
    second = low_qa / "SECOND_PASS.md"
    if not second.is_file():
        second.write_text(render_second_pass([]), encoding="utf-8")
    refuted = root / "REFUTED.md"
    if not refuted.is_file():
        refuted.write_text(render_refuted([]), encoding="utf-8")
    return {"second_pass_md": str(second), "refuted_md": str(refuted)}


def write_fallback_handoff(
    out_dir: str | Path,
    reason: str,
    *,
    project_root: str | Path = "",
    contract: str = "",
) -> dict[str, Any]:
    """Always leave the stable markdown handoff files behind.

    Step 4 may fail, a scoped parser may skip every file, or the surface may
    be empty.  The agent still needs a stable ``SLICES.md`` /
    ``CHAIN_CANDIDATES.md`` / ``PAST_LESSONS.md`` / ``AGENT_HYPOTHESES.md``
    contract, so this fallback never returns without writing them.
    """
    destination = Path(out_dir)
    destination.mkdir(parents=True, exist_ok=True)
    past = destination / "PAST_LESSONS.md"
    if not past.is_file():
        past.write_text(
            "# Past Lessons — Contest History Brief\n\n"
            f"- History source: `(unavailable)`\n"
            f"- Status: fallback handoff ({reason})\n\n"
            "No matching past lessons yet. Continue from the written "
            "specification and the standard escalation loop.\n",
            encoding="utf-8",
        )
    slices = destination / "SLICES.md"
    slices.write_text(
        "# Centurion Agent Handoff\n\n"
        f"- Project: `{project_root or 'unknown'}`\n"
        f"- Target contract: `{contract or 'unknown'}`\n"
        f"- Status: **degraded** — {reason}\n\n"
        "## Zero-API cycle\n\n"
        "1. Read the project README/protocol specification and record the stated "
        "invariants, including rounding direction.\n"
        "2. Read `PAST_LESSONS.md`; treat every `MISSED`/`OVER_DOWNGRADED` rule "
        "as a mandatory check before closing a candidate.\n"
        "3. Use `solguard_attack_surface` and `solguard_inspect_function` on the "
        "in-scope contracts, then write a standalone Foundry PoC.\n"
        "4. Confirm only with `python -m vuln_forge verify-poc` (real `forge test`, "
        "concrete impact metrics, `-vvvv`).\n"
        "5. Anything without a green verify/replay is `unverified_lead` and must "
        "not enter `CONFIRMED_POCS/`.\n",
        encoding="utf-8",
    )
    chains = destination / "CHAIN_CANDIDATES.md"
    chains.write_text(
        "# CHAIN_CANDIDATES — coupled-state anomaly chains\n\n"
        f"- Status: **degraded** — {reason}\n"
        "- No deterministic chain candidates were derived because the "
        "attack-surface step produced no in-scope slices.\n"
        "- Re-run with corrected source files or inspect the candidate functions "
        "manually with `solguard_inspect_function`.\n",
        encoding="utf-8",
    )
    hypotheses_md = destination / "AGENT_HYPOTHESES.md"
    hypotheses_md.write_text(
        render_agent_hypotheses(
            str(project_root or "unknown"),
            contract,
            [],
            handoff_dir=destination,
        ),
        encoding="utf-8",
    )
    guard_paths = _write_guard_templates(destination)
    payload = {
        "status": "handoff",
        "degraded": True,
        "provider": "agent",
        "reason": reason,
        "handoff": {
            "dir": str(destination),
            "slices_md": str(slices),
            "chain_candidates_md": str(chains),
            "past_lessons_md": str(past),
            "agent_hypotheses_md": str(hypotheses_md),
            "second_pass_md": guard_paths["second_pass_md"],
            "refuted_md": guard_paths["refuted_md"],
            "contract": contract,
            "mode": "fallback",
            "marker": MARKER,
        },
        "slices": [],
        "hypotheses": [],
        "confirmed": 0,
        "refuted": 0,
        "rejected": 0,
        "errors": 0,
    }
    (destination / "handoff.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return payload


def _render_slices_markdown(
    project_root: Path,
    contract: str,
    slices: list[Any],
    knowledge: list[dict[str, Any]],
    template_name: str,
    review_patterns: tuple[tuple[str, str], ...],
    gravity: list[dict[str, Any]] | None = None,
) -> str:
    lines = [
        "# Centurion Agent Handoff",
        "",
        f"- Project: `{project_root}`",
        f"- Target contract: `{contract or 'unknown'}`",
        f"- Template: `{template_name}`",
        f"- Stage: 25 (financial gravity, state bridges, structural detectors, auto-sharding)",
        "",
        "## Zero-API cycle",
        "",
        "1. Before forming hypotheses, read the project `README.md` and protocol specification; "
        "record the stated invariants, including rounding direction. Then read "
        "`PAST_LESSONS.md` and treat every `MISSED`/`OVER_DOWNGRADED` audit rule as a "
        "mandatory check before closing or downgrading a candidate.",
        "2. Work from one target contract at a time (no more than 1-2 contracts per context); "
        "use these slices, `CHAIN_CANDIDATES.md`, `PAST_LESSONS.md`, `HOT_LEADS.md`, "
        "`STATE_BRIDGES.md`, `MODULE_SHARDS.md` (when present), `AGENT_HYPOTHESES.md`, and MCP rather than loading "
        "`lib/` or whole test trees. Treat `coupled_state_anomaly` as a priority lead, not a "
        "static severity bump.",
        "3. Read the relevant KB cards and call MCP `solguard_attack_surface`, then "
        "`solguard_inspect_function` for each candidate function.",
        "4. Copy the template and replace only the marker:",
        "",
        f"   `{MARKER}`",
        "",
        "5. A code read or mathematical argument alone is never confirmation. Every High/Medium "
        "candidate must pass `verify-poc` with a real Foundry run and concrete impact figures "
        "visible in the `-vvvv` trace:",
        "",
        "   ```powershell",
        f"   python -m vuln_forge verify-poc . --poc centurion_output/agent_handoff/{template_name}",
        "   ```",
        "",
        "6. If compilation/test fails, repair from the `-vvvv` trace (max 3 attempts). "
        "Anything without a green verify/replay is `unverified_lead` and must not enter "
        "`CONFIRMED_POCS/`.",
        "7. Run a second adversarial Sherlock/C4 self-calibration pass. Apply the Scale-Break "
        "Override (a material/forced/unbounded PoC beats a `leans_accepted` \"slightly\" claim) and "
        "the Spec-Violation Override (a code/NatSpec contradiction with the written invariant stays "
        "Medium even if gas is high). Escalation-Before-Downgrade Loop: before moving a working PoC "
        "to Low/QA, run one targeted escalation: loop/ping-pong, LP `idleLiquidity` drain, and the "
        "NatSpec-vs-spec contradiction.",
        "",
        "8. Guard-Bypass Feedback Loop: if a hypothesis is refuted by a `require(...)`, check "
        "`CHAIN_CANDIDATES.md` for a Low primitive that can mutate a variable inside that guard; "
        "re-open the chain instead of closing the lead.",
        "",
        "## Guard-Bypass discipline (Stage 26)",
        "",
        "- Every row in `AGENT_HYPOTHESES.md` must fill `barrier` (`file:line`), "
        "`bypass_attempt` and `escalation_check` before it can leave `unverified_lead`.",
        "- `low_qa` is invalid without a real reproduction attempt (`poc_path`) and an "
        "`escalation_check`; an unproven impact stays `unverified_lead`.",
        "- `refuted` is invalid without the concrete `barrier` that stopped the attempt; "
        "record it in `REFUTED.md`, not in a free-form note.",
        "- Use `LOW_QA/SECOND_PASS.md` and `REFUTED.md` templates; do not park a weak "
        "lead in LOW/QA just because the PoC is inconvenient.",
        "",
    ]
    if gravity:
        lines.extend(render_gravity_section(gravity))
    lines.extend(
        [
            "## Defensive DeFi review checklist",
            "",
            "These are invariant/specification review prompts, not confirmed findings. Cite the "
            "protocol rule and test result for any reported deviation.",
            "",
        ]
    )
    for title, description in review_patterns:
        lines.append(f"- **{title}:** {description}")
    lines.append("")
    if knowledge:
        lines.extend(
            [
                "## Relevant KB cards",
                "",
                "```json",
                json.dumps(knowledge[:4], indent=2, ensure_ascii=False)[:12000],
                "```",
                "",
            ]
        )
    for index, item in enumerate(slices, start=1):
        payload = item.payload if isinstance(item.payload, dict) else {}
        lines.extend(
            [
                f"## Slice {index}: `{item.id}` ({item.kind})",
                "",
                f"- **Title:** {item.title}",
                f"- **Contract:** `{item.contract}`",
                f"- **Variables:** {', '.join(f'`{name}`' for name in item.variables) or 'none'}",
                f"- **Functions:** {', '.join(f'`{name}`' for name in item.functions) or 'none'}",
                f"- **Truncated:** {item.truncated}",
                "",
            ]
        )
        raw_source = payload.get("source")
        source = ""
        if isinstance(raw_source, list):
            parts = [
                str(item.get("source") or "").strip()
                for item in raw_source
                if isinstance(item, dict) and str(item.get("source") or "").strip()
            ]
            source = "\n\n".join(parts)
        elif isinstance(raw_source, dict):
            source = str(raw_source.get("source") or "").strip()
        else:
            source = str(raw_source or "").strip()
        if source:
            lines.extend(
                [
                    "### Source slice",
                    "",
                    "```solidity",
                    _truncate(source, 6000),
                    "```",
                    "",
                ]
            )
        lines.extend(
            [
                "### Surface data",
                "",
                "```json",
                json.dumps(payload, indent=2, ensure_ascii=False)[:8000],
                "```",
                "",
            ]
        )
    return "\n".join(lines).rstrip() + "\n"


def build_agent_handoff(
    project_root: str | Path,
    surface: dict[str, Any] | None,
    classification: dict[str, Any] | None = None,
    knowledge: list[dict[str, Any]] | None = None,
    *,
    contract: str = "",
    out_dir: str | Path | None = None,
    max_slices: int = 4,
    max_chars: int = 12_000,
    force_shards: bool = False,
) -> dict[str, Any]:
    """Write the Zero-API handoff pack and return an auditable result."""
    # Local imports avoid a circular import with hypothesis_engine.
    from vuln_forge.core.hypothesis_engine import (
        DEFENSIVE_REVIEW_PATTERNS,
        HypothesisSpec,
        build_hypothesis_shell,
        slice_attack_surface,
    )
    from vuln_forge.core.chain_engine import (
        build_chain_candidates,
        extract_primitives,
        render_chain_candidates,
    )
    from vuln_forge.core.invariant_engine import _select_contract, _normalize_surface

    from vuln_forge.core.hypothesis_engine import build_past_lessons_brief

    root = Path(project_root).resolve()
    report = _normalize_surface(surface)
    destination = (
        Path(out_dir).resolve()
        if out_dir
        else root / "centurion_output" / "agent_handoff"
    )
    destination.mkdir(parents=True, exist_ok=True)
    try:
        past_lessons = build_past_lessons_brief(
            root,
            report,
            classification,
            out_dir=destination,
        )
    except Exception as error:  # noqa: BLE001 - history must never break an audit
        past_lessons = {"status": "error", "reason": str(error)}
    target = _select_contract(report, contract)
    if target is None:
        return write_fallback_handoff(
            destination,
            "no in-scope attack-surface contract",
            project_root=root,
            contract=contract,
        )
    slices = slice_attack_surface(
        report,
        classification,
        knowledge,
        root,
        max_slices=max_slices,
        max_chars=max_chars,
        contract=str(target.get("name") or ""),
    )
    if not slices:
        return write_fallback_handoff(
            destination,
            "no attack-surface slices for the in-scope contracts",
            project_root=root,
            contract=str(target.get("name") or contract),
        )
    first = slices[0]
    target_contract = str(target.get("name") or first.contract)
    target_file = str(target.get("file") or "")
    fixture = None
    try:
        fixture = match_fixture(
            discover_fixtures(root),
            target_contract,
            target_file,
            purpose="adapter",
        )
    except Exception:  # noqa: BLE001 - fixtures are auxiliary
        fixture = None

    spec = HypothesisSpec(
        id="agent-handoff-1",
        slice_id=first.id,
        title=f"Agent hypothesis for {first.title}",
        severity_estimate="high",
        contract=target_contract,
        functions=first.functions[:4],
        attack_class="accounting_desync",
        preconditions=(),
        exploit_steps=(),
        expected_oracle=(
            "attacker balance or protocol accounting changes measurably; "
            "the PoC must contain an explicit assertGt/assertLt/assertEq oracle"
        ),
        barrier=_barrier_from_slice(first),
        bypass_attempt=(
            "Not attempted yet. Before closing, try one second primitive, a second "
            "address or a different call order from CHAIN_CANDIDATES.md / "
            "STATE_BRIDGES.md."
        ),
        escalation_check=(
            "Not attempted yet. Before LOW_QA, run one loop/scale/idle-liquidity "
            "escalation and record the trace."
        ),
        status="unverified_lead",
        poc_path=str(destination / "CenturionHypothesis_template.t.sol"),
        report_path=str(destination.parent / "SUBMISSIONS" / "agent-handoff-1.md"),
    )
    shell = build_hypothesis_shell(
        root,
        report,
        spec,
        fixture=fixture,
        force_super_setup=True,
    )
    template_name = "CenturionHypothesis_template.t.sol"
    template_path = destination / template_name
    if shell.get("supported"):
        template_path.write_text(str(shell["template"]), encoding="utf-8")
        template_written = True
    else:
        template_path.write_text(
            "// Centurion could not build a standalone shell: "
            + str(shell.get("reason") or "unsupported target")
            + "\n",
            encoding="utf-8",
        )
        template_written = False

    hypotheses_md = destination / "AGENT_HYPOTHESES.md"
    hypotheses_md.write_text(
        render_agent_hypotheses(
            str(root),
            target_contract,
            [spec],
            handoff_dir=destination,
            template_path=template_path,
        ),
        encoding="utf-8",
    )
    guard_paths = _write_guard_templates(destination)

    slices_json = {
        "project": str(root),
        "contract": target_contract,
        "file": target_file,
        "classification": classification or {},
        "knowledge": knowledge or [],
        "slices": [item.to_dict() for item in slices],
    }
    (destination / "slices.json").write_text(
        json.dumps(slices_json, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    (destination / "SLICES.md").write_text(
        _render_slices_markdown(
            root,
            target_contract,
            slices,
            knowledge or [],
            template_name,
            DEFENSIVE_REVIEW_PATTERNS,
            score_entry_points(report),
        ),
        encoding="utf-8",
    )
    chain_primitives = extract_primitives(report)
    chain_candidates = build_chain_candidates(report)
    async_candidates = detect_async_free_options(report)
    asymmetric_findings = detect_asymmetric_accounting(report, root)
    (destination / "CHAIN_CANDIDATES.md").write_text(
        render_chain_candidates(
            chain_candidates,
            chain_primitives,
            project=str(root),
            contract=target_contract,
            structural_sections=render_structural_sections(
                async_candidates, asymmetric_findings
            ),
        ),
        encoding="utf-8",
    )
    bridges = build_state_bridges(report)
    (destination / "STATE_BRIDGES.md").write_text(
        render_state_bridges(bridges, project=str(root)),
        encoding="utf-8",
    )
    gravity_rank = score_entry_points(report)
    shard_plan = build_module_shards(
        report,
        root,
        ranked=gravity_rank,
        force=force_shards or str(os.environ.get("CENTURION_FORCE_SHARDS", "")).strip().lower()
        in {"1", "true", "yes", "on"},
    )
    if shard_plan is not None:
        (destination / "MODULE_SHARDS.md").write_text(
            render_module_shards(shard_plan, project=str(root)),
            encoding="utf-8",
        )

    handoff = {
        "dir": str(destination),
        "slices_md": str(destination / "SLICES.md"),
        "slices_json": str(destination / "slices.json"),
        "chain_candidates_md": str(destination / "CHAIN_CANDIDATES.md"),
        "chain_candidates": [item.to_dict() for item in chain_candidates],
        "async_free_options": async_candidates,
        "asymmetric_accounting": asymmetric_findings,
        "state_bridges_md": str(destination / "STATE_BRIDGES.md"),
        "state_bridges": bridges,
        "agent_hypotheses_md": str(hypotheses_md),
        "second_pass_md": guard_paths["second_pass_md"],
        "refuted_md": guard_paths["refuted_md"],
        "module_shards_md": (
            str(destination / "MODULE_SHARDS.md") if shard_plan is not None else ""
        ),
        "module_shards": shard_plan,
        "gravity_rank": gravity_rank[:80],
        "past_lessons_md": past_lessons.get("path")
        or str(destination / "PAST_LESSONS.md"),
        "past_lessons": past_lessons,
        "template": str(template_path),
        "template_written": template_written,
        "contract": target_contract,
        "file": target_file,
        "mode": shell.get("mode", "unsupported"),
        "marker": MARKER,
    }
    payload = {
        "status": "handoff",
        "provider": "agent",
        "reason": "Zero-API file handoff; fill the template and run verify-poc",
        "handoff": handoff,
        "slices": [item.to_dict() for item in slices],
        "hypotheses": [],
        "confirmed": 0,
        "refuted": 0,
        "rejected": 0,
        "errors": 0,
    }
    (destination / "handoff.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return payload
