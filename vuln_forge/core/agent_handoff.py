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


def write_fallback_handoff(
    out_dir: str | Path,
    reason: str,
    *,
    project_root: str | Path = "",
    contract: str = "",
) -> dict[str, Any]:
    """Always leave the three markdown handoff files behind.

    Step 4 may fail, a scoped parser may skip every file, or the surface may
    be empty.  The agent still needs a stable ``SLICES.md`` /
    ``CHAIN_CANDIDATES.md`` / ``PAST_LESSONS.md`` contract, so this fallback
    never returns without writing all three files.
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
        "`STATE_BRIDGES.md`, `MODULE_SHARDS.md` (when present), and MCP rather than loading "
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
