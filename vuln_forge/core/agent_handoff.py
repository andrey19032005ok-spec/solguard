"""Zero-API agent handoff for Centurion.

The engine still cuts the attack surface into compact slices, but instead of
calling an HTTP model it writes a deterministic task pack for the OpenCode /
Gemini agent:

* ``SLICES.md`` and ``slices.json`` - prioritised source-backed slices;
* ``CenturionHypothesis_template.t.sol`` - a compilable Foundry shell;
* ``handoff.json`` - machine-readable paths and metadata.

The agent fills the single marker, then ``python -m vuln_forge verify-poc``
runs the real anti-fake filter, Foundry and the judge calibration gate.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vuln_forge.core.ai_filler import MARKER
from vuln_forge.core.test_harvester import discover_fixtures, match_fixture


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit] + "\n// ... truncated ..."


def _render_slices_markdown(
    project_root: Path,
    contract: str,
    slices: list[Any],
    knowledge: list[dict[str, Any]],
    template_name: str,
) -> str:
    lines = [
        "# Centurion Agent Handoff",
        "",
        f"- Project: `{project_root}`",
        f"- Target contract: `{contract or 'unknown'}`",
        f"- Template: `{template_name}`",
        "",
        "## Zero-API cycle",
        "",
        "1. Read the priority slices below and the relevant KB cards.",
        "2. Call MCP `solguard_inspect_function` for the exact function before writing the PoC.",
        "3. Copy the template and replace only the marker:",
        "",
        f"   `{MARKER}`",
        "",
        "4. Verify with real Foundry and the anti-fake/judge gates:",
        "",
        "   ```powershell",
        f"   python -m vuln_forge verify-poc . --poc centurion_output/agent_handoff/{template_name}",
        "   ```",
        "",
        "5. If compilation/test fails, repair from the `-vvvv` trace (max 3 attempts).",
        "6. A finding is reportable only when `verify-poc` returns `confirmed`.",
        "",
    ]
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
) -> dict[str, Any]:
    """Write the Zero-API handoff pack and return an auditable result."""
    # Local imports avoid a circular import with hypothesis_engine.
    from vuln_forge.core.hypothesis_engine import (
        HypothesisSpec,
        build_hypothesis_shell,
        slice_attack_surface,
    )
    from vuln_forge.core.invariant_engine import _select_contract, _normalize_surface

    root = Path(project_root).resolve()
    report = _normalize_surface(surface)
    target = _select_contract(report, contract)
    if target is None:
        return {
            "status": "skipped",
            "provider": "agent",
            "reason": "no attack-surface contract",
            "slices": [],
            "hypotheses": [],
        }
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
        return {
            "status": "skipped",
            "provider": "agent",
            "reason": "no attack-surface slices",
            "slices": [],
            "hypotheses": [],
        }

    destination = (
        Path(out_dir).resolve()
        if out_dir
        else root / "centurion_output" / "agent_handoff"
    )
    destination.mkdir(parents=True, exist_ok=True)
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
        ),
        encoding="utf-8",
    )

    handoff = {
        "dir": str(destination),
        "slices_md": str(destination / "SLICES.md"),
        "slices_json": str(destination / "slices.json"),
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
