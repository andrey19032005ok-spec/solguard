"""Stage 20.1: audit Triage Pack generation."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any, Iterable

from vuln_forge.core.judge_calibration import (
    calibrate_invariant,
    calibrate_submission,
    render_invariant_report,
)

SEVERITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1, "clean": 0}


def _report(surface: dict[str, Any] | None) -> dict[str, Any]:
    if not surface:
        return {}
    if isinstance(surface.get("report"), dict):
        return surface["report"]
    return surface


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", value).strip("-") or "finding"


def _write_confirmed(
    output: Path,
    result: dict[str, Any],
    surface: dict[str, Any],
) -> list[str]:
    folder = output / "CONFIRMED_POCS"
    folder.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    poc = result.get("poc") or {}
    judge = poc.get("judge") or (result.get("calibration") or {}).get("judge") or {}
    if poc.get("source") and (judge.get("valid") or (result.get("calibration") or {}).get("passed")):
        name = _slug(str(poc.get("exploit_name") or "confirmed-poc"))
        (folder / f"{name}.t.sol").write_text(str(poc["source"]), encoding="utf-8")
        report = poc.get("report") or ""
        if not report:
            report = f"# {name}\n\nCalibrated severity: {judge.get('calibrated_severity', 'n/a')}\n"
        (folder / f"{name}.md").write_text(str(report), encoding="utf-8")
        written.append(name)

    step3 = (result.get("steps") or [{}, {}, {}])[2]
    defi = step3.get("defi_harnesses") or {}
    for item in defi.get("harnesses") or []:
        if item.get("status") != "confirmed" or not item.get("source"):
            continue
        name = _slug(f"defi-{item.get('kind')}-{item.get('contract_name')}")
        source = str(item["source"])
        judge_item = calibrate_submission(
            {
                "source": source,
                "trace": item.get("trace", ""),
                "impact_verified": True,
            },
            {"severity": "high", "description": item.get("title", "")},
        )
        if not judge_item.get("valid"):
            continue
        (folder / f"{name}.t.sol").write_text(source, encoding="utf-8")
        (folder / f"{name}.md").write_text(
            "\n".join(
                [
                    f"# {item.get('title') or name}",
                    "",
                    f"**Calibrated severity:** {judge_item['calibrated_severity'].upper()}",
                    "",
                    f"**Attack class:** `{item.get('attack_class', '')}`",
                    "",
                    "## Attack path",
                    "",
                    *[f"{index + 1}. {line}" for index, line in enumerate(item.get("functions") or [])],
                    "",
                    "## PoC",
                    "",
                    "```solidity",
                    source,
                    "```",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        written.append(name)

    step4 = (result.get("steps") or [{}, {}, {}, {}])[3]
    invariant = step4.get("invariant") or {}
    if invariant.get("status") == "confirmed":
        replay = invariant.get("replay") or {}
        target = str(invariant.get("contract") or "invariant")
        name = _slug(f"invariant-{invariant.get('broken_invariant') or 'confirmed'}")
        replay_files = [Path(str(item)) for item in replay.get("files") or []]
        for source_file in replay_files:
            if not source_file.is_file():
                continue
            destination = folder / source_file.name
            if source_file.resolve() != destination.resolve():
                shutil.copy2(source_file, destination)
        replay_source = replay.get("source")
        judge = calibrate_invariant(
            invariant,
            {
                "severity": "high",
                "description": str(
                    invariant.get("broken_invariant")
                    or "stateful invariant violation"
                ),
            },
        )
        if replay.get("status") == "passed" and judge.get("valid"):
            report = render_invariant_report(
                invariant,
                judge,
                target=target,
                command=(
                    f"forge test --match-contract CenturionAttack_{_slug(target)} "
                    "--match-test test_replay_invariant_breach -vvvv"
                ),
            )
        else:
            report = "\n".join(
                [
                    f"# Stateful invariant: {invariant.get('broken_invariant') or name}",
                    "",
                    f"**Runner:** `{invariant.get('runner', 'forge-invariant')}`",
                    f"**Replay:** `{replay.get('status', 'skipped')}`",
                    "",
                    "## Sequence",
                    "",
                    *[f"- `{line}`" for line in invariant.get("sequence") or []],
                    "",
                    "## Trace",
                    "",
                    "```text",
                    str(invariant.get("trace") or "")[-4000:],
                    "```",
                    "",
                ]
            )
        (folder / f"{name}.md").write_text(report, encoding="utf-8")
        written.append(name)
        if replay.get("status") == "passed" and replay_source:
            written.append(Path(str(replay_source)).stem)
    return sorted(set(written))


def _hot_leads(result: dict[str, Any], surface: dict[str, Any]) -> list[dict[str, Any]]:
    leads: list[dict[str, Any]] = []
    step1 = (result.get("steps") or [{}])[0]
    for finding in (step1.get("solguard") or {}).get("findings") or []:
        severity = str(finding.get("severity") or "medium").lower()
        if severity not in {"critical", "high", "medium"}:
            continue
        leads.append(
            {
                "severity": severity,
                "title": f"{finding.get('rule_id')}: {finding.get('title') or finding.get('description', '')}",
                "location": f"{finding.get('file', '')}:{finding.get('line', 0)}",
                "reason": "static finding without a confirmed PoC",
                "weight": SEVERITY_WEIGHT.get(severity, 1),
            }
        )
    step3 = (result.get("steps") or [{}, {}, {}])[2]
    for item in (step3.get("hypothesis_engine") or {}).get("hypotheses") or []:
        if item.get("status") == "confirmed":
            continue
        severity = str(item.get("severity_estimate") or "medium").lower()
        leads.append(
            {
                "severity": severity,
                "title": item.get("title") or item.get("id") or "unconfirmed hypothesis",
                "location": ", ".join(item.get("functions") or []),
                "reason": f"hypothesis status={item.get('status')}",
                "weight": SEVERITY_WEIGHT.get(severity, 1),
            }
        )
    for contract in surface.get("contracts") or []:
        file_name = str(contract.get("file") or "")
        for variable in contract.get("state_variables") or []:
            for anomaly in variable.get("anomalies") or []:
                kind = str(anomaly.get("kind") if isinstance(anomaly, dict) else anomaly)
                if kind not in {"unprotected_writer", "mixed_access_core_state"}:
                    continue
                leads.append(
                    {
                        "severity": "high",
                        "title": f"{kind}: {contract.get('name')}.{variable.get('name')}",
                        "location": f"{file_name}:{variable.get('line', 0)}",
                        "reason": "access/state-cluster anomaly",
                        "weight": 4,
                    }
                )
        for entry in contract.get("entry_points") or []:
            reasons = set(entry.get("reasons") or [])
            if not reasons.intersection({"tainted_sink", "external_call"}) and not entry.get("payable"):
                continue
            severity = "high" if "tainted_sink" in reasons else "medium"
            leads.append(
                {
                    "severity": severity,
                    "title": f"{contract.get('name')}.{entry.get('function')} boundary",
                    "location": f"{file_name}:{entry.get('line', 0)}",
                    "reason": f"reasons={','.join(sorted(reasons))}",
                    "weight": SEVERITY_WEIGHT[severity],
                }
            )
    step4 = (result.get("steps") or [{}, {}, {}, {}])[3]
    for target in step4.get("targets") or []:
        leads.append(
            {
                "severity": "medium",
                "title": f"arithmetic target: {target.get('contract')}.{target.get('function')}",
                "location": f"{target.get('file', '')}:{target.get('line', 0)}",
                "reason": "paired/symbolic math property candidate",
                "weight": 2,
            }
        )
    unique: dict[tuple[str, str], dict[str, Any]] = {}
    for lead in leads:
        key = (lead["location"], lead["title"])
        unique.setdefault(key, lead)
    return sorted(
        unique.values(),
        key=lambda item: (-item["weight"], item["location"], item["title"]),
    )[:10]


def _render_hot_leads(leads: Iterable[dict[str, Any]]) -> str:
    lines = ["# HOT LEADS", "", "Top suspicious places for manual review.", ""]
    for index, lead in enumerate(leads, start=1):
        lines.extend(
            [
                f"## {index}. [{lead['severity'].upper()}] {lead['title']}",
                "",
                f"- **Location:** `{lead['location']}`",
                f"- **Why:** {lead['reason']}",
                "",
            ]
        )
    if not leads:
        lines.append("No hot leads were identified in scope.")
    return "\n".join(lines) + "\n"


def _upgrade_markers(root: Path, file_name: str) -> list[str]:
    if not file_name:
        return []
    path = Path(file_name)
    if not path.is_absolute():
        path = root / path
    try:
        text = path.read_text(encoding="utf-8", errors="replace").lower()
    except OSError:
        return []
    markers = []
    for label, needle in (
        ("Initializable", "initializable"),
        ("UUPS", "uups"),
        ("ERC1967", "erc1967"),
        ("Proxy", "proxy"),
        ("__gap", "__gap"),
        ("delegatecall", "delegatecall"),
        ("_authorizeUpgrade", "_authorizeupgrade"),
    ):
        if needle in text:
            markers.append(label)
    return markers


def _render_access_matrix(root: Path, surface: dict[str, Any]) -> str:
    lines = [
        "# ACCESS MATRIX",
        "",
        "| Contract | Roles | Guards / setters | External dependencies | Upgrade markers |",
        "|---|---|---|---|---|",
    ]
    def label(value: Any) -> str:
        if isinstance(value, dict):
            return str(
                value.get("role")
                or value.get("modifier")
                or value.get("function")
                or value.get("name")
                or ""
            )
        return str(value)

    for contract in surface.get("contracts") or []:
        access = contract.get("access_control") or {}
        roles = [label(group) for group in access.get("privileged") or []]
        guards = [label(item) for item in access.get("guards") or []]
        setters = [label(item) for item in access.get("setters_missing_sanity_checks") or []]
        deps = []
        for entry in contract.get("entry_points") or []:
            for call in entry.get("external_calls") or []:
                deps.append(str(call.get("target") or call.get("method") or "external"))
        lines.append(
            "| {} | {} | {} | {} | {} |".format(
                contract.get("name") or "",
                ", ".join(sorted(set(roles))) or "-",
                ", ".join(sorted(set(guards + setters))) or "-",
                ", ".join(sorted(set(deps))) or "-",
                ", ".join(_upgrade_markers(root, str(contract.get("file") or ""))) or "-",
            )
        )
    return "\n".join(lines) + "\n"


def build_triage_pack(
    result: dict[str, Any],
    project_root: str | Path,
    out_dir: str | Path,
    surface: dict[str, Any] | None = None,
    scope: Any | None = None,
) -> dict[str, Any]:
    root = Path(project_root).resolve()
    output = Path(out_dir)
    output.mkdir(parents=True, exist_ok=True)
    report = _report(surface)
    confirmed = _write_confirmed(output, result, report)
    leads = _hot_leads(result, report)
    (output / "HOT_LEADS.md").write_text(_render_hot_leads(leads), encoding="utf-8")
    (output / "ACCESS_MATRIX.md").write_text(
        _render_access_matrix(root, report), encoding="utf-8"
    )
    manifest = {
        "scope": scope.relative_paths if scope is not None else [],
        "confirmed_pocs": confirmed,
        "hot_leads": len(leads),
        "access_matrix": str(output / "ACCESS_MATRIX.md"),
    }
    (output / "TRIAGE_PACK.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return {
        **manifest,
        "confirmed_pocs_dir": str(output / "CONFIRMED_POCS"),
        "hot_leads_path": str(output / "HOT_LEADS.md"),
        "access_matrix_path": str(output / "ACCESS_MATRIX.md"),
        "manifest_path": str(output / "TRIAGE_PACK.json"),
    }
