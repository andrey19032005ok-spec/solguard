"""Stage 20.2: git diff-audit and storage/surface deltas."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from vuln_forge.core.execution import find_solguard_binary, run_command
from vuln_forge.core.orchestrator import run_closed_loop_audit


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or f"git {' '.join(args)} failed")
    return result.stdout


def changed_files(repo: Path, base: str, head: str) -> list[str]:
    output = _git(repo, "diff", "--name-only", f"{base}..{head}", "--", "*.sol")
    return [line.strip() for line in output.splitlines() if line.strip()]


def changed_lines(repo: Path, base: str, head: str, file_name: str) -> list[tuple[int, int]]:
    output = _git(repo, "diff", "-U0", f"{base}..{head}", "--", file_name)
    ranges: list[tuple[int, int]] = []
    for line in output.splitlines():
        match = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", line)
        if not match:
            continue
        start = int(match.group(1))
        count = int(match.group(2) or "1")
        ranges.append((start, start + max(0, count - 1)))
    return ranges


def _surface(binary: Path, root: Path) -> dict[str, Any]:
    result = run_command(
        [str(binary), "surface", str(root), "--format", "json"],
        root,
        180,
        max_chars=4_000_000,
    )
    try:
        return json.loads(result.get("stdout", "") or "{}")
    except json.JSONDecodeError:
        return {}


def _worktree(repo: Path, revision: str, target: Path) -> None:
    _git(repo, "worktree", "add", "--detach", "--force", str(target), revision)


def _remove_worktree(repo: Path, target: Path) -> None:
    subprocess.run(
        ["git", "-C", str(repo), "worktree", "remove", "--force", str(target)],
        capture_output=True,
        text=True,
    )
    shutil.rmtree(target, ignore_errors=True)


def _entry_key(entry: dict[str, Any]) -> str:
    return str(entry.get("signature") or entry.get("function") or "")


def surface_delta(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    def contracts(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
        return {
            str(item.get("name")): item
            for item in report.get("contracts") or []
            if isinstance(item, dict)
        }

    old_contracts = contracts(old)
    new_contracts = contracts(new)
    result = {"new_contracts": [], "removed_contracts": [], "new_entry_points": [], "removed_entry_points": [], "modifier_changes": [], "new_tainted_sinks": []}
    for name in sorted(set(new_contracts) - set(old_contracts)):
        result["new_contracts"].append(name)
    for name in sorted(set(old_contracts) - set(new_contracts)):
        result["removed_contracts"].append(name)
    for name in sorted(set(old_contracts) & set(new_contracts)):
        old_entries = {_entry_key(item): item for item in old_contracts[name].get("entry_points") or []}
        new_entries = {_entry_key(item): item for item in new_contracts[name].get("entry_points") or []}
        for key in sorted(set(new_entries) - set(old_entries)):
            result["new_entry_points"].append(f"{name}.{key}")
            reasons = set(new_entries[key].get("reasons") or [])
            if "tainted_sink" in reasons:
                result["new_tainted_sinks"].append(f"{name}.{key}")
        for key in sorted(set(old_entries) - set(new_entries)):
            result["removed_entry_points"].append(f"{name}.{key}")
        for key in sorted(set(old_entries) & set(new_entries)):
            before = set(old_entries[key].get("modifiers") or [])
            after = set(new_entries[key].get("modifiers") or [])
            if before != after:
                result["modifier_changes"].append(
                    {
                        "function": f"{name}.{key}",
                        "removed": sorted(before - after),
                        "added": sorted(after - before),
                    }
                )
    return result


def run_diff_audit(
    repo: str | Path,
    base: str,
    head: str = "HEAD",
    out_dir: str | Path | None = None,
    *,
    execute: bool = True,
    invariant_runs: int = 32,
) -> dict[str, Any]:
    root = Path(repo).resolve()
    output = Path(out_dir) if out_dir else root / "centurion_output"
    output.mkdir(parents=True, exist_ok=True)
    files = changed_files(root, base, head)
    if not files:
        report = {"status": "skipped", "reason": "no changed .sol files", "changed_files": []}
        (output / "DIFF_AUDIT_REPORT.md").write_text(
            "# Diff audit\n\nNo changed Solidity files.\n", encoding="utf-8"
        )
        return report
    binary = find_solguard_binary()
    if binary is None:
        return {"status": "skipped", "reason": "solguard binary not found", "changed_files": files}
    worktrees: list[Path] = []
    try:
        old_tree = output / ".diff-audit-old"
        new_tree = output / ".diff-audit-new"
        _worktree(root, base, old_tree)
        worktrees.append(old_tree)
        _worktree(root, head, new_tree)
        worktrees.append(new_tree)
        old_surface = _surface(binary, old_tree)
        new_surface = _surface(binary, new_tree)
        delta = surface_delta(old_surface, new_surface)
        storage: dict[str, Any] = {}
        for file_name in files:
            result = run_command(
                [
                    str(binary),
                    "diff-upgrade",
                    "--from",
                    f"{base}:{file_name}",
                    "--to",
                    f"{head}:{file_name}",
                    "--format",
                    "json",
                ],
                root,
                180,
                max_chars=2_000_000,
            )
            try:
                storage[file_name] = json.loads(result.get("stdout", "") or "{}")
            except json.JSONDecodeError:
                storage[file_name] = {"error": result.get("stderr", "")[-1000:]}
        scope_file = output / ".diff-audit-scope.txt"
        scope_file.write_text("\n".join(files) + "\n", encoding="utf-8")
        audit = (
            run_closed_loop_audit(
                root,
                out_dir=output,
                execute=execute,
                scope_file=scope_file,
                invariant_runs=invariant_runs,
                invariant_depth=max(4, invariant_runs // 4),
            )
            if execute
            else {"status": "static_only", "reason": "execute disabled"}
        )
    finally:
        for tree in worktrees:
            _remove_worktree(root, tree)
    report = {
        "status": "complete",
        "repo": str(root),
        "base": base,
        "head": head,
        "changed_files": files,
        "changed_lines": {file_name: changed_lines(root, base, head, file_name) for file_name in files},
        "storage": storage,
        "surface_delta": delta,
        "audit": audit,
    }
    (output / "DIFF_AUDIT_REPORT.md").write_text(_render_report(report), encoding="utf-8")
    (output / "DIFF_AUDIT_REPORT.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return report


def _render_report(report: dict[str, Any]) -> str:
    delta = report.get("surface_delta") or {}
    lines = [
        "# Diff audit report",
        "",
        f"- **Base:** `{report.get('base')}`",
        f"- **Head:** `{report.get('head')}`",
        f"- **Changed files:** {len(report.get('changed_files') or [])}",
        "",
        "## Changed Solidity files",
        "",
        *[f"- `{item}`" for item in report.get("changed_files") or []],
        "",
        "## Storage / upgrade findings",
        "",
    ]
    storage = report.get("storage") or {}
    for file_name, result in storage.items():
        findings = (result or {}).get("findings") or []
        lines.append(f"### `{file_name}`")
        if not findings:
            lines.append("- no storage/gap/auth regression")
        for finding in findings:
            lines.append(
                f"- **{finding.get('severity', '?')} {finding.get('kind')}**: {finding.get('message')}"
            )
        lines.append("")
    lines.extend(
        [
            "## Surface delta",
            "",
            f"- New contracts: {', '.join(delta.get('new_contracts') or []) or 'none'}",
            f"- Removed contracts: {', '.join(delta.get('removed_contracts') or []) or 'none'}",
            f"- New entry points: {', '.join(delta.get('new_entry_points') or []) or 'none'}",
            f"- Removed entry points: {', '.join(delta.get('removed_entry_points') or []) or 'none'}",
            f"- New tainted sinks: {', '.join(delta.get('new_tainted_sinks') or []) or 'none'}",
            "",
            "## Modifier changes",
            "",
        ]
    )
    changes = delta.get("modifier_changes") or []
    if not changes:
        lines.append("- none")
    for item in changes:
        lines.append(
            f"- `{item['function']}` removed={item['removed'] or 'none'} added={item['added'] or 'none'}"
        )
    lines.extend(["", "## Targeted audit", "", f"- Status: `{report.get('audit', {}).get('status')}`", ""])
    return "\n".join(lines) + "\n"
