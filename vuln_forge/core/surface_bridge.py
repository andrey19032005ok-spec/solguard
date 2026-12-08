"""Bridge the Rust ``solguard surface`` command into the Python loop."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vuln_forge.core.execution import find_solguard_binary, run_command


def collect_attack_surface(
    project_root: str | Path,
    contract: str = "",
    binary: str | Path | None = None,
    timeout: int = 180,
    scope_file: str | Path | None = None,
) -> dict[str, Any]:
    """Return a compact status/report wrapper; never fail the whole audit."""
    root = Path(project_root)
    resolved = Path(binary) if binary else find_solguard_binary()
    if resolved is None:
        return {"status": "skipped", "reason": "solguard binary not found"}
    command = [str(resolved), "surface", str(root), "--format", "json"]
    if contract:
        command.extend(["--contract", contract])
    if scope_file:
        command.extend(["--scope-file", str(scope_file)])
    result = run_command(command, root, timeout, max_chars=8_000_000)
    if result.get("timed_out"):
        return {
            "status": "failed",
            "reason": "solguard surface timed out",
            "command": command,
        }
    if result.get("returncode") != 0:
        return {
            "status": "failed",
            "returncode": result.get("returncode"),
            "stderr": str(result.get("stderr", ""))[-2000:],
            "command": command,
        }
    try:
        report = json.loads(str(result.get("stdout", "") or "{}"))
    except json.JSONDecodeError as error:
        return {
            "status": "failed",
            "reason": f"invalid surface JSON: {error}",
            "stderr": str(result.get("stderr", ""))[-2000:],
            "command": command,
        }
    return {
        "status": "complete",
        "summary": {
            "contracts": len(report.get("contracts", [])),
            "anomalies": len(report.get("anomalies", [])),
            "warnings": len(report.get("warnings", [])),
        },
        "report": report,
    }
