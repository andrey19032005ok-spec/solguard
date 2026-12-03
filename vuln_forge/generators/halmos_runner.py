"""Halmos runner with conservative loop bounds and no blind summarization."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any


def loop_bound(max_array_len: int) -> int:
    """Halmos needs at least max_array_len + 2 iterations for growth loops."""
    return max(0, int(max_array_len)) + 2


def command(
    project_root: str | Path,
    contract: str | None = None,
    max_array_len: int = 64,
    solver_timeout: int = 120000,
    extra: list[str] | None = None,
) -> list[str]:
    command = [
        "halmos",
        "--root",
        str(project_root),
        "--loop",
        str(loop_bound(max_array_len)),
        "--solver-timeout",
        str(solver_timeout),
    ]
    if contract:
        command.extend(["--contract", contract])
    if extra:
        command.extend(extra)
    return command


def run(
    project_root: str | Path,
    contract: str | None = None,
    max_array_len: int = 64,
    execute: bool = False,
    solver_timeout: int = 120000,
) -> dict[str, Any]:
    command_line = command(project_root, contract, max_array_len, solver_timeout)
    result: dict[str, Any] = {
        "command": command_line,
        "loop": loop_bound(max_array_len),
        "summaries": "review complex mulDiv/rounding helpers manually; no blind summarization",
        "executed": execute,
    }
    if execute:
        completed = subprocess.run(command_line, cwd=project_root, capture_output=True, text=True, timeout=solver_timeout * 2)
        result.update(
            returncode=completed.returncode,
            stdout=completed.stdout[-8000:],
            stderr=completed.stderr[-8000:],
        )
    return result
