"""Certora command helper with explicit loop unrolling and no optimistic summaries."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any


def command(
    project_root: str | Path,
    contract: str,
    spec: str,
    loop_unroll: int = 4,
    extra: list[str] | None = None,
) -> list[str]:
    command = [
        "certoraRun",
        str(project_root),
        "--verify",
        f"{contract}:{spec}",
        "--prover_args",
        f"-optimisticSummary false -enableLoopUnroll {max(1, int(loop_unroll))}",
    ]
    if extra:
        command.extend(extra)
    return command


def run(
    project_root: str | Path,
    contract: str,
    spec: str,
    loop_unroll: int = 4,
    execute: bool = False,
) -> dict[str, Any]:
    command_line = command(project_root, contract, spec, loop_unroll)
    result: dict[str, Any] = {
        "command": command_line,
        "optimistic_summary": False,
        "loop_unroll": max(1, int(loop_unroll)),
        "executed": execute,
    }
    if execute:
        completed = subprocess.run(command_line, cwd=project_root, capture_output=True, text=True, timeout=1800)
        result.update(returncode=completed.returncode, stdout=completed.stdout[-8000:], stderr=completed.stderr[-8000:])
    return result
