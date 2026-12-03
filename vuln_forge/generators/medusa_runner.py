"""Medusa runner helpers for Centurion optimization mode."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any


DEFAULT_CONFIG = {
    "fuzzing": {
        "workers": 4,
        "testLimit": 100000,
        "timeout": 0,
        "seqLen": 200,
        "shrinkLimit": 5000,
        "coverage": True,
        "optimization": True,
    },
    "compilation": {"platform": "foundry"},
    "targetContracts": [],
}


def build_config(
    project_root: str | Path,
    target_contract: str = "CenturionHandler",
    test_limit: int = 100000,
    seq_len: int = 200,
) -> dict[str, Any]:
    config = json.loads(json.dumps(DEFAULT_CONFIG))
    config["fuzzing"]["testLimit"] = test_limit
    config["fuzzing"]["seqLen"] = seq_len
    config["targetContracts"] = [target_contract]
    config["projectRoot"] = str(Path(project_root))
    return config


def write_config(config: dict[str, Any], path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    return target


def command(project_root: str | Path, config_path: str | Path, timeout: int | None = None) -> list[str]:
    command = ["medusa", "fuzz", "--config", str(config_path)]
    if timeout:
        command.extend(["--timeout", str(timeout)])
    return command


def run(
    project_root: str | Path,
    config_path: str | Path,
    execute: bool = False,
    timeout: int | None = None,
) -> dict[str, Any]:
    config = build_config(project_root)
    path = write_config(config, config_path)
    command_line = command(project_root, path, timeout)
    result: dict[str, Any] = {"command": command_line, "config": str(path), "executed": execute}
    if execute:
        completed = subprocess.run(command_line, cwd=project_root, capture_output=True, text=True, timeout=timeout)
        result.update(
            returncode=completed.returncode,
            stdout=completed.stdout[-8000:],
            stderr=completed.stderr[-8000:],
        )
    return result
