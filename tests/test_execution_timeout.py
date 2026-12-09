"""Execution adapter regression: wall-clock timeout and process-tree cleanup."""

from __future__ import annotations

import sys

from vuln_forge.core.execution import run_command


def test_run_command_timeout_returns_124() -> None:
    script = (
        "import subprocess, sys, time; "
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        "time.sleep(30)"
    )
    result = run_command([sys.executable, "-c", script], timeout=1)
    assert result["timed_out"] is True
    assert result["returncode"] == 124
