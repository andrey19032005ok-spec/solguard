"""Execution adapters used by the Centurion closed-loop orchestrator."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any


def tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def run_command(command: list[str], cwd: str | Path | None = None, timeout: int = 180) -> dict[str, Any]:
    try:
        completed = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return {
            "command": command,
            "returncode": completed.returncode,
            "stdout": completed.stdout[-12000:],
            "stderr": completed.stderr[-12000:],
            "timed_out": False,
        }
    except FileNotFoundError:
        return {"command": command, "returncode": 127, "stdout": "", "stderr": "tool not found", "timed_out": False}
    except subprocess.TimeoutExpired as error:
        return {
            "command": command,
            "returncode": 124,
            "stdout": (error.stdout or "")[-12000:] if isinstance(error.stdout, str) else "",
            "stderr": (error.stderr or "")[-12000:] if isinstance(error.stderr, str) else "",
            "timed_out": True,
        }


class StaticToolsRunner:
    """Runs optional Slither/Aderyn; absence is a skipped step, not a failure."""

    def __init__(self, timeout: int = 180):
        self.timeout = timeout

    def run(self, project_root: str | Path) -> dict[str, Any]:
        root = Path(project_root)
        result: dict[str, Any] = {}
        if tool_available("slither"):
            result["slither"] = run_command(["slither", str(root), "--json", "-"], root, self.timeout)
        else:
            result["slither"] = {"status": "skipped", "reason": "slither not installed"}
        if tool_available("aderyn"):
            result["aderyn"] = run_command(["aderyn", str(root)], root, self.timeout)
        else:
            result["aderyn"] = {"status": "skipped", "reason": "aderyn not installed"}
        return result


class ForgeExecutor:
    """Writes a temporary Foundry test and runs it with forge."""

    def __init__(self, project_root: str | Path, binary: str = "forge", timeout: int = 180):
        self.project_root = Path(project_root)
        self.binary = binary
        self.timeout = timeout

    @property
    def available(self) -> bool:
        return tool_available(self.binary)

    def run_test(self, source: str, name: str = "CenturionStress") -> dict[str, Any]:
        if not self.available:
            return {"status": "skipped", "reason": f"{self.binary} not installed", "passed": False}
        safe = re.sub(r"[^A-Za-z0-9_]", "_", name)
        test_dir = self.project_root / "test" / "centurion"
        test_dir.mkdir(parents=True, exist_ok=True)
        test_path = test_dir / f"{safe}.t.sol"
        test_path.write_text(source, encoding="utf-8")
        try:
            result = run_command(
                [self.binary, "test", "--match-path", str(test_path), "-vvvv"],
                self.project_root,
                self.timeout,
            )
        finally:
            try:
                test_path.unlink()
            except OSError:
                pass
        stdout = result.get("stdout", "")
        stderr = result.get("stderr", "")
        passed = result.get("returncode") == 0 and "[PASS]" in stdout
        failed = result.get("returncode") != 0 or "[FAIL]" in stdout
        compiler_error = stderr if ("Error:" in stderr or "Compiler run failed" in stdout) else ""
        result.update(
            status="passed" if passed else "failed" if failed else "unknown",
            passed=passed,
            compiler_error=compiler_error,
            trace=stdout[-8000:],
            test_path=str(test_path),
        )
        return result


class HalmosExecutor:
    def __init__(self, project_root: str | Path, binary: str = "halmos", timeout: int = 600):
        self.project_root = Path(project_root)
        self.binary = binary
        self.timeout = timeout

    @property
    def available(self) -> bool:
        return tool_available(self.binary)

    def run_symbolic(self, source: str, name: str = "CenturionSymbolic") -> dict[str, Any]:
        if not self.available:
            return {"status": "skipped", "reason": f"{self.binary} not installed"}
        safe = re.sub(r"[^A-Za-z0-9_]", "_", name)
        test_dir = self.project_root / "test" / "centurion"
        test_dir.mkdir(parents=True, exist_ok=True)
        test_path = test_dir / f"{safe}.t.sol"
        test_path.write_text(source, encoding="utf-8")
        try:
            result = run_command(
                [self.binary, "--root", str(self.project_root), "--contract", safe, "--loop", "66"],
                self.project_root,
                self.timeout,
            )
        finally:
            try:
                test_path.unlink()
            except OSError:
                pass
        result.update(
            status="passed" if result.get("returncode") == 0 else "failed",
            trace=(result.get("stdout", "") + result.get("stderr", ""))[-10000:],
        )
        return result
