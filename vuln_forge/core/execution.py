"""Execution adapters used by the Centurion closed-loop orchestrator."""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
from pathlib import Path
from typing import Any


def tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def _kill_process_tree(process: subprocess.Popen[str]) -> None:
    """Kill the process and all children (Halmos starts solver children)."""
    if process.poll() is not None:
        return
    if os.name == "nt":
        # subprocess.run(timeout=...) only terminates the parent on Windows.
        # Halmos/z3 children would survive and keep the machine busy.
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(process.pid)],
                capture_output=True,
                text=True,
                timeout=15,
            )
        except Exception:  # noqa: BLE001 - best effort cleanup
            try:
                process.kill()
            except Exception:
                pass
    else:
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
        except Exception:  # noqa: BLE001 - best effort cleanup
            try:
                process.kill()
            except Exception:
                pass


def run_command(
    command: list[str],
    cwd: str | Path | None = None,
    timeout: int = 180,
    max_chars: int = 12000,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    process_env = None
    if env:
        process_env = {**os.environ, **env}
    try:
        kwargs: dict[str, Any] = {}
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True
        process = subprocess.Popen(
            command,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=process_env,
            **kwargs,
        )
    except FileNotFoundError:
        return {
            "command": command,
            "returncode": 127,
            "stdout": "",
            "stderr": "tool not found",
            "timed_out": False,
        }
    try:
        stdout, stderr = process.communicate(timeout=timeout)
        return {
            "command": command,
            "returncode": process.returncode,
            # ``max_chars <= 0`` keeps the full trace so the caller can apply
            # a loss-aware compaction (verify-poc) instead of losing the head.
            "stdout": (stdout or "") if max_chars <= 0 else (stdout or "")[-max_chars:],
            "stderr": (stderr or "")[-12000:],
            "timed_out": False,
        }
    except subprocess.TimeoutExpired:
        _kill_process_tree(process)
        try:
            stdout, stderr = process.communicate(timeout=10)
        except Exception:  # noqa: BLE001 - process already gone
            stdout, stderr = "", ""
        return {
            "command": command,
            "returncode": 124,
            "stdout": (stdout or "")[-max_chars:],
            "stderr": (stderr or "")[-12000:],
            "timed_out": True,
        }


def find_solguard_binary() -> Path | None:
    explicit = os.environ.get("SOLGUARD_BIN")
    if explicit and Path(explicit).is_file():
        return Path(explicit)
    root = Path(__file__).resolve().parents[2]
    suffix = ".exe" if os.name == "nt" else ""
    for profile in ("release", "debug"):
        candidate = root / "target" / profile / f"solguard{suffix}"
        if candidate.is_file():
            return candidate
    found = shutil.which("solguard")
    return Path(found) if found else None


class StaticToolsRunner:
    """Runs the SolGuard binary instead of external Slither/Aderyn.

    The Centurion KB/classifier/low-level scanner remains in Python, but the
    semantic Solidity pass is delegated to `solguard scan --profile audit`.
    """

    def __init__(self, timeout: int = 180, binary: str | Path | None = None):
        self.timeout = timeout
        self.binary = Path(binary) if binary else None

    def run(
        self,
        project_root: str | Path,
        scope_file: str | Path | None = None,
    ) -> dict[str, Any]:
        root = Path(project_root)
        binary = self.binary or find_solguard_binary()
        if binary is None:
            return {"solguard": {"status": "skipped", "reason": "solguard binary not found"}}
        command = [str(binary), "scan", str(root), "--profile", "audit", "--format", "json"]
        if scope_file:
            command.extend(["--scope-file", str(scope_file)])
        result = run_command(
            command,
            root,
            self.timeout,
            max_chars=2_000_000,
        )
        parsed: dict[str, Any] | None = None
        try:
            parsed = json.loads(result.get("stdout", "") or "{}")
        except Exception:
            parsed = None
        result["status"] = "complete" if parsed is not None else "failed"
        if parsed is not None:
            result["report"] = parsed
            result["summary"] = parsed.get("summary", {})
            result["findings"] = parsed.get("findings", [])
        return {"solguard": result}


class ForgeExecutor:
    """Writes a temporary Foundry test and runs it with forge."""

    def __init__(self, project_root: str | Path, binary: str = "forge", timeout: int = 180):
        self.project_root = Path(project_root)
        self.binary = binary
        self.timeout = timeout

    @property
    def available(self) -> bool:
        return tool_available(self.binary)

    def run_test(
        self,
        source: str,
        name: str = "CenturionStress",
        *,
        match_contract: str | None = None,
        match_test: str | None = None,
    ) -> dict[str, Any]:
        return self._run(
            source,
            name,
            match_contract=match_contract,
            match_test=match_test,
        )

    def run_test_filtered(
        self,
        source: str,
        name: str = "CenturionStress",
        *,
        match_contract: str | None = None,
        match_test: str | None = None,
    ) -> dict[str, Any]:
        return self.run_test(
            source,
            name,
            match_contract=match_contract,
            match_test=match_test,
        )

    def run_invariant(
        self,
        source: str,
        name: str = "CenturionInvariant",
        *,
        runs: int = 256,
        depth: int = 32,
    ) -> dict[str, Any]:
        return self._run(
            source,
            name,
            match_contract="CenturionInvariant",
            match_test="^invariant_",
            env={
                "FOUNDRY_INVARIANT_RUNS": str(runs),
                "FOUNDRY_INVARIANT_DEPTH": str(depth),
            },
            timeout=max(self.timeout, 300),
        )

    def _run(
        self,
        source: str,
        name: str = "CenturionStress",
        *,
        match_contract: str | None = None,
        match_test: str | None = None,
        env: dict[str, str] | None = None,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        if not self.available:
            return {"status": "skipped", "reason": f"{self.binary} not installed", "passed": False}
        safe = re.sub(r"[^A-Za-z0-9_]", "_", name)
        test_dir = self.project_root / "test" / "centurion"
        test_dir.mkdir(parents=True, exist_ok=True)
        test_path = test_dir / f"{safe}.t.sol"
        test_path.write_text(source, encoding="utf-8")
        command = [
            self.binary,
            "test",
            "--match-path",
            str(test_path),
            "-j",
            "4",
            "-vvvv",
        ]
        if match_contract:
            command.extend(["--match-contract", match_contract])
        if match_test:
            command.extend(["--match-test", match_test])
        try:
            result = run_command(
                command,
                self.project_root,
                timeout or self.timeout,
                max_chars=200_000,
                env=env,
            )
        finally:
            try:
                test_path.unlink()
            except OSError:
                pass
        stdout = result.get("stdout", "")
        stderr = result.get("stderr", "")
        compiler_error = stderr if ("Error:" in stderr or "Compiler run failed" in stdout or "Compiler run failed" in stderr) else ""
        if compiler_error:
            status = "compiler_error"
        elif "[SKIP]" in stdout and "[FAIL]" not in stdout:
            status = "skipped"
        elif result.get("returncode") == 0 and (
            "[PASS]" in stdout
            or "Suite result: ok" in stdout
            or "tests passed" in stdout
        ):
            status = "passed"
        elif result.get("returncode") != 0 or "[FAIL]" in stdout:
            status = "failed"
        else:
            status = "unknown"
        result.update(
            status=status,
            passed=status == "passed",
            compiler_error=compiler_error,
            trace=stdout[-8000:],
            test_path=str(test_path),
        )
        return result


class HalmosExecutor:
    """Run Halmos 0.2.0 with bounded loops and a hard wall-clock timeout."""

    def __init__(self, project_root: str | Path, binary: str = "halmos", timeout: int = 60):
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
        command = [
            self.binary,
            "--root",
            str(self.project_root),
            "--contract",
            safe,
            "--loop",
            "2",
            "--solver-timeout-assertion",
            "10000",
            "--solver-timeout-branching",
            "1000",
            "--solver-max-memory",
            "3072",
            "--solver-threads",
            "4",
            "--early-exit",
        ]
        try:
            result = run_command(
                command,
                self.project_root,
                self.timeout,
                max_chars=200_000,
                # Foundry 1.10 rewrites ``new Contract()`` into the
                # deployCode cheatcode. Halmos does not support that
                # cheatcode, so force native CREATE during the Halmos build.
                env={"FOUNDRY_DYNAMIC_TEST_LINKING": "false"},
            )
        finally:
            try:
                test_path.unlink()
            except OSError:
                pass
        trace = (result.get("stdout", "") + "\n" + result.get("stderr", "")).strip()
        if result.get("timed_out"):
            status = "timeout"
        elif "[FAIL]" in trace:
            status = "failed"
        elif "[PASS]" in trace and result.get("returncode") == 0:
            status = "passed"
        else:
            status = "failed" if result.get("returncode") != 0 else "unknown"
        counterexample = ""
        match = re.search(
            r"(?:Counterexample|counterexample|Model)\s*:\s*(.+)",
            trace,
            re.IGNORECASE,
        )
        if match:
            counterexample = match.group(1).strip()[:4000]
        result.update(
            status=status,
            passed=status == "passed",
            trace=trace[-20000:],
            counterexample=counterexample,
        )
        return result
