"""Step 4 runs Halmos, Medusa and Forge through a single serial gate."""

from __future__ import annotations

import shutil
from pathlib import Path

from vuln_forge.core import orchestrator

ROOT = Path(__file__).resolve().parents[1]
SHIM = ROOT / "tests" / "fixtures" / "centurion" / "lib" / "forge-std" / "src" / "Test.sol"
ROUNDING = ROOT / "benchmarks" / "exploits" / "cases" / "05_rounding" / "vuln.sol"


class _Recorder:
    def __init__(self) -> None:
        self.events: list[str] = []
        self.active = 0
        self.max_active = 0

    def enter(self, name: str) -> None:
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        self.events.append(name)

    def leave(self) -> None:
        self.active -= 1


class _FakeHalmos:
    available = True

    def __init__(self, recorder: _Recorder) -> None:
        self.recorder = recorder

    def run_symbolic(self, source: str, name: str = "") -> dict:
        self.recorder.enter("halmos")
        try:
            return {"status": "passed", "trace": ""}
        finally:
            self.recorder.leave()


class _FakeForge:
    available = True

    def __init__(self, recorder: _Recorder) -> None:
        self.recorder = recorder

    def run_test(self, source: str, name: str = "", **kwargs: object) -> dict:
        self.recorder.enter("forge")
        try:
            return {"status": "skipped", "reason": "fake forge"}
        finally:
            self.recorder.leave()

    def run_test_filtered(self, source: str, name: str = "", **kwargs: object) -> dict:
        return self.run_test(source, name)

    def run_invariant(self, source: str, name: str = "", **kwargs: object) -> dict:
        return self.run_test(source, name)


class _FakeTools:
    def run(self, root: Path, **kwargs: object) -> dict:
        return {
            "solguard": {
                "status": "complete",
                "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0},
                "returncode": 0,
                "findings": [],
            }
        }


def _project(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "test").mkdir()
    (tmp_path / "lib" / "forge-std" / "src").mkdir(parents=True)
    shutil.copyfile(SHIM, tmp_path / "lib" / "forge-std" / "src" / "Test.sol")
    shutil.copyfile(ROUNDING, tmp_path / "src" / "VulnerableRounding.sol")
    (tmp_path / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\nlibs = ["lib"]\nsolc_version = "0.8.20"\n',
        encoding="utf-8",
    )
    (tmp_path / "remappings.txt").write_text(
        "forge-std/=lib/forge-std/src/\n", encoding="utf-8"
    )
    return tmp_path


def test_step4_serializes_halmos_medusa_forge(tmp_path: Path, monkeypatch) -> None:
    project = _project(tmp_path)
    recorder = _Recorder()
    monkeypatch.setattr(
        orchestrator,
        "collect_attack_surface",
        lambda root, **kwargs: {"status": "complete", "report": {"contracts": []}},
    )
    monkeypatch.setattr(
        orchestrator,
        "scan_low_level_traps",
        lambda root: {"summary": {"total": 0}, "findings": []},
    )
    monkeypatch.setattr(
        orchestrator,
        "run_defi_harnesses",
        lambda *args, **kwargs: {"status": "skipped", "reason": "test"},
    )
    monkeypatch.setattr(orchestrator, "medusa_available", lambda: True)
    monkeypatch.setattr(
        orchestrator,
        "run_medusa_fuzzing",
        lambda *args, **kwargs: (
            recorder.enter("medusa"),
            recorder.leave(),
            {"status": "skipped", "reason": "test"},
        )[-1],
    )
    monkeypatch.setattr(
        orchestrator,
        "run_stateful_invariants",
        lambda *args, **kwargs: (
            recorder.enter("invariants"),
            recorder.leave(),
            {"status": "passed"},
        )[-1],
    )
    orchestrator.run_closed_loop_audit(
        project,
        execute=True,
        tools_runner=_FakeTools(),
        forge_runner=_FakeForge(recorder),
        halmos_runner=_FakeHalmos(recorder),
        fuzzer="auto",
        out_dir=tmp_path / "out",
    )
    filtered = [event for event in recorder.events if event in {"halmos", "medusa", "invariants"}]
    assert filtered == ["halmos", "medusa", "invariants"]
    assert recorder.max_active == 1
