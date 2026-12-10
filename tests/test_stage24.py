"""Stage 24: pipeline stability, scope-first parsing and verifier resilience."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from vuln_forge.core import orchestrator
from vuln_forge.core.contest_ledger import record_contest
from vuln_forge.core.low_level_scanner import scan_low_level_traps
from vuln_forge.core.math_props import extract_math_targets
from vuln_forge.core.scope import Scope
from vuln_forge.core.verify_poc import _compact_trace, verify_poc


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


class _FakeForge:
    available = True

    def run_test(self, source: str, name: str = "", **kwargs: object) -> dict:
        return {"status": "skipped", "reason": "fake forge"}

    def run_test_filtered(self, source: str, name: str = "", **kwargs: object) -> dict:
        return {"status": "skipped", "reason": "fake forge"}

    def run_invariant(self, source: str, name: str = "", **kwargs: object) -> dict:
        return {"status": "skipped", "reason": "fake forge"}


def _surface(name: str = "InScope") -> dict:
    return {
        "contracts": [
            {
                "name": name,
                "file": f"src/{name}.sol",
                "state_variables": [
                    {
                        "name": "total",
                        "visibility": "public",
                        "writers": [{"function": "set"}],
                        "readers": [{"function": "get"}],
                    }
                ],
                "entry_points": [
                    {
                        "function": "set",
                        "signature": "set(uint256)",
                        "payable": False,
                        "reasons": ["state_writer"],
                        "writes": ["total"],
                    }
                ],
                "access_control": {"privileged": [], "guards": [], "inline_auth": []},
            }
        ]
    }


def _project(tmp_path: Path) -> Path:
    project = tmp_path / "project"
    (project / "src").mkdir(parents=True)
    (project / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\n', encoding="utf-8"
    )
    (project / "src" / "InScope.sol").write_text(
        "pragma solidity ^0.8.20;\n"
        "contract InScope {\n"
        "    uint256 public total;\n"
        "    function set(uint256 value) external { total = value; }\n"
        "    function convertToShares(uint256 assets) external pure returns (uint256) { return assets; }\n"
        "}\n",
        encoding="utf-8",
    )
    (project / "src" / "OutOfScopeBroken.sol").write_text(
        "pragma solidity ^0.8.20;\n"
        "contract OutOfScopeBroken {\n"
        "    function broken( { }\n"
        "}\n",
        encoding="utf-8",
    )
    (project / "scope.txt").write_text("src/InScope.sol\n", encoding="utf-8")
    return project


def test_scope_filter_runs_before_parsing_and_handoff_survives_step4_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path)
    scope = Scope.from_file(project / "scope.txt", project)

    original_read = Path.read_text

    def guarded_read(self: Path, *args: object, **kwargs: object) -> str:
        if self.name == "OutOfScopeBroken.sol":
            raise AssertionError("out-of-scope file reached the parser")
        return original_read(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", guarded_read)
    assert scan_low_level_traps(project, scope=scope)["findings"] == []
    targets = extract_math_targets(project, scope=scope)
    assert all(item["file"] != "src/OutOfScopeBroken.sol" for item in targets)

    monkeypatch.setattr(
        orchestrator,
        "collect_attack_surface",
        lambda root, **kwargs: {"status": "complete", "report": _surface()},
    )
    monkeypatch.setattr(
        orchestrator,
        "run_defi_harnesses",
        lambda *args, **kwargs: {"status": "skipped", "reason": "test"},
    )
    monkeypatch.setattr(orchestrator, "medusa_available", lambda: False)

    def boom(*args: object, **kwargs: object) -> dict:
        raise RuntimeError("step-4 explosion")

    monkeypatch.setattr(orchestrator, "run_stateful_invariants", boom)
    out = tmp_path / "out"
    result = orchestrator.run_closed_loop_audit(
        project,
        execute=True,
        tools_runner=_FakeTools(),
        forge_runner=_FakeForge(),
        fuzzer="foundry",
        out_dir=out,
        scope_file=project / "scope.txt",
    )
    handoff = out / "agent_handoff"
    for name in ("SLICES.md", "CHAIN_CANDIDATES.md", "PAST_LESSONS.md"):
        assert (handoff / name).is_file(), name
    assert result["steps"][3]["invariant"]["status"] == "failed"
    assert "step-4 explosion" in result["steps"][3]["invariant"]["reason"]
    assert result["handoff"]["status"] == "handoff"


def test_verify_poc_compacts_long_trace_and_forwards_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    (project / "test").mkdir(parents=True)
    (project / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\n', encoding="utf-8"
    )
    poc = project / "LongTrace.t.sol"
    poc.write_text(
        "pragma solidity ^0.8.20;\n"
        'import {Test} from "forge-std/Test.sol";\n'
        "contract LongTrace is Test {\n"
        "    function test_long() public {\n"
        "        uint256 profit = 1e18;\n"
        '        emit log_named_uint("profit (wei)", profit);\n'
        '        assertGt(profit, 0, "profit");\n'
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    filler = "".join(f"    filler line {index}\n" for index in range(30_000))
    trace = (
        "Head line: setup\n"
        + filler
        + 'emit log_named_uint("profit (wei)", 1000000000000000000)\n'
        + filler
        + "[PASS] test_long() (gas: 12345)\n"
    )
    captured: dict[str, object] = {}

    def fake_run(command: list[str], cwd: Path, **kwargs: object) -> dict:
        captured.update(kwargs)
        return {
            "command": command,
            "returncode": 0,
            "stdout": trace,
            "stderr": "",
            "timed_out": False,
        }

    monkeypatch.setattr("vuln_forge.core.verify_poc.run_command", fake_run)
    result = verify_poc(
        project,
        poc,
        out_dir=project / "centurion_output" / "CONFIRMED_POCS",
        timeout=777,
    )
    assert captured["timeout"] == 777
    assert result["status"] == "confirmed", result
    assert len(result["trace"]) <= 220_000
    assert "[truncated]" in result["trace"]
    assert "Head line: setup" in result["trace"]
    assert "[PASS] test_long" in result["trace"]
    assert "[PASS]" in _compact_trace(trace, 5_000)


def test_compact_trace_keeps_emit_and_result_markers() -> None:
    lines = ["start\n"]
    lines.extend(f"noise {index}\n" for index in range(20_000))
    lines.append('emit log_named_uint("victim_loss_wei", 41)\n')
    lines.extend(f"more noise {index}\n" for index in range(20_000))
    lines.append("[FAIL] test_compact()\n")
    compact = _compact_trace("".join(lines), 10_000)
    assert len(compact) <= 10_000
    assert compact.startswith("start\n")
    assert "[truncated]" in compact
    assert "emit log_named_uint" in compact
    assert "[FAIL] test_compact()" in compact


def test_fuzzer_auto_without_optional_binaries_falls_back_to_foundry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    (project / "src").mkdir(parents=True)
    (project / "src" / "Empty.sol").write_text(
        "pragma solidity ^0.8.20; contract Empty { uint256 public total; }\n",
        encoding="utf-8",
    )
    (project / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\n', encoding="utf-8"
    )
    monkeypatch.setattr(
        orchestrator,
        "collect_attack_surface",
        lambda root, **kwargs: {"status": "complete", "report": {"contracts": []}},
    )
    monkeypatch.setattr(
        orchestrator,
        "run_defi_harnesses",
        lambda *args, **kwargs: {"status": "skipped", "reason": "test"},
    )
    monkeypatch.setattr(
        orchestrator,
        "run_stateful_invariants",
        lambda *args, **kwargs: {"status": "passed", "runner": "forge-invariant"},
    )
    monkeypatch.setattr(orchestrator, "medusa_available", lambda: False)
    monkeypatch.setattr(orchestrator.shutil, "which", lambda name: None)
    result = orchestrator.run_closed_loop_audit(
        project,
        execute=True,
        tools_runner=_FakeTools(),
        forge_runner=_FakeForge(),
        fuzzer="auto",
        out_dir=tmp_path / "out",
    )
    step4 = result["steps"][3]
    assert result["fuzzer"]["requested"] == "auto"
    assert result["fuzzer"]["effective"] == "foundry"
    assert "not a failure" in result["fuzzer"]["note"]
    assert step4["fuzzer"] == "foundry"
    assert step4["invariant"]["status"] == "passed"
    assert step4["status"] != "failed"


def test_preflight_rejects_non_foundry_project(tmp_path: Path) -> None:
    project = tmp_path / "algorand"
    (project / "src").mkdir(parents=True)
    (project / "src" / "App.algo").write_text("// not solidity", encoding="utf-8")
    result = orchestrator.run_closed_loop_audit(project, execute=False)
    assert result["status"] == "rejected"
    assert "Not a Solidity/Foundry project" in result["reason"]
    assert not (project / "centurion_output").exists()


def test_preflight_accepts_matching_commit_and_rejects_mismatch(tmp_path: Path) -> None:
    project = tmp_path / "project"
    (project / "src").mkdir(parents=True)
    (project / "src" / "Vault.sol").write_text(
        "pragma solidity ^0.8.20; contract Vault {}", encoding="utf-8"
    )
    (project / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\n', encoding="utf-8"
    )
    subprocess.run(["git", "init"], cwd=project, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "stage24@example.test"],
        cwd=project,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Stage 24"],
        cwd=project,
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "add", "."], cwd=project, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "fixture"],
        cwd=project,
        check=True,
        capture_output=True,
    )
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=project,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    matching = orchestrator.run_closed_loop_audit(
        project, execute=False, expected_commit=head[:12]
    )
    assert matching["status"] != "rejected", matching.get("reason")

    mismatch = orchestrator.run_closed_loop_audit(
        project, execute=False, expected_commit="0" * 40
    )
    assert mismatch["status"] == "rejected"
    assert "expected commit mismatch" in mismatch["reason"]


def test_record_contest_cli_accepts_immunefi(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from vuln_forge import cli

    history = tmp_path / "history"
    monkeypatch.setenv("SOLGUARD_HISTORY_DIR", str(history))
    project = tmp_path / "project"
    (project / "centurion_output").mkdir(parents=True)
    code = cli.main(
        [
            "record-contest",
            str(project),
            "--name",
            "ImmunefiTest",
            "--platform",
            "immunefi",
            "--types",
            "lending",
            "--json",
        ]
    )
    assert code == 0
    stored = json.loads((history / "contests.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert stored["platform"] == "immunefi"
    assert stored["hits"] == 0
