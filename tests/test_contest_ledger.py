"""Stage 23 contest ledger tests."""

from __future__ import annotations

import json
from pathlib import Path

from vuln_forge.core import contest_ledger


def _seed_history(tmp_path: Path) -> Path:
    history = tmp_path / "history"
    history.mkdir()
    contest_ledger.write_jsonl(
        history / "contests.jsonl",
        [
            {
                "id": "onlend-2026-12",
                "contest": "Onlend",
                "platform": "sherlock",
                "date": "2026-12",
                "protocol_types": ["lending", "multi_irm"],
                "repo_commit": "",
                "hits": 0,
                "missed": 0,
                "over_downgraded": 2,
                "dismissed": 0,
                "notes": "seed",
            }
        ],
    )
    contest_ledger.write_jsonl(
        history / "lessons.jsonl",
        [
            {
                "id": "onlend-h4-irm-pingpong",
                "contest": "Onlend",
                "platform": "sherlock",
                "protocol_types": ["lending", "multi_irm"],
                "outcome": "OVER_DOWNGRADED",
                "final_severity": "High",
                "code_signals": ["syncAccount", "idleLiquidity", "IRM"],
                "mechanic": "IRM ping-pong inflates phantom debt.",
                "why_failed": "single-step stop",
                "check_rule": "loop syncAccount at a fixed timestamp",
            },
            {
                "id": "onlend-h1-seize-rounding",
                "contest": "Onlend",
                "platform": "sherlock",
                "protocol_types": ["lending", "rounding"],
                "outcome": "OVER_DOWNGRADED",
                "final_severity": "Medium",
                "code_signals": ["_seizeCollateral", "previewWithdraw"],
                "mechanic": "seize rounding favors liquidator.",
                "why_failed": "gas-price downgrade",
                "check_rule": "spec violation stays Medium",
            },
        ],
    )
    return history


def test_history_dir_resolves_from_package_not_cwd(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("SOLGUARD_HISTORY_DIR", raising=False)
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    resolved = contest_ledger.history_dir()
    assert resolved == contest_ledger.PACKAGE_ROOT / "kb" / "history"
    pointer = tmp_path / "home" / ".solguard" / "history_dir.txt"
    assert pointer.is_file()
    assert pointer.read_text(encoding="utf-8").strip() == str(resolved.resolve())


def test_record_contest_parses_centurion_output(tmp_path: Path, monkeypatch) -> None:
    history = tmp_path / "history"
    monkeypatch.setenv("SOLGUARD_HISTORY_DIR", str(history))
    project = tmp_path / "project"
    output = project / "centurion_output"
    (output / "CONFIRMED_POCS").mkdir(parents=True)
    (output / "CONFIRMED_POCS" / "Attack.t.sol").write_text("// poc", encoding="utf-8")
    (output / "SUBMISSIONS").mkdir()
    (output / "SUBMISSIONS" / "report.md").write_text("# report", encoding="utf-8")
    (output / "LOW_QA").mkdir()
    (output / "LOW_QA" / "SECOND_PASS.md").write_text(
        "# Second pass\n"
        "- candidate A over-downgraded from High to Medium\n"
        "- dismissed oracle dust candidate\n",
        encoding="utf-8",
    )
    result = contest_ledger.record_contest(
        project, "Onlend", "sherlock", "lending,multi_irm"
    )
    record = result["record"]
    assert record["hits"] == 0
    assert result["confirmed_pocs"] == 1
    assert result["submissions"] == 1
    assert record["over_downgraded"] == 1
    assert record["dismissed"] == 1
    assert record["protocol_types"] == ["lending", "multi_irm"]
    assert (history / "contests.jsonl").is_file()
    stored = contest_ledger.read_jsonl(history / "contests.jsonl")
    assert len(stored) == 1 and stored[0]["contest"] == "Onlend"


def test_record_contest_counts_one_folder_with_three_files_once(
    tmp_path: Path, monkeypatch
) -> None:
    history = tmp_path / "history"
    monkeypatch.setenv("SOLGUARD_HISTORY_DIR", str(history))
    project = tmp_path / "project"
    poc_dir = project / "centurion_output" / "CONFIRMED_POCS" / "H1_finding"
    poc_dir.mkdir(parents=True)
    (poc_dir / "CenturionAttack.t.sol").write_text("// poc", encoding="utf-8")
    (poc_dir / "EXPORTED_REPORT.md").write_text("# report", encoding="utf-8")
    (poc_dir / "verification.json").write_text(
        json.dumps({"status": "confirmed", "judge": {"valid": True}}),
        encoding="utf-8",
    )
    result = contest_ledger.record_contest(
        project, "AlchemixV3", "immunefi", "lending,vault"
    )
    assert result["confirmed_pocs"] == 1
    assert result["submissions"] == 0
    assert result["record"]["hits"] == 0


def test_record_contest_keeps_postmortem_hits_on_refresh(
    tmp_path: Path, monkeypatch
) -> None:
    history = tmp_path / "history"
    monkeypatch.setenv("SOLGUARD_HISTORY_DIR", str(history))
    project = tmp_path / "project"
    (project / "centurion_output" / "CONFIRMED_POCS").mkdir(parents=True)
    first = contest_ledger.record_contest(project, "Refresh", "codehawks", "lending")
    assert first["record"]["hits"] == 0
    contest_ledger.postmortem(
        contest="Refresh",
        outcome="HIT",
        severity="High",
        lesson_id="refresh-hit",
    )
    second = contest_ledger.record_contest(project, "Refresh", "codehawks", "lending")
    assert second["record"]["hits"] == 1


def test_record_contest_rejects_unknown_platform(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    try:
        contest_ledger.record_contest(project, "Bad", "unknown-platform")
    except ValueError as error:
        assert "unsupported platform" in str(error)
    else:  # pragma: no cover - defensive
        raise AssertionError("unknown platform must be rejected")


def test_postmortem_deduplicates_and_recomputes_counters(
    tmp_path: Path, monkeypatch
) -> None:
    history = tmp_path / "history"
    monkeypatch.setenv("SOLGUARD_HISTORY_DIR", str(history))
    first = contest_ledger.postmortem(
        contest="LedgerTest",
        outcome="OVER_DOWNGRADED",
        severity="High",
        signals="syncAccount,IRM",
        mechanic="first mechanic",
        why_failed="first reason",
        rule="first rule",
        lesson_id="ledger-test-1",
    )
    assert first["created"] == 1
    second = contest_ledger.postmortem(
        contest="LedgerTest",
        outcome="OVER_DOWNGRADED",
        severity="Medium",
        signals="syncAccount",
        mechanic="updated mechanic",
        why_failed="updated reason",
        rule="updated rule",
        lesson_id="ledger-test-1",
    )
    assert second["created"] == 0
    assert second["updated"] == 1
    lessons = contest_ledger.read_jsonl(history / "lessons.jsonl")
    assert len(lessons) == 1
    assert lessons[0]["mechanic"] == "updated mechanic"
    contests = contest_ledger.read_jsonl(history / "contests.jsonl")
    assert contests[0]["over_downgraded"] == 1
    assert contests[0]["missed"] == 0


def test_postmortem_from_json_adds_batch(tmp_path: Path, monkeypatch) -> None:
    history = tmp_path / "history"
    monkeypatch.setenv("SOLGUARD_HISTORY_DIR", str(history))
    batch = tmp_path / "batch.json"
    batch.write_text(
        json.dumps(
            [
                {
                    "id": "batch-1",
                    "contest": "Batch",
                    "platform": "c4",
                    "protocol_types": ["rwa"],
                    "outcome": "MISSED",
                    "final_severity": "High",
                    "code_signals": ["nav"],
                    "mechanic": "m1",
                    "why_failed": "w1",
                    "check_rule": "r1",
                },
                {
                    "id": "batch-2",
                    "contest": "Batch",
                    "platform": "c4",
                    "protocol_types": ["rwa"],
                    "outcome": "HIT",
                    "final_severity": "Medium",
                    "code_signals": ["transferAgent"],
                    "mechanic": "m2",
                    "why_failed": "w2",
                    "check_rule": "r2",
                },
            ]
        ),
        encoding="utf-8",
    )
    result = contest_ledger.postmortem(from_json=batch)
    assert result["created"] == 2
    contests = contest_ledger.read_jsonl(history / "contests.jsonl")
    assert contests[0]["missed"] == 1
    assert contests[0]["hits"] == 1


def test_ledger_stats_show_verticals_and_recall(
    tmp_path: Path, monkeypatch
) -> None:
    history = _seed_history(tmp_path)
    monkeypatch.setenv("SOLGUARD_HISTORY_DIR", str(history))
    stats = contest_ledger.render_ledger_stats()
    text = stats["text"]
    assert "Onlend" in text
    assert "over_downgraded=2" in text
    assert "Overall recall: 0/2 (0.0%)" in text
    assert stats["rows"][0]["recall"] == 0.0


def test_past_lessons_rank_by_code_signals(tmp_path: Path) -> None:
    history = _seed_history(tmp_path)
    out = tmp_path / "handoff"
    result = contest_ledger.write_past_lessons_brief(
        out,
        ["lending"],
        ["syncAccount", "idleLiquidity", "IRM"],
        directory=history,
    )
    text = (out / "PAST_LESSONS.md").read_text(encoding="utf-8")
    assert result["status"] == "matched"
    assert "Упущенные и пере-пониженные" in text
    assert "[HISTORY:OVER_DOWNGRADED]" in text
    assert text.index("onlend-h4-irm-pingpong") < text.index(
        "onlend-h1-seize-rounding"
    )


def test_past_lessons_empty_creates_valid_file(tmp_path: Path) -> None:
    history = tmp_path / "history"
    history.mkdir()
    (history / "lessons.jsonl").write_text("", encoding="utf-8")
    out = tmp_path / "handoff"
    result = contest_ledger.write_past_lessons_brief(
        out, ["lending"], ["syncAccount"], directory=history
    )
    text = (out / "PAST_LESSONS.md").read_text(encoding="utf-8")
    assert result["status"] == "no-matches"
    assert "No matching past lessons yet" in text


def test_collect_scope_signals_from_surface() -> None:
    surface = {
        "contracts": [
            {
                "name": "LendingPool",
                "file": "src/LendingPool.sol",
                "entry_points": [{"function": "syncAccount", "signature": "syncAccount()"}],
                "state_variables": [
                    {
                        "name": "totalDebt",
                        "readers": [{"function": "getCurrentRate"}],
                        "writers": [{"function": "accrueInterest"}],
                    }
                ],
            }
        ]
    }
    types, signals = contest_ledger.collect_scope_signals(
        surface, {"primary": "erc4626_lending_stablecoin"}
    )
    assert "erc4626_lending_stablecoin" in types
    for expected in ("LendingPool", "LendingPool", "syncAccount", "totalDebt", "getCurrentRate"):
        assert expected in signals
