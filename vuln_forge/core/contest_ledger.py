"""Stage 23 contest ledger and living lessons knowledge base.

The ledger is a small, git-backed JSONL store that records what happened in
every contest: found bugs (``HIT``), missed bugs (``MISSED``), valid bugs that
were over-downgraded (``OVER_DOWNGRADED``) and false positives
(``DISMISSED``).  The lesson cards are injected into every new audit as
``centurion_output/agent_handoff/PAST_LESSONS.md`` and into the Rust
``solguard_query_kb`` tool.

History resolution always starts from the installed ``vuln_forge`` package, so
commands work from any working directory (for example ``D:\\Audits\\...``).
``SOLGUARD_HISTORY_DIR`` overrides the directory.  On first use the module also
writes the resolved directory to ``%USERPROFILE%\\.solguard\\history_dir.txt``
so the globally installed ``solguard mcp`` binary can find it.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Any, Iterable

PACKAGE_ROOT = Path(__file__).resolve().parents[2]
HISTORY_DIR_ENV = "SOLGUARD_HISTORY_DIR"
CONTEST_FILE = "contests.jsonl"
LESSON_FILE = "lessons.jsonl"
PLATFORMS = ("sherlock", "c4", "cantina", "immunefi", "codehawks", "hats")
OUTCOMES = ("HIT", "MISSED", "OVER_DOWNGRADED", "DISMISSED")
OUTCOME_PRIORITY = {"MISSED": 0, "OVER_DOWNGRADED": 1, "HIT": 2, "DISMISSED": 3}
OUTCOME_WEIGHT = {"MISSED": 8, "OVER_DOWNGRADED": 6, "HIT": 2, "DISMISSED": 0}
SEVERITY_WEIGHT = {"critical": 8, "high": 5, "medium": 2, "low": 0, "info": 0}
TOP_LESSONS = 8
DISMISSED_WARNINGS = 2
SECTION_TITLES = {
    "MISSED": "Упущенные и пере-пониженные (`MISSED` / `OVER_DOWNGRADED`)",
    "OVER_DOWNGRADED": "Упущенные и пере-пониженные (`MISSED` / `OVER_DOWNGRADED`)",
    "HIT": "Рабочие векторы (`HIT`)",
    "DISMISSED": "Ложные срабатывания (`DISMISSED`)",
}
SECTION_ORDER = ("MISSED", "OVER_DOWNGRADED", "HIT", "DISMISSED")


def _home_dir() -> Path:
    value = os.environ.get("USERPROFILE") or os.environ.get("HOME")
    return Path(value).expanduser() if value else Path.home()


def _write_history_pointer(directory: Path) -> None:
    """Best-effort pointer used by the global Rust MCP binary."""
    target = _home_dir() / ".solguard" / "history_dir.txt"
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        text = str(directory.resolve())
        if not target.is_file() or target.read_text(encoding="utf-8", errors="replace").strip() != text:
            target.write_text(text + "\n", encoding="utf-8")
    except OSError:
        # A read-only home must never break an audit.
        pass


def history_dir(*, create: bool = True, write_pointer: bool = True) -> Path:
    """Resolve ``kb/history`` from the package root or ``SOLGUARD_HISTORY_DIR``."""
    override = os.environ.get(HISTORY_DIR_ENV)
    if override:
        directory = Path(override).expanduser().resolve()
        if directory.suffix.lower() == ".jsonl":
            directory = directory.parent
        write_pointer = False
    else:
        directory = PACKAGE_ROOT / "kb" / "history"
    if create:
        directory.mkdir(parents=True, exist_ok=True)
        for name in (CONTEST_FILE, LESSON_FILE):
            path = directory / name
            if not path.exists():
                path.write_text("", encoding="utf-8")
    if write_pointer and not override:
        _write_history_pointer(directory)
    return directory


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    records: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            records.append(value)
    return records


def write_jsonl(path: Path, records: Iterable[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "".join(
        json.dumps(record, ensure_ascii=False) + "\n" for record in records
    )
    path.write_text(text, encoding="utf-8")


def slugify(value: str, fallback: str = "lesson") -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", str(value).casefold()).strip("-")
    return slug or fallback


def _types(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        items = [str(item).strip() for item in value]
    else:
        items = [item.strip() for item in re.split(r"[,;]", str(value))]
    return [item for item in items if item]


def _count_files(directory: Path) -> int:
    if not directory.is_dir():
        return 0
    return sum(
        1
        for path in directory.rglob("*")
        if path.is_file() and not path.name.startswith(".")
    )


def _verified_poc_dirs(directory: Path) -> set[Path]:
    """Return unique confirmed-PoC folders (not individual .t.sol/.md/.json files)."""
    confirmed: set[Path] = set()
    if not directory.is_dir():
        return confirmed
    for verification in directory.rglob("verification.json"):
        try:
            payload = json.loads(verification.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if str(payload.get("status", "")).casefold() == "confirmed":
            confirmed.add(verification.parent.resolve())
    return confirmed


def _count_confirmed_pocs(directory: Path) -> int:
    """Count one finding once, even when it ships .t.sol + .md + .json."""
    if not directory.is_dir():
        return 0
    confirmed_dirs = _verified_poc_dirs(directory)
    if confirmed_dirs:
        return len(confirmed_dirs)
    # Flat layout without verification.json manifests: one unique .t.sol.
    flat = {
        path.resolve()
        for path in directory.rglob("*.t.sol")
        if path.is_file() and not path.name.startswith(".")
    }
    return len(flat)


def _count_submissions(directory: Path) -> int:
    """Count prepared findings, preferring one report per finding."""
    if not directory.is_dir():
        return 0
    reports = {
        path.resolve()
        for path in directory.rglob("*.md")
        if path.is_file() and not path.name.startswith(".")
    }
    if reports:
        return len(reports)
    return _count_files(directory)


def _validate_platform(platform: str) -> str:
    value = str(platform or "").strip().casefold()
    if value not in PLATFORMS:
        raise ValueError(
            f"unsupported platform {platform!r}; expected one of {', '.join(PLATFORMS)}"
        )
    return value


def _parse_second_pass(path: Path) -> dict[str, int]:
    counts = {"over_downgraded": 0, "dismissed": 0}
    if not path.is_file():
        return counts
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip().casefold()
        if not line or line.startswith("#"):
            continue
        if "dismiss" in line:
            counts["dismissed"] += 1
        elif "over-downgrad" in line or "over downgrad" in line:
            counts["over_downgraded"] += 1
        elif "downgrad" in line and ("high" in line or "medium" in line):
            counts["over_downgraded"] += 1
    return counts


def _git_commit(project: Path) -> str:
    try:
        completed = subprocess.run(
            ["git", "-C", str(project), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return completed.stdout.strip() if completed.returncode == 0 else ""


def _find_contest(
    records: list[dict[str, Any]], name: str, platform: str = ""
) -> dict[str, Any] | None:
    desired = slugify(name, fallback="contest")
    for record in records:
        if record.get("id") == desired:
            return record
    for record in records:
        if str(record.get("contest", "")).casefold() != name.casefold():
            continue
        if platform and str(record.get("platform", "")).casefold() != platform.casefold():
            continue
        return record
    return None


def remove_contest(
    name: str,
    *,
    directory: str | Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Remove one contest row by name/slug without touching other rows.

    Stage 25 uses this to prune the erroneous AlchemixV3 draft (a HEAD run)
    while preserving Onlend and Plether.  Lesson cards are never touched.
    """
    root = Path(directory) if directory else history_dir()
    path = root / CONTEST_FILE
    records = read_jsonl(path)
    desired = slugify(name, fallback="contest")
    kept: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    for record in records:
        contest = str(record.get("contest") or "")
        if (
            record.get("id") == desired
            or contest.casefold() == name.casefold()
            or slugify(contest, fallback="contest") == desired
        ):
            removed.append(record)
        else:
            kept.append(record)
    if not dry_run:
        write_jsonl(path, kept)
    return {
        "contest": name,
        "removed": len(removed),
        "kept": [str(record.get("contest") or record.get("id") or "") for record in kept],
        "removed_rows": removed,
        "path": str(path),
        "dry_run": dry_run,
    }


def record_contest(
    project_dir: str | Path,
    name: str,
    platform: str = "sherlock",
    protocol_types: Any = (),
    *,
    directory: str | Path | None = None,
) -> dict[str, Any]:
    """Parse ``centurion_output`` and upsert a draft contest record."""
    project = Path(project_dir).expanduser().resolve()
    if not project.exists():
        raise ValueError(f"project directory does not exist: {project}")
    platform = _validate_platform(platform)
    output = project / "centurion_output"
    if not output.is_dir() and project.name == "centurion_output":
        output = project
    confirmed = _count_confirmed_pocs(output / "CONFIRMED_POCS")
    submissions = _count_submissions(output / "SUBMISSIONS")
    second = _parse_second_pass(output / "LOW_QA" / "SECOND_PASS.md")
    types = _types(protocol_types)
    root = Path(directory) if directory else history_dir()
    contests_path = root / CONTEST_FILE
    records = read_jsonl(contests_path)
    existing = _find_contest(records, name, platform)
    if existing is None:
        record = {
            "id": slugify(name, fallback="contest"),
            "contest": name,
            "platform": platform,
            "date": date.today().strftime("%Y-%m"),
            "protocol_types": types,
            "repo_commit": _git_commit(project),
            # Draft before judging: never claim a hit from prepared PoCs.
            # Only ``postmortem`` may set real HIT counters.
            "hits": 0,
            "missed": 0,
            "over_downgraded": second["over_downgraded"],
            "dismissed": second["dismissed"],
            "notes": (
                f"Parsed {output}: confirmed_pocs={confirmed}, "
                f"submissions={submissions}, "
                f"second_pass_over_downgraded={second['over_downgraded']}, "
                f"second_pass_dismissed={second['dismissed']}."
            ),
        }
        records.append(record)
    else:
        record = existing
        record["platform"] = platform or record.get("platform", "")
        record["date"] = record.get("date") or date.today().strftime("%Y-%m")
        if types:
            record["protocol_types"] = sorted(
                {*_types(record.get("protocol_types")), *types}
            )
        record["repo_commit"] = record.get("repo_commit") or _git_commit(project)
        # Keep whatever postmortem decided; a draft refresh must not invent hits.
        record["over_downgraded"] = max(
            int(record.get("over_downgraded") or 0), second["over_downgraded"]
        )
        record["dismissed"] = max(
            int(record.get("dismissed") or 0), second["dismissed"]
        )
        record["notes"] = str(record.get("notes") or "").strip() or (
            f"Parsed {output}: confirmed_pocs={confirmed}, "
            f"submissions={submissions}."
        )
    write_jsonl(contests_path, records)
    return {
        "record": record,
        "history_dir": str(root),
        "confirmed_pocs": confirmed,
        "submissions": submissions,
        "second_pass": second,
        "path": str(contests_path),
    }


def _normalize_lesson(
    card: dict[str, Any], defaults: dict[str, Any], index: int
) -> dict[str, Any]:
    contest = str(card.get("contest") or defaults.get("contest") or "").strip()
    if not contest:
        raise ValueError("lesson card requires `contest`")
    outcome = str(card.get("outcome") or "").strip().upper().replace("-", "_")
    if outcome not in OUTCOMES:
        raise ValueError(
            f"invalid outcome {outcome!r}; expected one of {', '.join(OUTCOMES)}"
        )
    signals = _types(card.get("code_signals") or card.get("signals"))
    lesson_id = str(card.get("id") or "").strip()
    if not lesson_id:
        anchor = signals[0] if signals else outcome
        lesson_id = f"{slugify(contest, fallback='contest')}-{slugify(anchor, fallback=outcome)}"
        lesson_id = f"{lesson_id}-{index + 1}"
    severity = str(
        card.get("final_severity") or card.get("severity") or "Medium"
    ).strip()
    types = _types(card.get("protocol_types") or defaults.get("protocol_types"))
    platform = str(
        card.get("platform") or defaults.get("platform") or ""
    ).strip()
    if platform:
        platform = _validate_platform(platform)
    return {
        "id": lesson_id,
        "contest": contest,
        "platform": platform,
        "protocol_types": types,
        "outcome": outcome,
        "final_severity": severity,
        "code_signals": signals,
        "mechanic": str(card.get("mechanic") or "").strip(),
        "why_failed": str(card.get("why_failed") or card.get("why-failed") or "").strip(),
        "check_rule": str(card.get("check_rule") or card.get("rule") or "").strip(),
    }


def _recompute_contest(
    contest_name: str,
    lessons: list[dict[str, Any]],
    contests: list[dict[str, Any]],
) -> dict[str, Any]:
    cards = [
        card
        for card in lessons
        if str(card.get("contest", "")).casefold() == contest_name.casefold()
    ]
    counts = Counter(str(card.get("outcome", "")).upper() for card in cards)
    record = _find_contest(contests, contest_name, "")
    if record is None:
        record = {
            "id": slugify(contest_name, fallback="contest"),
            "contest": contest_name,
            "platform": str((cards[0] if cards else {}).get("platform", "")),
            "date": date.today().strftime("%Y-%m"),
            "protocol_types": sorted(
                {item for card in cards for item in _types(card.get("protocol_types"))}
            ),
            "repo_commit": "",
            "hits": 0,
            "missed": 0,
            "over_downgraded": 0,
            "dismissed": 0,
            "notes": "",
        }
        contests.append(record)
    record["hits"] = max(int(record.get("hits") or 0), counts.get("HIT", 0))
    record["missed"] = counts.get("MISSED", 0)
    record["over_downgraded"] = counts.get("OVER_DOWNGRADED", 0)
    record["dismissed"] = counts.get("DISMISSED", 0)
    if not _types(record.get("protocol_types")):
        record["protocol_types"] = sorted(
            {item for card in cards for item in _types(card.get("protocol_types"))}
        )
    if not record.get("platform"):
        record["platform"] = str((cards[0] if cards else {}).get("platform", ""))
    return record


def add_lessons(
    cards: Iterable[dict[str, Any]],
    *,
    defaults: dict[str, Any] | None = None,
    directory: str | Path | None = None,
) -> dict[str, Any]:
    """Upsert lesson cards by ``id`` and recompute affected contest counters."""
    defaults = defaults or {}
    root = Path(directory) if directory else history_dir()
    lessons_path = root / LESSON_FILE
    contests_path = root / CONTEST_FILE
    lessons = read_jsonl(lessons_path)
    contests = read_jsonl(contests_path)
    normalized: list[dict[str, Any]] = []
    created = 0
    updated = 0
    for index, card in enumerate(cards):
        if not isinstance(card, dict):
            raise ValueError("each lesson card must be a JSON object")
        lesson = _normalize_lesson(card, defaults, index)
        normalized.append(lesson)
    for lesson in normalized:
        existing_index = next(
            (i for i, card in enumerate(lessons) if card.get("id") == lesson["id"]),
            None,
        )
        if existing_index is None:
            lessons.append(lesson)
            created += 1
        else:
            lessons[existing_index] = lesson
            updated += 1
    touched: list[dict[str, Any]] = []
    seen: set[str] = set()
    for lesson in normalized:
        key = lesson["contest"].casefold()
        if key in seen:
            continue
        seen.add(key)
        touched.append(_recompute_contest(lesson["contest"], lessons, contests))
    write_jsonl(lessons_path, lessons)
    write_jsonl(contests_path, contests)
    return {
        "history_dir": str(root),
        "lessons_path": str(lessons_path),
        "contests_path": str(contests_path),
        "created": created,
        "updated": updated,
        "lessons": [lesson["id"] for lesson in normalized],
        "contests": touched,
    }


def postmortem(
    *,
    contest: str = "",
    outcome: str = "",
    severity: str = "Medium",
    signals: Any = (),
    mechanic: str = "",
    why_failed: str = "",
    rule: str = "",
    lesson_id: str = "",
    platform: str = "",
    protocol_types: Any = (),
    from_json: str | Path | None = None,
    directory: str | Path | None = None,
) -> dict[str, Any]:
    """Append or update one contest lesson (or a batch from ``--from-json``)."""
    defaults = {
        "contest": contest,
        "platform": platform,
        "protocol_types": _types(protocol_types),
    }
    if from_json:
        path = Path(from_json).expanduser()
        payload = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(payload, dict):
            cards = payload.get("lessons") or payload.get("cards") or [payload]
        elif isinstance(payload, list):
            cards = payload
        else:
            raise ValueError("--from-json must contain an object or an array of objects")
        if not isinstance(cards, list) or not all(isinstance(card, dict) for card in cards):
            raise ValueError("--from-json must contain lesson objects")
    else:
        if not contest:
            raise ValueError("postmortem requires --contest (or --from-json)")
        if not outcome:
            raise ValueError("postmortem requires --outcome (or --from-json)")
        card = {
            "id": lesson_id,
            "contest": contest,
            "platform": platform,
            "protocol_types": _types(protocol_types),
            "outcome": outcome,
            "final_severity": severity,
            "code_signals": _types(signals),
            "mechanic": mechanic,
            "why_failed": why_failed,
            "check_rule": rule,
        }
        cards = [card]
    return add_lessons(cards, defaults=defaults, directory=directory)


def _contest_rows() -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    root = history_dir()
    contests = read_jsonl(root / CONTEST_FILE)
    lessons = read_jsonl(root / LESSON_FILE)
    names = {str(record.get("contest", "")) for record in contests}
    names.update(str(card.get("contest", "")) for card in lessons)
    rows: list[dict[str, Any]] = []
    for name in sorted(name for name in names if name):
        record = _find_contest(contests, name, "") or {
            "contest": name,
            "platform": "",
            "protocol_types": [],
        }
        cards = [
            card
            for card in lessons
            if str(card.get("contest", "")).casefold() == name.casefold()
        ]
        counts = Counter(str(card.get("outcome", "")).upper() for card in cards)
        total = sum(counts.values())
        if total == 0:
            total = max(
                total,
                sum(
                    int(record.get(key) or 0)
                    for key in ("hits", "missed", "over_downgraded", "dismissed")
                ),
            )
        row = {
            "contest": name,
            "platform": str(record.get("platform", "")),
            "protocol_types": _types(record.get("protocol_types"))
            or sorted({item for card in cards for item in _types(card.get("protocol_types"))}),
            "total": total,
            "hits": counts.get("HIT", int(record.get("hits") or 0)),
            "missed": counts.get("MISSED", int(record.get("missed") or 0)),
            "over_downgraded": counts.get(
                "OVER_DOWNGRADED", int(record.get("over_downgraded") or 0)
            ),
            "dismissed": counts.get("DISMISSED", int(record.get("dismissed") or 0)),
        }
        row["recall"] = row["hits"] / total if total else 0.0
        rows.append(row)
    verticals: dict[str, Counter[str]] = {}
    for card in lessons:
        for vertical in _types(card.get("protocol_types")):
            verticals.setdefault(vertical, Counter())[
                str(card.get("outcome", "")).upper()
            ] += 1
    return rows, lessons, [
        {
            "vertical": vertical,
            "total": sum(counts.values()),
            **{outcome.lower(): counts.get(outcome, 0) for outcome in OUTCOMES},
        }
        for vertical, counts in sorted(verticals.items())
    ]


def render_ledger_stats() -> dict[str, Any]:
    rows, lessons, verticals = _contest_rows()
    total = sum(row["total"] for row in rows)
    hits = sum(row["hits"] for row in rows)
    lines = [
        "Contest                     Platform    Total  HIT  MISSED  OVER_DG  DISMISSED  Recall   Types",
        "-" * 104,
    ]
    for row in rows:
        lines.append(
            f"{row['contest'][:27]:<27} {row['platform'][:11]:<11} "
            f"{row['total']:>5} {row['hits']:>4} {row['missed']:>7} "
            f"{row['over_downgraded']:>8} {row['dismissed']:>10} "
            f"{row['recall']:>6.1%}   {', '.join(row['protocol_types']) or '-'}"
        )
    lines.extend(["", "Vertical breakdown:"])
    if verticals:
        for item in verticals:
            lines.append(
                f"  {item['vertical']:<20} total={item['total']} "
                f"hit={item['hit']} missed={item['missed']} "
                f"over_downgraded={item['over_downgraded']} "
                f"dismissed={item['dismissed']}"
            )
    else:
        lines.append("  (no lessons)")
    overall = hits / total if total else 0.0
    lines.extend(
        [
            "",
            f"Overall recall: {hits}/{total} ({overall:.1%}); "
            f"lessons={len(lessons)}; "
            f"over_downgraded={sum(row['over_downgraded'] for row in rows)}; "
            f"missed={sum(row['missed'] for row in rows)}; "
            f"dismissed={sum(row['dismissed'] for row in rows)}.",
        ]
    )
    return {
        "rows": rows,
        "verticals": verticals,
        "lessons": len(lessons),
        "overall_recall": overall,
        "text": "\n".join(lines),
    }


def _normalized(value: str) -> str:
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", str(value))
    return re.sub(r"[^a-z0-9]+", " ", text.casefold()).strip()


def collect_scope_signals(
    report: dict[str, Any] | None,
    classification: dict[str, Any] | None = None,
) -> tuple[list[str], list[str]]:
    """Collect protocol types and function/variable names from an audit surface."""
    types: set[str] = set()
    signals: set[str] = set()
    if isinstance(classification, dict):
        for key in ("primary", "primary_name", "archetype", "vertical", "name"):
            value = classification.get(key)
            if isinstance(value, str) and value.strip():
                types.add(value.strip())
    for contract in (report or {}).get("contracts", []) or []:
        if not isinstance(contract, dict):
            continue
        name = str(contract.get("name") or "").strip()
        if name:
            signals.add(name)
        file_name = str(contract.get("file") or "").strip()
        if file_name:
            signals.add(Path(file_name).stem)
        for entry in contract.get("entry_points", []) or []:
            if isinstance(entry, dict):
                for key in ("function", "signature"):
                    value = str(entry.get(key) or "").strip()
                    if value:
                        signals.add(value)
        for variable in contract.get("state_variables", []) or []:
            if isinstance(variable, dict):
                value = str(variable.get("name") or "").strip()
                if value:
                    signals.add(value)
                for group in ("readers", "writers"):
                    for item in variable.get(group, []) or []:
                        if isinstance(item, dict):
                            function = str(item.get("function") or "").strip()
                            if function:
                                signals.add(function)
        for function in contract.get("functions", []) or []:
            if isinstance(function, dict):
                value = str(function.get("name") or function.get("function") or "").strip()
            else:
                value = str(function).strip()
            if value:
                signals.add(value)
    return sorted(types), sorted(signals)


def rank_lessons(
    lessons: list[dict[str, Any]],
    protocol_types: Iterable[str] = (),
    code_signals: Iterable[str] = (),
) -> list[dict[str, Any]]:
    """Rank lesson cards by vertical and concrete code-signal overlap.

    Stage 25 scoring:
    * protocol-type match: +12 (exact) / +3 (scope-only);
    * code-signal match: +10 (function/variable/contract) / +2 (scope-only);
    * severity weight (Critical/High) and outcome weight (MISSED/
      OVER_DOWNGRADED) are added only after a real type or signal hit, so a
      high-severity card with no overlap cannot crowd out the Top-8.
    """
    type_blob = " ".join(_normalized(item) for item in protocol_types if str(item).strip())
    signal_blob = " ".join(_normalized(item) for item in code_signals if str(item).strip())
    scope_blob = f"{type_blob} {signal_blob}".strip()
    ranked: list[dict[str, Any]] = []
    for card in lessons:
        if not isinstance(card, dict):
            continue
        score = 0
        matched: list[str] = []
        matched_types: list[str] = []
        matched_code: list[str] = []
        for item in _types(card.get("protocol_types")):
            needle = _normalized(item)
            if not needle:
                continue
            if needle in type_blob:
                score += 12
                matched.append(item)
                matched_types.append(item)
            elif needle in scope_blob:
                score += 3
                matched.append(item)
                matched_types.append(item)
        for item in _types(card.get("code_signals")):
            needle = _normalized(item)
            if not needle:
                continue
            if needle in signal_blob:
                score += 10
                matched.append(item)
                matched_code.append(item)
            elif needle in scope_blob:
                score += 2
                matched.append(item)
                matched_code.append(item)
        if score <= 0:
            continue
        severity = str(card.get("final_severity") or "").strip().casefold()
        outcome = str(card.get("outcome") or "").upper()
        score += SEVERITY_WEIGHT.get(severity, 0)
        score += OUTCOME_WEIGHT.get(outcome, 0)
        if matched_code:
            score += 2 * min(len(set(matched_code)), 3)
        enriched = dict(card)
        enriched["_score"] = score
        enriched["_matched"] = sorted(set(matched))
        enriched["_matched_types"] = sorted(set(matched_types))
        enriched["_matched_code"] = sorted(set(matched_code))
        enriched["_signal_matches"] = len(set(matched_code))
        ranked.append(enriched)
    ranked.sort(
        key=lambda card: (
            -int(card.get("_score", 0)),
            OUTCOME_PRIORITY.get(str(card.get("outcome", "")).upper(), 9),
            -int(card.get("_signal_matches", 0)),
            str(card.get("id", "")),
        )
    )
    return ranked


def _one_line(value: Any) -> str:
    return " ".join(str(value or "").split())


def _render_past_lessons(
    selected: list[dict[str, Any]],
    protocol_types: Iterable[str],
    code_signals: Iterable[str],
    history: Path,
    total_lessons: int,
    *,
    warnings: list[dict[str, Any]] | None = None,
    top_n: int = TOP_LESSONS,
) -> str:
    warnings = warnings or []
    lines = [
        "# Past Lessons — Contest History Brief",
        "",
        f"- History source: `{history}`",
        f"- Lessons in ledger: {total_lessons}",
        f"- Scope protocol types: {', '.join(protocol_types) or '(not classified)'}",
        f"- Scope code signals: {', '.join(list(code_signals)[:40]) or '(none)'}",
        f"- Selection: Top-{top_n} by relevance "
        f"(protocol types + concrete code signals + Critical/High + MISSED/OVER_DOWNGRADED)",
        "",
    ]
    if not selected and not warnings:
        lines.extend(
            [
                "No matching past lessons yet.",
                "",
                "Continue with the written specification and the standard escalation loop; "
                "add a postmortem after the contest results so the next audit can learn from it.",
                "",
            ]
        )
        return "\n".join(lines)
    if selected:
        lines.append(
            f"Selected {len(selected)} lesson(s) for this scope, ordered by score. Treat "
            "`MISSED`/`OVER_DOWNGRADED` cards as mandatory checks before closing or "
            "downgrading a candidate."
        )
        lines.append("")
        rendered_sections: set[str] = set()
        for outcome in SECTION_ORDER:
            cards = [
                card
                for card in selected
                if str(card.get("outcome", "")).upper() == outcome
            ]
            if not cards:
                continue
            title = SECTION_TITLES[outcome]
            if title in rendered_sections:
                continue
            rendered_sections.add(title)
            group = (
                [
                    card
                    for card in selected
                    if str(card.get("outcome", "")).upper()
                    in ("MISSED", "OVER_DOWNGRADED")
                ]
                if outcome == "MISSED"
                else cards
            )
            lines.extend([f"## {title}", ""])
            if outcome == "MISSED":
                for card in group:
                    lines.extend(_render_lesson(card))
            else:
                for card in cards:
                    lines.extend(_render_lesson(card))
    if warnings:
        lines.extend(
            [
                "## DISMISSED warnings (do not resubmit without a new exploit path)",
                "",
                "These cards matched concrete scope signals but were dismissed by a judge. "
                "Read the exact reason before spending a slot on the same pattern.",
                "",
            ]
        )
        for card in warnings:
            lines.extend(_render_lesson(card))
    return "\n".join(lines).rstrip() + "\n"


def _render_lesson(card: dict[str, Any]) -> list[str]:
    outcome = str(card.get("outcome", "")).upper()
    severity = _one_line(card.get("final_severity")) or "n/a"
    contest = _one_line(card.get("contest")) or "unknown"
    score = int(card.get("_score", 0))
    title = (
        f"### [HISTORY:{outcome}] {card.get('id', 'lesson')} — {contest} "
        f"({severity}, score {score})"
    )
    signals = ", ".join(f"`{item}`" for item in _types(card.get("code_signals")))
    matched = ", ".join(_types(card.get("_matched")))
    matched_code = ", ".join(_types(card.get("_matched_code")))
    matched_types = ", ".join(_types(card.get("_matched_types")))
    lines = [title, ""]
    if signals:
        lines.append(f"- **Code signals:** {signals}")
    if matched:
        lines.append(f"- **Matched on:** {matched}")
    if matched_code:
        lines.append(f"- **Matched code signals:** {matched_code}")
    if matched_types:
        lines.append(f"- **Matched protocol types:** {matched_types}")
    lines.append(f"- **Score:** {score}")
    lines.append(f"- **Mechanic:** {_one_line(card.get('mechanic')) or 'n/a'}")
    lines.append(
        f"- **Why it was missed or downgraded:** "
        f"{_one_line(card.get('why_failed')) or 'n/a'}"
    )
    lines.append(f"- **Audit rule:** {_one_line(card.get('check_rule')) or 'n/a'}")
    lines.append("")
    return lines


def write_past_lessons_brief(
    out_dir: str | Path,
    protocol_types: Iterable[str] = (),
    code_signals: Iterable[str] = (),
    *,
    directory: str | Path | None = None,
    top_n: int = TOP_LESSONS,
    dismissed_warnings: int = DISMISSED_WARNINGS,
) -> dict[str, Any]:
    """Write a sharp Top-8 ``PAST_LESSONS.md`` into an agent-handoff directory."""
    history = Path(directory) if directory else history_dir()
    lessons = read_jsonl(history / LESSON_FILE)
    types = _types(list(protocol_types))
    signals = _types(list(code_signals))
    ranked = rank_lessons(lessons, types, signals)
    active = [
        card
        for card in ranked
        if str(card.get("outcome", "")).upper() != "DISMISSED"
    ]
    selected = active[: max(1, int(top_n))]
    warnings = [
        card
        for card in ranked
        if str(card.get("outcome", "")).upper() == "DISMISSED"
        and int(card.get("_signal_matches", 0)) > 0
    ][: max(0, int(dismissed_warnings))]
    destination = Path(out_dir)
    destination.mkdir(parents=True, exist_ok=True)
    path = destination / "PAST_LESSONS.md"
    path.write_text(
        _render_past_lessons(
            selected,
            types,
            signals,
            history,
            len(lessons),
            warnings=warnings,
            top_n=max(1, int(top_n)),
        ),
        encoding="utf-8",
    )
    return {
        "path": str(path),
        "history_dir": str(history),
        "total_lessons": len(lessons),
        "matched": len(ranked),
        "selected": [str(card.get("id", "")) for card in selected],
        "dismissed_warnings": [str(card.get("id", "")) for card in warnings],
        "scores": {
            str(card.get("id", "")): int(card.get("_score", 0))
            for card in [*selected, *warnings]
        },
        "status": "matched" if selected or warnings else "no-matches",
    }
