#!/usr/bin/env python3
"""Stage 19.1 real-world corpus runner.

Runs the full closed-loop audit on every `vuln.sol` / `safe.sol` pair and
reports honest recall, PoC confirmation and safe-noise metrics.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vuln_forge.core.orchestrator import run_closed_loop_audit

CORPUS = ROOT / "benchmarks" / "realworld"
FIXTURE = ROOT / "tests" / "fixtures" / "centurion"
RESULTS = CORPUS / "results.json"
SUMMARY = CORPUS / "SUMMARY.md"
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "clean": 4}


def _copy_project(destination: Path, source: Path) -> None:
    shutil.copy2(FIXTURE / "foundry.toml", destination / "foundry.toml")
    shutil.copy2(FIXTURE / "remappings.txt", destination / "remappings.txt")
    shutil.copytree(FIXTURE / "lib", destination / "lib")
    (destination / "src").mkdir()
    shutil.copy2(source, destination / "src" / "Case.sol")


def _audit(project: Path, ai_provider: str, runs: int) -> dict[str, Any]:
    return run_closed_loop_audit(
        project,
        execute=True,
        iterations=1,
        ai_provider=ai_provider,
        out_dir=project / "centurion_output",
        invariant_runs=runs,
        invariant_depth=max(8, min(32, runs // 4)),
    )


def _static_findings(result: dict[str, Any]) -> list[dict[str, Any]]:
    step1 = (result.get("steps") or [{}])[0]
    return list((step1.get("solguard") or {}).get("findings") or []) + list(
        step1.get("low_level_findings") or []
    )


def _static_rules(result: dict[str, Any]) -> list[str]:
    return sorted(
        {
            str(item.get("rule_id") or item.get("code") or "")
            for item in _static_findings(result)
            if item.get("rule_id") or item.get("code")
        }
    )


def _execution(result: dict[str, Any]) -> dict[str, bool]:
    confirmed = result.get("confirmed") or []
    step3 = (result.get("steps") or [{}, {}, {}])[2]
    step4 = (result.get("steps") or [{}, {}, {}, {}])[3]
    defi = ((step3.get("defi_harnesses") or {}).get("confirmed") or 0) > 0
    ai = ((step3.get("hypothesis_engine") or {}).get("confirmed") or 0) > 0
    invariant = (step4.get("invariant") or {}).get("status") == "confirmed"
    adapter = any(
        item.get("kind") == "adapter" and item.get("status") == "confirmed"
        for item in confirmed
    )
    return {"adapter": adapter, "stateful_invariant": invariant, "defi_harness": defi, "ai_hypothesis": ai}


def _safe_fp(result: dict[str, Any]) -> bool:
    if any(
        str(item.get("severity", "")).lower() in {"critical", "high", "medium"}
        for item in _static_findings(result)
    ):
        return True
    return any(_execution(result).values())


def _noise(result: dict[str, Any]) -> int:
    return len(_static_findings(result)) + sum(
        1 for value in _execution(result).values() if value
    )


def _expected(meta: dict[str, Any], result: dict[str, Any]) -> tuple[bool | None, bool | None, bool | None]:
    expected_rules = set(meta.get("expected_rules") or [])
    static_hit = bool(expected_rules & set(_static_rules(result))) if expected_rules else None
    expected_by = str(meta.get("expected_confirmed_by") or "none")
    execution = _execution(result)
    if expected_by == "static":
        execution_hit = None
    elif expected_by == "none":
        execution_hit = None
    elif expected_by in execution:
        execution_hit = execution[expected_by]
    else:
        execution_hit = any(execution.values())
    detected = None
    if meta.get("severity") != "clean":
        if static_hit is not None or execution_hit is not None:
            detected = bool(static_hit) or bool(execution_hit)
        elif expected_by == "none" and not expected_rules:
            # A real bug class with no expected rule/PoC is still a miss.
            detected = False
    return static_hit, execution_hit, detected


def _run_case(case: Path, ai_provider: str, runs: int, keep: bool) -> dict[str, Any]:
    meta = json.loads((case / "meta.json").read_text(encoding="utf-8"))
    base = Path(tempfile.mkdtemp(prefix=f"realworld-{case.name}-"))
    try:
        vuln_project = base / "vuln"
        safe_project = base / "safe"
        vuln_project.mkdir()
        safe_project.mkdir()
        _copy_project(vuln_project, case / "vuln.sol")
        _copy_project(safe_project, case / "safe.sol")
        vuln = _audit(vuln_project, ai_provider, runs)
        safe = _audit(safe_project, ai_provider, runs)
        static_hit, execution_hit, detected = _expected(meta, vuln)
        safe_execution = _execution(safe)
        safe_fp = _safe_fp(safe)
        result = {
            "id": meta["id"],
            "severity": meta["severity"],
            "attack_class": meta.get("attack_class", ""),
            "expected_rules": meta.get("expected_rules", []),
            "expected_confirmed_by": meta.get("expected_confirmed_by", "none"),
            "source_note": meta.get("source_note", ""),
            "loc": meta.get("loc", 0),
            "vuln_rules": _static_rules(vuln),
            "vuln_status": vuln.get("status"),
            "static_hit": static_hit,
            "execution_hit": execution_hit,
            "detected": detected,
            "execution_sources": _execution(vuln),
            "safe_rules": _static_rules(safe),
            "safe_status": safe.get("status"),
            "safe_execution": safe_execution,
            "safe_false_positive": safe_fp,
            "noise_findings": _noise(safe),
        }
        if keep:
            destination = CORPUS / "_runs" / meta["id"]
            if destination.exists():
                shutil.rmtree(destination)
            shutil.copytree(base, destination)
            result["kept"] = str(destination)
        return result
    finally:
        if not keep:
            shutil.rmtree(base, ignore_errors=True)


def _metrics(results: list[dict[str, Any]]) -> dict[str, Any]:
    case_denominator = [item for item in results if item["severity"] != "clean"]
    detection_cases = [item for item in case_denominator if item["detected"] is not None]
    by_severity: dict[str, dict[str, int]] = {}
    for item in detection_cases:
        bucket = by_severity.setdefault(item["severity"], {"total": 0, "hit": 0})
        bucket["total"] += 1
        bucket["hit"] += int(bool(item["detected"]))
    poc_cases = [
        item
        for item in case_denominator
        if item["expected_confirmed_by"] in {"adapter", "stateful_invariant", "defi_harness", "ai_hypothesis"}
    ]
    poc_sources = Counter()
    for item in results:
        for source, hit in item["execution_sources"].items():
            if hit:
                poc_sources[source] += 1
    safe_cases = [item for item in results]
    safe_fp = sum(1 for item in safe_cases if item["safe_false_positive"])
    safe_loc = sum(max(1, item["loc"]) for item in safe_cases)
    noise = sum(item["noise_findings"] for item in safe_cases)
    static_total = sum(
        1 for item in detection_cases if item["static_hit"] is not None
    )
    static_hits = sum(1 for item in detection_cases if item["static_hit"])
    execution_total = sum(
        1 for item in detection_cases if item["execution_hit"] is not None
    )
    execution_hits = sum(1 for item in detection_cases if item["execution_hit"])
    return {
        "cases": len(results),
        "recall": sum(1 for item in detection_cases if item["detected"]) / max(1, len(detection_cases)),
        "recall_by_severity": {
            severity: bucket["hit"] / max(1, bucket["total"])
            for severity, bucket in sorted(by_severity.items())
        },
        "static_recall": static_hits / max(1, static_total),
        "poc_confirmation_rate": sum(
            1 for item in poc_cases if item["execution_hit"]
        )
        / max(1, len(poc_cases)),
        "poc_by_source": dict(sorted(poc_sources.items())),
        "safe_cases": len(safe_cases),
        "safe_false_positive_rate": safe_fp / max(1, len(safe_cases)),
        "safe_noise_findings": noise,
        "safe_loc": safe_loc,
        "noise_budget_per_10k_loc": noise * 10_000 / max(1, safe_loc),
        "execution_recall": execution_hits / max(1, execution_total),
    }


def _summary(results: list[dict[str, Any]], metrics: dict[str, Any], ai_provider: str) -> str:
    lines = [
        "# Stage 19 real-world benchmark",
        "",
        f"- AI provider: `{ai_provider or 'disabled'}`",
        f"- Cases: **{metrics['cases']}**",
        f"- Overall recall: **{metrics['recall']:.1%}**",
        f"- Static recall: **{metrics['static_recall']:.1%}**",
        f"- PoC confirmation rate: **{metrics['poc_confirmation_rate']:.1%}**",
        f"- Safe FPR: **{metrics['safe_false_positive_rate']:.1%}**",
        f"- Noise budget: **{metrics['noise_budget_per_10k_loc']:.2f}** false findings / 10k safe LOC",
        "",
        "## Recall by severity",
        "",
        "| Severity | Recall |",
        "|---|---|",
    ]
    for severity, value in metrics["recall_by_severity"].items():
        lines.append(f"| {severity} | {value:.1%} |")
    lines.extend(
        [
            "",
            "## Per-case results",
            "",
            "| Case | Severity | Static | Execution | Detected | Safe FP | LOC |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    for item in results:
        static = "-" if item["static_hit"] is None else ("HIT" if item["static_hit"] else "MISS")
        execution = "-" if item["execution_hit"] is None else ("HIT" if item["execution_hit"] else "MISS")
        detected = "-" if item["detected"] is None else ("YES" if item["detected"] else "NO")
        lines.append(
            f"| {item['id']} | {item['severity']} | {static} | {execution} | {detected} | "
            f"{'FP' if item['safe_false_positive'] else 'ok'} | {item['loc']} |"
        )
    misses = [item for item in results if item["detected"] is False]
    lines.extend(["", "## Misses", ""])
    if not misses:
        lines.append("No missed expected detections in this run.")
    else:
        for item in misses:
            lines.append(
                f"- **{item['id']}** ({item['severity']}): expected `{item['expected_rules'] or item['expected_confirmed_by']}`; "
                f"static={item['static_hit']}, execution={item['execution_hit']}."
            )
    lines.extend(
        [
            "",
            "## PoC source counts",
            "",
            json.dumps(metrics["poc_by_source"], indent=2),
            "",
        ]
    )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-ai", action="store_true")
    parser.add_argument("--ai-provider", default="auto")
    parser.add_argument("--severity", action="append", default=[])
    parser.add_argument("--case", action="append", default=[])
    parser.add_argument("--runs", type=int, default=64)
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args(argv)
    ai_provider = "" if args.no_ai else args.ai_provider
    severity_filter = set(args.severity)
    if "high" in severity_filter:
        severity_filter |= {"critical", "high"}
    cases = sorted(path for path in CORPUS.iterdir() if (path / "meta.json").is_file())
    if args.case:
        cases = [path for path in cases if path.name in set(args.case)]
    if severity_filter:
        cases = [
            path
            for path in cases
            if json.loads((path / "meta.json").read_text(encoding="utf-8"))["severity"]
            in severity_filter
        ]
    if not cases:
        print("no real-world cases selected", file=sys.stderr)
        return 2
    results = []
    for case in cases:
        print(f"running {case.name} ...", file=sys.stderr)
        results.append(_run_case(case, ai_provider, args.runs, args.keep))
    metrics = _metrics(results)
    payload = {"ai_provider": ai_provider or "disabled", "metrics": metrics, "cases": results}
    RESULTS.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    SUMMARY.write_text(_summary(results, metrics, ai_provider), encoding="utf-8")
    print(
        json.dumps(metrics, indent=2, ensure_ascii=False)
    )
    print(f"json: {RESULTS}")
    print(f"summary: {SUMMARY}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
