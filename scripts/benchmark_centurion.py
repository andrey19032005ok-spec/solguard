#!/usr/bin/env python3
"""Run the Centurion exploit corpus and compute Stage 14.2 metrics.

Each case directory contains ``vuln.sol``, ``safe.sol`` and ``meta.json``. The
script copies a case into a temporary Foundry project with the shared
``forge-std`` shim and runs the full five-step audit for both versions:

* Static Recall = expected SolGuard rule present on the vulnerable case.
* Static FPR = safe case emits any Critical/High SolGuard finding.
* Exploit Confirmation = vulnerable case ends with a confirmed adapter and a
  generated ``CenturionAttack.t.sol``.
* Safe Confirmation = safe case falsely produces a confirmed exploit.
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
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vuln_forge.core.orchestrator import run_closed_loop_audit

CASES_DIR = ROOT / "benchmarks" / "exploits" / "cases"
FIXTURE = ROOT / "tests" / "fixtures" / "centurion"
RESULTS = ROOT / "benchmarks" / "exploits" / "results.json"


def _copy_project(destination: Path, source: Path) -> None:
    shutil.copy2(FIXTURE / "foundry.toml", destination / "foundry.toml")
    shutil.copy2(FIXTURE / "remappings.txt", destination / "remappings.txt")
    shutil.copytree(FIXTURE / "lib", destination / "lib")
    (destination / "src").mkdir()
    shutil.copy2(source, destination / "src" / "Case.sol")


def _audit(project: Path, ai_provider: str, iterations: int) -> dict[str, Any]:
    return run_closed_loop_audit(
        project,
        execute=True,
        iterations=iterations,
        ai_provider=ai_provider,
        out_dir=project / "centurion_output",
        invariant_runs=8,
        invariant_depth=4,
    )


def _rules(result: dict[str, Any]) -> list[str]:
    findings = (result.get("steps") or [{}])[0].get("solguard", {}).get("findings", [])
    return sorted({str(item.get("rule_id")) for item in findings if item.get("rule_id")})


def _high_rules(result: dict[str, Any]) -> list[str]:
    findings = (result.get("steps") or [{}])[0].get("solguard", {}).get("findings", [])
    return sorted(
        {
            str(item.get("rule_id"))
            for item in findings
            if str(item.get("severity", "")).lower() in {"critical", "high"}
        }
    )


def _confirmed_adapters(result: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        item
        for item in result.get("confirmed", [])
        if item.get("kind") == "adapter" and item.get("status") == "confirmed"
    ]


def _run_case(
    case: Path,
    ai_provider: str,
    iterations: int,
    keep: bool,
) -> dict[str, Any]:
    meta = json.loads((case / "meta.json").read_text(encoding="utf-8"))
    base = Path(tempfile.mkdtemp(prefix=f"centurion-bench-{case.name}-"))
    try:
        vuln_project = base / "vuln"
        safe_project = base / "safe"
        vuln_project.mkdir()
        safe_project.mkdir()
        _copy_project(vuln_project, case / "vuln.sol")
        _copy_project(safe_project, case / "safe.sol")

        vuln = _audit(vuln_project, ai_provider, iterations)
        safe = _audit(safe_project, ai_provider, iterations)

        expected = set(meta.get("expected_rules", []))
        vuln_rules = _rules(vuln)
        safe_rules = _rules(safe)
        vuln_high = _high_rules(vuln)
        safe_high = _high_rules(safe)
        vuln_adapters = _confirmed_adapters(vuln)
        safe_adapters = _confirmed_adapters(safe)
        expected_confirmed = [
            item for item in vuln_adapters if item.get("rule") in expected
        ]
        result = {
            "id": meta["id"],
            "motive": meta.get("motive", ""),
            "expected_rules": sorted(expected),
            "vuln_rules": vuln_rules,
            "safe_rules": safe_rules,
            "static_hit": bool(expected & set(vuln_rules)),
            "static_false_positive": bool(safe_high),
            "safe_high_rules": safe_high,
            "confirmed_adapters": [
                {
                    "id": item.get("id"),
                    "rule": item.get("rule"),
                    "contract": item.get("contract"),
                    "function": item.get("function"),
                }
                for item in vuln_adapters
            ],
            "expected_confirmed": bool(expected_confirmed),
            "exploit_confirmed": bool(expected_confirmed),
            "safe_confirmed": bool(safe_adapters),
            "vuln_status": vuln.get("status"),
            "safe_status": safe.get("status"),
            "poc_generated": bool(vuln.get("poc")),
            "vuln_ai": (vuln.get("poc") or {}).get("ai", {}),
            "ai_filled": bool((vuln.get("poc") or {}).get("ai", {}).get("filled")),
            "safe_ai": (safe.get("poc") or {}).get("ai", {}),
        }
        if keep:
            destination = ROOT / "benchmarks" / "exploits" / "_runs" / meta["id"]
            if destination.exists():
                shutil.rmtree(destination)
            shutil.copytree(base, destination)
            result["kept"] = str(destination)
        return result
    finally:
        if not keep:
            shutil.rmtree(base, ignore_errors=True)


def _print_table(results: list[dict[str, Any]]) -> None:
    print(f"{'case':28} {'static':8} {'safeFP':8} {'exploit':8} {'safeExp':8} rules")
    for item in results:
        print(
            f"{item['id']:28} "
            f"{'HIT' if item['static_hit'] else 'MISS':8} "
            f"{'FP' if item['static_false_positive'] else 'ok':8} "
            f"{'PASS' if item['exploit_confirmed'] else 'no':8} "
            f"{'FP' if item['safe_confirmed'] else 'ok':8} "
            f"{','.join(item['vuln_rules']) or '-'}"
        )


def _metrics(results: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(results) or 1
    rule_counts = Counter()
    for item in results:
        if item["static_hit"]:
            for rule in item["expected_rules"]:
                if rule in item["vuln_rules"]:
                    rule_counts[rule] += 1
    return {
        "cases": len(results),
        "static_recall": sum(item["static_hit"] for item in results) / total,
        "static_false_positive_rate": sum(item["static_false_positive"] for item in results) / total,
        "exploit_confirmation_rate": sum(item["exploit_confirmed"] for item in results) / total,
        "safe_confirmation_rate": sum(item["safe_confirmed"] for item in results) / total,
        "ai_filled_cases": sum(item.get("ai_filled", False) for item in results),
        "rule_recall": dict(sorted(rule_counts.items())),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", action="append", default=[], help="case id (repeatable)")
    parser.add_argument("--ai-provider", default="auto", help="auto, ollama, gemini, deepseek, or empty")
    parser.add_argument("--no-ai", action="store_true", help="force deterministic adapters only")
    parser.add_argument("--iterations", type=int, default=1)
    parser.add_argument("--json-out", default=str(RESULTS))
    parser.add_argument("--keep", action="store_true", help="keep the generated projects")
    args = parser.parse_args(argv)

    ai_provider = "" if args.no_ai else args.ai_provider
    cases = sorted(path for path in CASES_DIR.iterdir() if (path / "meta.json").is_file())
    if args.case:
        selected = set(args.case)
        cases = [path for path in cases if path.name in selected or json.loads((path / "meta.json").read_text(encoding="utf-8"))["id"] in selected]
    if not cases:
        print(f"no benchmark cases under {CASES_DIR}", file=sys.stderr)
        return 2

    results = []
    for case in cases:
        print(f"running {case.name} ...", file=sys.stderr)
        results.append(_run_case(case, ai_provider, args.iterations, args.keep))

    _print_table(results)
    metrics = _metrics(results)
    payload = {
        "ai_provider": ai_provider or "disabled",
        "cases": results,
        "metrics": metrics,
    }
    output = Path(args.json_out)
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print()
    print(
        "metrics: "
        f"static_recall={metrics['static_recall']:.1%} "
        f"static_fpr={metrics['static_false_positive_rate']:.1%} "
        f"exploit_confirmation={metrics['exploit_confirmation_rate']:.1%} "
        f"safe_confirmation={metrics['safe_confirmation_rate']:.1%} "
        f"ai_filled={metrics['ai_filled_cases']}"
    )
    print(f"json: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
