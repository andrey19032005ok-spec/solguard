"""Run the Stage 16.1 stateful invariant corpus with real Forge."""

from __future__ import annotations

import argparse
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vuln_forge.core.invariant_engine import run_stateful_invariants
from vuln_forge.core.surface_bridge import collect_attack_surface
from vuln_forge.core.vertical_classifier import classify_vertical

CASES = ("vuln", "safe")
FIXTURE = ROOT / "tests" / "fixtures" / "centurion" / "lib" / "forge-std" / "src" / "Test.sol"


def prepare_project(source: Path, target: Path) -> Path:
    (target / "src").mkdir(parents=True)
    (target / "test").mkdir(parents=True)
    forge_std = target / "lib" / "forge-std" / "src"
    forge_std.mkdir(parents=True)
    shutil.copyfile(FIXTURE, forge_std / "Test.sol")
    shutil.copyfile(source, target / "src" / "RewardVault.sol")
    (target / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\nlibs = ["lib"]\nsolc_version = "0.8.20"\n',
        encoding="utf-8",
    )
    (target / "remappings.txt").write_text(
        "forge-std/=lib/forge-std/src/\n", encoding="utf-8"
    )
    return target


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=64)
    parser.add_argument("--depth", type=int, default=16)
    parser.add_argument("--keep-artifacts", action="store_true")
    args = parser.parse_args()

    results: dict[str, dict] = {}
    with tempfile.TemporaryDirectory(prefix="centurion-invariants-") as temp:
        temp_root = Path(temp)
        for case in CASES:
            project = prepare_project(
                ROOT / "benchmarks" / "invariants" / f"{case}.sol",
                temp_root / case,
            )
            surface = collect_attack_surface(project)
            if surface.get("status") != "complete":
                print(f"{case}: surface failed: {surface}")
                return 1
            artifacts = (
                ROOT / "benchmarks" / "invariants" / "artifacts" / case
                if args.keep_artifacts
                else temp_root / "artifacts" / case
            )
            result = run_stateful_invariants(
                project,
                surface,
                classify_vertical(project),
                runs=args.runs,
                depth=args.depth,
                out_dir=artifacts,
            )
            results[case] = result
            print(
                f"{case}: status={result.get('status')} "
                f"broken={result.get('broken_invariant') or '-'} "
                f"sequence={len(result.get('sequence', []))}"
            )
            for line in result.get("sequence", []):
                print(f"  {line}")
            if result.get("reason"):
                print(f"  reason: {result['reason']}")

    vuln = results.get("vuln", {})
    safe = results.get("safe", {})
    ok = vuln.get("status") == "confirmed" and safe.get("status") == "passed"
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
