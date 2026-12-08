"""Run Stage 18.2 DeFi harnesses against real vuln/safe fixtures."""

from __future__ import annotations

import argparse
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vuln_forge.core.defi_harnesses import run_defi_harnesses
from vuln_forge.core.surface_bridge import collect_attack_surface
FIXTURE = ROOT / "tests" / "fixtures" / "centurion" / "lib" / "forge-std" / "src" / "Test.sol"
CASES = {
    "cross_function_reentrancy": ROOT / "benchmarks" / "defi" / "cross_function_reentrancy",
    "read_only_reentrancy_oracle": ROOT / "benchmarks" / "defi" / "read_only_reentrancy_oracle",
    "dust_rounding": ROOT / "benchmarks" / "exploits" / "cases" / "05_rounding",
}


def prepare_project(source: Path, target: Path) -> Path:
    (target / "src").mkdir(parents=True)
    (target / "test").mkdir()
    (target / "lib" / "forge-std" / "src").mkdir(parents=True)
    shutil.copyfile(FIXTURE, target / "lib" / "forge-std" / "src" / "Test.sol")
    shutil.copyfile(source, target / "src" / "Target.sol")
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
    parser.add_argument("--case", action="append", default=[])
    args = parser.parse_args()
    selected = set(args.case) if args.case else set(CASES)
    failures = 0
    with tempfile.TemporaryDirectory(prefix="centurion-defi-") as temp:
        temp_root = Path(temp)
        for case, case_dir in CASES.items():
            if case not in selected:
                continue
            for variant in ("vuln", "safe"):
                project = prepare_project(
                    case_dir / f"{variant}.sol",
                    temp_root / f"{case}-{variant}",
                )
                surface = collect_attack_surface(project)
                if surface.get("status") != "complete":
                    print(f"{case}/{variant}: surface failed: {surface}")
                    return 1
                result = run_defi_harnesses(
                    project,
                    surface,
                    out_dir=project / "centurion_output",
                    include_flashloan=True,
                    include_dust=case == "dust_rounding",
                )
                statuses = [item["status"] for item in result.get("harnesses", [])]
                print(
                    f"{case}/{variant}: status={result.get('status')} "
                    f"confirmed={result.get('confirmed')} refuted={result.get('refuted')} "
                    f"harnesses={statuses}"
                )
                if variant == "vuln" and result.get("confirmed", 0) == 0:
                    failures += 1
                if variant == "safe" and result.get("confirmed", 0) != 0:
                    failures += 1
    print("RESULT:", "PASS" if failures == 0 else "FAIL")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
