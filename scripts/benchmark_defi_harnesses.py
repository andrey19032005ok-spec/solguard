"""Run DeFi harnesses against real vuln/safe fixtures (native + ERC-20)."""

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
from vuln_forge.core.test_harvester import discover_fixtures

FIXTURE = ROOT / "tests" / "fixtures" / "centurion" / "lib" / "forge-std" / "src" / "Test.sol"
CASES: dict[str, dict[str, object]] = {
    "cross_function_reentrancy": {
        "dir": ROOT / "benchmarks" / "defi" / "cross_function_reentrancy",
        "contract": "",
    },
    "read_only_reentrancy_oracle": {
        "dir": ROOT / "benchmarks" / "defi" / "read_only_reentrancy_oracle",
        "contract": "",
    },
    "dust_rounding": {
        "dir": ROOT / "benchmarks" / "exploits" / "cases" / "05_rounding",
        "contract": "",
        "dust": True,
    },
    "erc20_read_only": {
        "dir": ROOT / "benchmarks" / "defi" / "erc20_read_only",
        "contract": "Erc20HookVault",
    },
    "erc20_dust": {
        "dir": ROOT / "benchmarks" / "defi" / "erc20_math",
        "contract": "Erc20RoundingVault",
        "fixture": "Erc20Dust.t.sol",
        "dust": True,
    },
}


def prepare_project(source: Path, target: Path, fixture_source: str = "") -> Path:
    (target / "src").mkdir(parents=True)
    (target / "test").mkdir()
    (target / "lib" / "forge-std" / "src").mkdir(parents=True)
    shutil.copyfile(FIXTURE, target / "lib" / "forge-std" / "src" / "Test.sol")
    shutil.copyfile(source, target / "src" / "Target.sol")
    if fixture_source:
        fixture = source.parent / "test" / fixture_source
        if fixture.is_file():
            shutil.copyfile(fixture, target / "test" / fixture_source)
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
        for case, config in CASES.items():
            if case not in selected:
                continue
            case_dir = Path(config["dir"])  # type: ignore[arg-type]
            for variant in ("vuln", "safe"):
                project = prepare_project(
                    case_dir / f"{variant}.sol",
                    temp_root / f"{case}-{variant}",
                    str(config.get("fixture") or ""),
                )
                surface = collect_attack_surface(project)
                if surface.get("status") != "complete":
                    print(f"{case}/{variant}: surface failed: {surface}")
                    return 1
                fixtures = discover_fixtures(project) if config.get("fixture") else None
                result = run_defi_harnesses(
                    project,
                    surface,
                    fixtures=fixtures,
                    contract=str(config.get("contract") or ""),
                    out_dir=project / "centurion_output",
                    include_flashloan=True,
                    include_dust=bool(config.get("dust")),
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
