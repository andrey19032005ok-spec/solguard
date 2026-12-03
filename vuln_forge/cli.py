"""Command line entry point for the Centurion Python suite."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from vuln_forge.core.invariant_gen import generate_invariant_suite
from vuln_forge.core.low_level_scanner import scan_low_level_traps
from vuln_forge.core.vertical_classifier import classify_vertical


def _print(payload: object, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(payload)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vuln_forge", description="Centurion security suite")
    sub = parser.add_subparsers(dest="command", required=True)

    classify = sub.add_parser("classify", help="classify a repository archetype")
    classify.add_argument("path")
    classify.add_argument("--json", action="store_true")

    scan = sub.add_parser("scan-low-level", help="scan EVM/compiler traps")
    scan.add_argument("src_dir")
    scan.add_argument("--foundry-toml", default=None)
    scan.add_argument("--json", action="store_true")

    invariants = sub.add_parser("invariants", help="generate Foundry/Medusa handler and invariants")
    invariants.add_argument("out_dir")
    invariants.add_argument("--archetype", default="erc4626_lending_stablecoin")
    invariants.add_argument("--src", default=None, help="classify this repository and override --archetype")
    invariants.add_argument("--contract", default="CenturionTarget")
    invariants.add_argument("--foundry-toml", default=None)
    invariants.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    if args.command == "classify":
        result = classify_vertical(args.path)
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(f"{result['primary_name']} ({result['primary']}) confidence={result['confidence']:.2%}")
            for invariant in result.get("invariants", []):
                print(f"  - [{invariant['class']}] {invariant['statement']}")
        return 0
    if args.command == "scan-low-level":
        report = scan_low_level_traps(args.src_dir, args.foundry_toml)
        _print(report if args.json else _format_report(report), args.json)
        return 1 if report["summary"]["critical"] or report["summary"]["high"] else 0
    if args.command == "invariants":
        archetype = args.archetype
        if args.src:
            archetype = classify_vertical(args.src)["primary"]
        result = generate_invariant_suite(args.out_dir, archetype, args.contract, args.foundry_toml)
        _print(result, args.json)
        return 0
    return 2


def _format_report(report: dict) -> str:
    lines = [
        f"low-level scan: {report['files_scanned']} files, {report['summary']['total']} findings",
        f"solc: {', '.join(report['solc_versions']) or 'unknown'}",
    ]
    for finding in report["findings"]:
        lines.append(
            f"[{finding['severity'].upper()}] {finding['code']} {finding['file']}:{finding['line']} {finding['message']}"
        )
    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
