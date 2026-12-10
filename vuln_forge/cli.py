"""Command line entry point for the Centurion Python suite."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from vuln_forge.core.invariant_gen import generate_invariant_suite
from vuln_forge.core.low_level_scanner import scan_low_level_traps
from vuln_forge.core.orchestrator import run_closed_loop_audit
from vuln_forge.core.vertical_classifier import classify_vertical
from vuln_forge.api.workbench import Workbench, serve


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

    audit = sub.add_parser("audit", help="run the 5-step closed-loop audit")
    audit.add_argument("path", nargs="?", default=".")
    audit.add_argument("--address", default="", help="verified contract address for an on-chain audit")
    audit.add_argument("--chain", default="mainnet", help="chain alias or id for --address (mainnet, base, arbitrum, ...)")
    audit.add_argument("--target", default="")
    audit.add_argument("--rpc-url", default="")
    audit.add_argument("--fork-block", type=int, default=0)
    audit.add_argument("--out", default=None)
    audit.add_argument("--iterations", type=int, default=2)
    audit.add_argument(
        "--ai-provider",
        default="",
        help="auto, agent, deepseek, gemini, ollama, or empty (auto uses agent with no API key)",
    )
    audit.add_argument("--ai-model", default="")
    audit.add_argument("--contract", default="")
    audit.add_argument("--function", default="")
    audit.add_argument(
        "--scope-file",
        default=None,
        help="strict contest scope: relative .sol paths, one per line",
    )
    audit.add_argument(
        "--fuzzer",
        choices=["foundry", "medusa", "auto"],
        default="auto",
        help="stateful fuzzer: auto prefers Medusa, falls back to Foundry",
    )
    audit.add_argument(
        "--runs",
        type=int,
        default=256,
        help="stateful invariant fuzz runs (default: 256)",
    )
    audit.add_argument(
        "--depth",
        type=int,
        default=32,
        help="stateful invariant call depth (default: 32)",
    )
    audit.add_argument(
        "--judge-platform",
        choices=["sherlock", "c4", "cantina", "immunefi", "codehawks", "hats"],
        default="sherlock",
        help="contest rules used by the judge calibration gate",
    )
    audit.add_argument(
        "--expected-commit",
        default=None,
        help="fail unless git HEAD matches this full hash or prefix",
    )
    audit.add_argument("--no-execute", action="store_true")
    audit.add_argument(
        "--force-shards",
        action="store_true",
        help="always write MODULE_SHARDS.md even below the 7,000-line threshold",
    )
    audit.add_argument("--json", action="store_true")

    diff_audit = sub.add_parser("diff-audit", help="audit only changed Solidity in a git diff")
    diff_audit.add_argument("repo", nargs="?", default=".")
    diff_audit.add_argument("--base", required=True, help="base git revision")
    diff_audit.add_argument("--head", default="HEAD", help="head git revision")
    diff_audit.add_argument("--out", default=None)
    diff_audit.add_argument("--no-execute", action="store_true")
    diff_audit.add_argument("--json", action="store_true")

    watch = sub.add_parser("watch", help="poll proxy implementations and alert on upgrades")
    watch.add_argument("--config", required=True, help="JSON/YAML watchtower config")
    watch.add_argument("--state", default=None, help="state JSON path")
    watch.add_argument("--no-execute", action="store_true")
    watch.add_argument("--json", action="store_true")

    verify = sub.add_parser(
        "verify-poc",
        help="verify an agent-written Foundry PoC with the Zero-API gate",
    )
    verify.add_argument("project", nargs="?", default=".")
    verify.add_argument("--poc", required=True, help="path to the agent-written .t.sol")
    verify.add_argument("--attack-class", default="")
    verify.add_argument(
        "--platform",
        choices=["sherlock", "c4", "cantina", "immunefi", "codehawks", "hats"],
        default="sherlock",
    )
    verify.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="forge wall-clock timeout in seconds (default: 600)",
    )
    verify.add_argument("--out", default=None)
    verify.add_argument("--json", action="store_true")

    workbench = sub.add_parser("workbench", help="serve the Centurion HTTP workbench")
    workbench.add_argument("--path", default=".")
    workbench.add_argument("--host", default="127.0.0.1")
    workbench.add_argument("--port", type=int, default=8787)
    workbench.add_argument("--target", default="")
    workbench.add_argument("--address", default="", help="verified address for on-chain audits")
    workbench.add_argument("--rpc-url", default="")
    workbench.add_argument("--fork-block", type=int, default=0)
    workbench.add_argument("--platform", default="immunefi")
    workbench.add_argument("--chain", default="Mainnet")
    workbench.add_argument("--token", default="", help="access token for phone/LAN access")
    workbench.add_argument("--ai-provider", default="")
    workbench.add_argument("--ai-model", default="")

    ai_check = sub.add_parser("ai-check", help="probe Ollama and test the configured AI provider")
    ai_check.add_argument(
        "--provider",
        default="auto",
        choices=["auto", "agent", "ollama", "gemini", "deepseek"],
    )
    ai_check.add_argument("--model", default="")
    ai_check.add_argument("--prompt", default="")
    ai_check.add_argument("--json", action="store_true")

    triage = sub.add_parser("triage", help="apply the judge calibration rules")
    triage.add_argument("--platform", choices=["immunefi", "sherlock", "c4", "cantina", "guardian", "remedy"], default="immunefi")
    triage.add_argument("--chain", default="Mainnet")
    triage.add_argument("--profit", type=float, default=1000)
    triage.add_argument("--capital", type=float, default=100)
    triage.add_argument("--loss", type=float, default=1000)
    triage.add_argument("--tvl", type=float, default=100_000)
    triage.add_argument("--repeatable", action="store_true")
    triage.add_argument("--frontrun", action="store_true")
    triage.add_argument("--asset", default="principal")
    triage.add_argument("--scope", action="append", default=[])
    triage.add_argument("--poc-failed", action="store_true")
    triage.add_argument("--bug-class", default="")
    triage.add_argument("--max-path", default="")
    triage.add_argument("--json", action="store_true")

    kb = sub.add_parser("kb-query", help="query the Centurion KB and optionally calibrate triage")
    kb.add_argument("--stdin", action="store_true", help="read a JSON request from stdin")
    kb.add_argument("--query", default="")
    kb.add_argument("--vertical", default=None)
    kb.add_argument("--top-k", type=int, default=5)
    kb.add_argument("--semantic", action="store_true")
    kb.add_argument("--json", action="store_true")

    record = sub.add_parser(
        "record-contest",
        help="parse centurion_output and upsert a contest ledger draft",
    )
    record.add_argument("project_dir", nargs="?", default=".")
    record.add_argument("--name", required=True, help="contest / protocol name")
    record.add_argument(
        "--platform",
        choices=["sherlock", "c4", "cantina", "immunefi", "codehawks", "hats"],
        default="sherlock",
    )
    record.add_argument("--types", default="", help="comma-separated protocol types")
    record.add_argument("--json", action="store_true")

    postmortem = sub.add_parser(
        "postmortem",
        help="add contest lesson cards and recompute ledger counters",
    )
    postmortem.add_argument("--contest", default="")
    postmortem.add_argument(
        "--outcome",
        choices=["HIT", "MISSED", "OVER_DOWNGRADED", "DISMISSED"],
        default="",
    )
    postmortem.add_argument(
        "--severity",
        choices=["Critical", "High", "Medium", "Low", "Info"],
        default="Medium",
    )
    postmortem.add_argument("--signals", default="", help="comma-separated code signals")
    postmortem.add_argument("--mechanic", default="")
    postmortem.add_argument("--why-failed", default="")
    postmortem.add_argument("--rule", default="")
    postmortem.add_argument("--id", default="", help="stable lesson id (optional)")
    postmortem.add_argument("--platform", default="")
    postmortem.add_argument("--types", default="", help="comma-separated protocol types")
    postmortem.add_argument(
        "--from-json",
        default=None,
        help="batch file containing one lesson object or an array of lessons",
    )
    postmortem.add_argument("--json", action="store_true")

    ledger = sub.add_parser("ledger-stats", help="show contest recall and lesson counters")
    ledger.add_argument("--json", action="store_true")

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
    if args.command == "audit":
        if args.address:
            from vuln_forge.core.onchain import run_onchain_audit

            result = run_onchain_audit(
                args.address,
                args.chain,
                rpc_url=args.rpc_url,
                fork_block=args.fork_block,
                iterations=args.iterations,
                execute=not args.no_execute,
                ai_provider=args.ai_provider,
                ai_model=args.ai_model,
                out_dir=args.out,
                invariant_runs=args.runs,
                invariant_depth=args.depth,
                fuzzer=args.fuzzer,
                judge_platform=args.judge_platform,
            )
        else:
            result = run_closed_loop_audit(
                args.path,
                target=args.target,
                rpc_url=args.rpc_url,
                fork_block=args.fork_block,
                iterations=args.iterations,
                out_dir=args.out,
                execute=not args.no_execute,
                ai_provider=args.ai_provider,
                ai_model=args.ai_model,
                contract=args.contract,
                function=args.function,
                invariant_runs=args.runs,
                invariant_depth=args.depth,
                fuzzer=args.fuzzer,
                judge_platform=args.judge_platform,
                scope_file=args.scope_file,
                expected_commit=args.expected_commit,
                force_shards=args.force_shards,
            )
        _print(result if args.json else _format_audit(result), args.json)
        return 0 if result["status"] in {"confirmed", "static_only", "inconclusive"} else 1
    if args.command == "diff-audit":
        from vuln_forge.core.diff_audit import run_diff_audit

        result = run_diff_audit(
            args.repo,
            args.base,
            args.head,
            out_dir=args.out,
            execute=not args.no_execute,
        )
        _print(result if args.json else _format_diff_audit(result), args.json)
        return 0
    if args.command == "watch":
        from vuln_forge.core.watchtower import run_watchtower

        result = run_watchtower(
            args.config,
            state_path=args.state,
            execute=not args.no_execute,
        )
        _print(result if args.json else _format_watchtower(result), args.json)
        return 0
    if args.command == "verify-poc":
        from vuln_forge.core.verify_poc import verify_poc

        result = verify_poc(
            args.project,
            args.poc,
            attack_class=args.attack_class,
            platform=args.platform,
            out_dir=args.out,
            timeout=args.timeout,
        )
        _print(result if args.json else _format_verify_poc(result), args.json)
        return 0 if result["status"] == "confirmed" else 1
    if args.command == "workbench":
        workbench = Workbench(
            args.path,
            target=args.target,
            rpc_url=args.rpc_url,
            fork_block=args.fork_block,
            platform=args.platform,
            target_chain=args.chain,
            ai_provider=args.ai_provider,
            ai_model=args.ai_model,
            address=args.address,
            chain=args.chain,
            token=args.token or os.environ.get("CENTURION_TOKEN", ""),
        )
        serve(workbench, args.host, args.port)
        return 0
    if args.command == "ai-check":
        from vuln_forge.core.ai_filler import AIConfig, AIFiller
        from vuln_forge.core.ollama import detect

        config = AIConfig.from_env(args.provider, args.model)
        ollama = detect()
        result = {
            "provider": config.provider,
            "model": config.model,
            "base_url": config.base_url,
            "enabled": config.enabled,
            "mode": "agent-handoff" if config.is_agent else "http",
            "ollama": ollama,
        }
        if args.prompt:
            try:
                result["reply"] = AIFiller(config).chat(args.prompt).strip()[:4000]
            except Exception as error:  # noqa: BLE001 - CLI must report provider errors
                result["error"] = str(error)
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(f"provider: {result['provider']}")
            print(f"model:    {result['model'] or '(none)'}")
            print(f"base_url: {result['base_url'] or '(none)'}")
            print(f"enabled:  {result['enabled']}")
            print(f"mode:     {result['mode']}")
            print(f"ollama:   {'available' if ollama['available'] else 'unavailable'} ({ollama['base_url']})")
            for model in ollama["models"]:
                print(f"  - {model['name']}")
            if "reply" in result:
                print(f"reply:    {result['reply']}")
            if "error" in result:
                print(f"error:    {result['error']}")
        return 0 if (result["enabled"] or config.is_agent) and "error" not in result else 1
    if args.command == "triage":
        from vuln_forge.core.triage_calibrator import calibrate_triage

        result = calibrate_triage(
            profit_usd=args.profit,
            attack_capital_usd=args.capital,
            victim_loss_usd=args.loss,
            tvl_usd=args.tvl,
            is_repeatable=args.repeatable,
            affects_principal_or_yield=args.asset,
            requires_frontrun=args.frontrun,
            target_chain=args.chain,
            platform=args.platform,
            scope_excludes=args.scope,
            poc_passed=not args.poc_failed,
            bug_class=args.bug_class,
            max_severity_path=args.max_path,
        )
        _print(result if args.json else result["verdict"], args.json)
        return 0 if result["valid"] else 1
    if args.command == "kb-query":
        from vuln_forge.api.kb_bridge import main as kb_main

        if args.stdin:
            return kb_main(["--stdin"])
        return kb_main([json.dumps({"query": args.query, "vertical": args.vertical, "top_k": args.top_k, "semantic": args.semantic})])
    if args.command == "record-contest":
        from vuln_forge.core.contest_ledger import record_contest

        try:
            result = record_contest(
                args.project_dir,
                args.name,
                args.platform,
                args.types,
            )
        except (OSError, ValueError) as error:
            print(f"record-contest: {error}", file=sys.stderr)
            return 2
        _print(result if args.json else _format_record_contest(result), args.json)
        return 0
    if args.command == "postmortem":
        from vuln_forge.core.contest_ledger import postmortem

        try:
            result = postmortem(
                contest=args.contest,
                outcome=args.outcome,
                severity=args.severity,
                signals=args.signals,
                mechanic=args.mechanic,
                why_failed=args.why_failed,
                rule=args.rule,
                lesson_id=args.id,
                platform=args.platform,
                protocol_types=args.types,
                from_json=args.from_json,
            )
        except (OSError, ValueError, json.JSONDecodeError) as error:
            print(f"postmortem: {error}", file=sys.stderr)
            return 2
        _print(result if args.json else _format_postmortem(result), args.json)
        return 0
    if args.command == "ledger-stats":
        from vuln_forge.core.contest_ledger import render_ledger_stats

        result = render_ledger_stats()
        _print(result if args.json else result["text"], args.json)
        return 0
    return 2


def _format_record_contest(result: dict) -> str:
    record = result["record"]
    return "\n".join(
        [
            f"contest: {record['contest']} ({record['platform']}, {record['date']})",
            f"types: {', '.join(record.get('protocol_types') or []) or '-'}",
            f"hits: {record.get('hits', 0)}",
            f"missed: {record.get('missed', 0)}",
            f"over_downgraded: {record.get('over_downgraded', 0)}",
            f"dismissed: {record.get('dismissed', 0)}",
            f"confirmed_pocs: {result['confirmed_pocs']}",
            f"submissions: {result['submissions']}",
            f"ledger: {result['path']}",
        ]
    )


def _format_postmortem(result: dict) -> str:
    lines = [
        f"lessons: {result['created']} created, {result['updated']} updated",
        f"ledger: {result['lessons_path']}",
    ]
    for record in result.get("contests", []):
        lines.append(
            f"contest {record['contest']}: hits={record['hits']} "
            f"missed={record['missed']} "
            f"over_downgraded={record['over_downgraded']} "
            f"dismissed={record['dismissed']}"
        )
    return "\n".join(lines)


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


def _format_audit(result: dict) -> str:
    lines = [
        f"Centurion closed loop: {result['status']}",
        f"project: {result['project_root']}",
    ]
    if result.get("reason"):
        lines.append(f"reason: {result['reason']}")
    onchain = result.get("onchain")
    if onchain:
        lines.append(f"on-chain: {onchain.get('address')} chain={onchain.get('chain')}")
        lines.append(f"workspace: {onchain.get('workspace')}")
    for step in result["steps"]:
        lines.append(f"  step {step['step']}: {step['name']} [{step.get('status', '?')}]")
    if result.get("confirmed"):
        lines.append("confirmed:")
        for item in result["confirmed"]:
            lines.append(f"  - {item['id']}: {item['detail']}")
    if result.get("poc"):
        lines.append(f"PoC: {result['poc'].get('paths', {})}")
    return "\n".join(lines)


def _format_diff_audit(result: dict) -> str:
    lines = [
        f"Diff audit: {result.get('status')}",
        f"changed .sol files: {len(result.get('changed_files') or [])}",
    ]
    for item in result.get("changed_files") or []:
        lines.append(f"  - {item}")
    delta = result.get("surface_delta") or {}
    if delta:
        lines.append(
            "surface: "
            f"new_contracts={len(delta.get('new_contracts') or [])} "
            f"new_entry_points={len(delta.get('new_entry_points') or [])} "
            f"new_tainted_sinks={len(delta.get('new_tainted_sinks') or [])}"
        )
    return "\n".join(lines)


def _format_verify_poc(result: dict) -> str:
    lines = [f"verify-poc: {result.get('status')}", f"poc: {result.get('poc', '')}"]
    if result.get("reason"):
        lines.append(f"reason: {result['reason']}")
    if result.get("status_warning"):
        lines.append(f"warning: {result['status_warning']}")
    judge = result.get("judge") or {}
    if judge:
        lines.append(
            f"judge: valid={judge.get('valid')} "
            f"severity={judge.get('calibrated_severity')} "
            f"platform={judge.get('platform')}"
        )
        matrix = judge.get("platform_matrix") or {}
        if matrix.get("rules"):
            lines.append(f"platform matrix: {', '.join(matrix['rules'])}")
    novelty = result.get("novelty") or {}
    if result.get("novelty_tier") or novelty:
        lines.append(
            f"novelty: {result.get('novelty_tier') or novelty.get('tier')} "
            f"(confidence {novelty.get('confidence')})"
        )
        for item in novelty.get("rationale") or []:
            lines.append(f"  - {item}")
    warnings = result.get("spec_risk_warnings") or []
    if warnings:
        lines.append(f"spec risk warnings: {len(warnings)}")
        for item in warnings:
            lines.append(
                f"  - [{item.get('severity')}] {item.get('marker')} "
                f"({Path(item.get('doc', '')).name}:{item.get('line')}) "
                f"symbols={', '.join(item.get('symbols') or [])}"
            )
    if result.get("needs_manual_override"):
        lines.append("needs_manual_override: true (known issue / out of scope in local specs)")
    artifacts = result.get("artifacts") or {}
    if artifacts:
        lines.append(f"poc artifact: {artifacts.get('poc')}")
        lines.append(f"report: {artifacts.get('report')}")
    return "\n".join(lines)


def _format_watchtower(result: dict) -> str:
    lines = [
        f"Watchtower: {result.get('status')}",
        f"state: {result.get('state')}",
        f"alerts: {len(result.get('alerts') or [])}",
    ]
    for alert in result.get("alerts") or []:
        lines.append(
            f"  - {alert.get('chain')}:{alert.get('address')} "
            f"impl={alert.get('implementation')} reasons={','.join(alert.get('reasons') or [])}"
        )
    return "\n".join(lines)





if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
