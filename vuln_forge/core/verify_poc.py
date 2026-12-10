"""Zero-API PoC verification gate.

This is the CLI-side verifier used by the agent workflow.  It never trusts a
model or an agent: the PoC must pass the anti-fake heuristics, a real
``forge test -j 4 -vvvv`` run and the judge calibration gate before it is
copied into ``centurion_output/CONFIRMED_POCS``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from vuln_forge.core.ai_filler import MARKER
from vuln_forge.core.execution import run_command
from vuln_forge.core.hypothesis_engine import ORACLE_METRICS
from vuln_forge.core.judge_calibration import (
    calibrate_submission,
    parse_impact,
    render_submission_report,
)
from vuln_forge.core.reality_gate import classify_novelty, scan_spec_risks
from vuln_forge.core.test_harvester import _mask_non_code

TEST_FUNCTION = re.compile(
    r"function\s+(test[A-Za-z0-9_]*)\s*\([^)]*\)[^{;]*\{", re.DOTALL
)
CONTRACT = re.compile(r"\bcontract\s+([A-Za-z_]\w*)")

TRACE_LIMIT = 200_000
TRACE_KEEP = re.compile(
    r"(?:"
    r"emit\b|log_named|log\(|event\b|Events emitted|console\.|"
    r"\[PASS\]|\[FAIL\]|Suite result|Test result|Ran \d+ tests|"
    r"assert(?:Gt|Ge|Lt|Le|Eq)?\b|revert\b|Error:|CenturionAttack::|"
    r"Traces:|test_[A-Za-z0-9_]+::"
    r")",
    re.IGNORECASE,
)


def _compact_trace(text: str, limit: int = TRACE_LIMIT) -> str:
    """Keep the head, every emit/log/event line and the final result tail.

    A 16-epoch ``-vvvv`` trace can exceed 200k characters.  Cutting only the
    tail (the old ``[-max_chars:]`` behaviour) hides the setup and the emitted
    metrics; failing the verifier is also wrong.  This helper preserves the
    beginning of the trace, all diagnostic/log lines from the middle and the
    final ``[PASS]``/``[FAIL]`` result, marking every removed block with
    ``[truncated]``.
    """
    if not text or len(text) <= limit:
        return text
    lines = text.splitlines(keepends=True)
    marker = "[truncated]\n"
    marker_len = len(marker) * 2
    head_budget = max(1, limit // 5)
    tail_budget = max(1, limit // 2)

    head: list[str] = []
    used = 0
    for line in lines:
        if used + len(line) > head_budget:
            break
        head.append(line)
        used += len(line)

    tail: list[str] = []
    used = 0
    for line in reversed(lines):
        if used + len(line) > tail_budget:
            break
        tail.append(line)
        used += len(line)
    tail.reverse()

    head_end = len(head)
    tail_start = max(head_end, len(lines) - len(tail))
    highlighted = [
        line for line in lines[head_end:tail_start] if TRACE_KEEP.search(line)
    ]

    remaining = limit - marker_len - sum(len(line) for line in head) - sum(
        len(line) for line in tail
    )
    if remaining > 0 and highlighted:
        total = sum(len(line) for line in highlighted)
        if total > remaining:
            keep: list[tuple[int, str]] = []
            spent = 0
            left, right = 0, len(highlighted) - 1
            turn = 0
            while left <= right:
                index = left if turn % 2 == 0 else right
                line = highlighted[index]
                if spent + len(line) > remaining:
                    break
                keep.append((index, line))
                spent += len(line)
                if turn % 2 == 0:
                    left += 1
                else:
                    right -= 1
                turn += 1
            highlighted = [line for _, line in sorted(keep, key=lambda item: item[0])]

    result = "".join(head) + marker + "".join(highlighted) + marker + "".join(tail)
    if len(result) > limit:
        keep = max(0, limit - len(marker))
        result = text[: keep // 2] + marker + text[-(keep - keep // 2) :]
    return result


def _function_bodies(source: str) -> list[tuple[str, str]]:
    masked = _mask_non_code(source)
    bodies: list[tuple[str, str]] = []
    for match in TEST_FUNCTION.finditer(masked):
        start = match.end() - 1
        depth = 0
        for index in range(start, len(masked)):
            if masked[index] == "{":
                depth += 1
            elif masked[index] == "}":
                depth -= 1
                if depth == 0:
                    bodies.append((match.group(1), source[start + 1 : index]))
                    break
    return bodies


def anti_fake_source(source: str, attack_class: str = "") -> list[str]:
    """Return reasons why a standalone PoC is not a legitimate exploit test."""
    violations: list[str] = []
    if MARKER in source or "TODO" in source:
        violations.append("template marker/TODO is still present")
    bodies = _function_bodies(source)
    if not bodies:
        return violations + ["no test* function found"]
    combined = "\n".join(body for _, body in bodies)
    masked = _mask_non_code(combined)
    if not re.sub(r"[\s;{}]", "", masked):
        violations.append("empty test body")
    if re.search(r"assertTrue\s*\(\s*(?:true|1|0x1)\s*\)", masked):
        violations.append("assertTrue(true) is not an oracle")
    if re.search(r"\bvm\.store\b", masked):
        violations.append("vm.store tampers with target storage")
    if re.search(r"\bvm\.mockCall\b", masked):
        violations.append("vm.mockCall fakes target behaviour")
    if re.search(r"\bvm\.skip\b", masked):
        violations.append("vm.skip hides the test")
    if attack_class != "access_escalation":
        for match in re.finditer(
            r"\bvm\.(?:startPrank|prank)\s*\(\s*([^)]+)\)", masked
        ):
            argument = match.group(1).lower()
            if re.search(
                r"(?:owner|admin|administrator|governance|timelock|multisig|guardian)",
                argument,
            ):
                violations.append(
                    "privileged vm.prank without an access_escalation hypothesis"
                )
                break
    assertions = re.findall(
        r"assert(?:Gt|Ge|Lt|Le|Eq)\s*\((.*?)\)\s*;", masked, re.DOTALL
    )
    if not assertions:
        violations.append("missing explicit assertGt/assertLt/assertEq oracle")
    else:
        lowered = " ".join(assertions).lower()
        if not any(metric in lowered for metric in ORACLE_METRICS):
            violations.append("oracle does not reference target balance/state")
        if all(
            re.search(
                r"(\b0x[0-9a-fA-F]+\b|\b\d+\b)\s*,\s*(\b0x[0-9a-fA-F]+\b|\b\d+\b)",
                item,
            )
            for item in assertions
        ):
            violations.append("oracle compares only constants")
    return violations


def _forge_status(result: dict[str, Any]) -> str:
    stdout = str(result.get("stdout") or "")
    stderr = str(result.get("stderr") or "")
    trace = stdout + "\n" + stderr
    if result.get("timed_out"):
        return "timeout"
    if result.get("returncode") == 127:
        return "skipped"
    if "Compiler run failed" in trace or re.search(r"\bError:", stderr):
        return "compiler_error"
    if result.get("returncode") == 0 and "[PASS]" in stdout:
        return "passed"
    if result.get("returncode") != 0 or "[FAIL]" in stdout:
        return "failed"
    return "unknown"


def _contract_and_test(source: str) -> tuple[str, str]:
    contracts = list(CONTRACT.finditer(source))
    test = TEST_FUNCTION.search(source)
    contract = ""
    if contracts:
        before = [
            item
            for item in contracts
            if test is not None and item.start() < test.start()
        ]
        contract = (before[-1] if before else contracts[-1]).group(1)
    return contract, (test.group(1) if test else "")


def verify_poc(
    project_root: str | Path,
    poc_path: str | Path,
    *,
    attack_class: str = "",
    platform: str = "sherlock",
    out_dir: str | Path | None = None,
    timeout: int = 600,
) -> dict[str, Any]:
    root = Path(project_root).resolve()
    source_path = Path(poc_path)
    if not source_path.is_absolute():
        source_path = (Path.cwd() / source_path).resolve()
    if not source_path.is_file():
        return {
            "status": "error",
            "reason": f"PoC not found: {source_path}",
            "anti_fake": [],
        }
    source = source_path.read_text(encoding="utf-8", errors="replace")
    violations = anti_fake_source(source, attack_class)
    if violations:
        return {
            "status": "rejected",
            "reason": "anti-fake filter: " + "; ".join(violations),
            "anti_fake": violations,
            "poc": str(source_path),
        }

    contract, test_name = _contract_and_test(source)
    if not contract:
        return {
            "status": "rejected",
            "reason": "PoC has no contract declaration",
            "anti_fake": [],
            "poc": str(source_path),
        }

    # Pre-Submit Reality Gate (Stage 25): scan local specs before spending a
    # forge run.  Explicit "known issue"/"out of scope" rules block export until
    # a human overrides them.
    spec = scan_spec_risks(
        root,
        source,
        extra_symbols=[contract, test_name],
    )
    spec_warnings = spec.get("warnings") or []
    needs_manual_override = bool(spec.get("needs_manual_override"))

    test_dir = root / "test" / "centurion"
    test_dir.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        if test_dir.resolve() in source_path.parents:
            run_path = source_path
        else:
            temporary = test_dir / f"verify_{contract}_{test_name}.t.sol"
            temporary.write_text(source, encoding="utf-8")
            run_path = temporary
        command = [
            "forge",
            "test",
            "--match-path",
            str(run_path),
            "-j",
            "4",
            "-vvvv",
        ]
        result = run_command(
            command,
            root,
            timeout=timeout,
            # Keep the full trace; compact it below so the head, emitted
            # metrics and the final result survive a >200k-character run.
            max_chars=0,
            env={"FOUNDRY_DYNAMIC_TEST_LINKING": "false"},
        )
    finally:
        if temporary is not None:
            try:
                temporary.unlink()
            except OSError:
                pass

    full_stdout = str(result.get("stdout") or "")
    full_stderr = str(result.get("stderr") or "")
    status = _forge_status({**result, "stdout": full_stdout, "stderr": full_stderr})
    result["stdout"] = _compact_trace(full_stdout)
    result["stderr"] = _compact_trace(full_stderr, limit=12_000)
    trace = (str(result.get("stdout") or "") + "\n" + str(result.get("stderr") or "")).strip()
    poc = {
        "source": source,
        "trace": trace,
        "checks": {
            "target_resolved": True,
            "harness_compiled": status != "compiler_error",
            "impact_assertion": True,
            "trace_command": True,
        },
        "impact_verified": status == "passed",
        "verification_status": "passed" if status == "passed" else status,
        "verification_kind": "verify-poc",
        "attack_class": attack_class,
        "severity": "high",
        "title": f"Centurion PoC {contract}.{test_name}",
    }
    finding = {
        "severity": "high",
        "description": f"Verified PoC {contract}.{test_name}",
        "attack_class": attack_class,
    }
    judge = calibrate_submission(
        poc,
        finding,
        platform=platform,
        bug_class=attack_class,
        dos=attack_class == "dos",
        verified=status == "passed",
    )
    novelty = classify_novelty(
        source,
        trace,
        attack_class=attack_class,
        judge=judge,
    )
    reality = {
        "spec_risk_warnings": spec_warnings,
        "needs_manual_override": needs_manual_override,
        "novelty_tier": novelty["tier"],
        "novelty": novelty,
    }
    if status != "passed":
        return {
            "status": "refuted" if status == "failed" else status,
            "reason": (
                "oracle did not trigger; protocol resisted the PoC"
                if status == "failed"
                else f"forge status: {status}"
            ),
            "anti_fake": [],
            "poc": str(source_path),
            "trace": trace,
            "judge": judge,
            **reality,
        }
    if not judge.get("valid"):
        return {
            "status": "needs_calibration",
            "reason": "PoC passed but the judge calibration rejected the impact",
            "anti_fake": [],
            "poc": str(source_path),
            "trace": trace,
            "judge": judge,
            **reality,
        }
    if needs_manual_override:
        gate_slug = re.sub(
            r"[^A-Za-z0-9_.-]+", "_", f"{contract}_{test_name}"
        ).strip("_") or "CenturionRealityGate"
        gate_dir = root / "centurion_output" / "REALITY_GATE" / gate_slug
        gate_dir.mkdir(parents=True, exist_ok=True)
        (gate_dir / "CenturionAttack.t.sol").write_text(source, encoding="utf-8")
        (gate_dir / "verification.json").write_text(
            json.dumps(
                {
                    "status": "needs_manual_override",
                    "poc": str(source_path),
                    "trace": trace,
                    "judge": judge,
                    "spec_risk_warnings": spec_warnings,
                    "needs_manual_override": True,
                    "novelty_tier": novelty["tier"],
                    "novelty": novelty,
                },
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        return {
            "status": "needs_manual_override",
            "reason": (
                "PoC passed forge and the anti-fake gate, but local specs mark the "
                "target as a known issue or out of scope; a human must override before export"
            ),
            "status_warning": "spec_risk: " + "; ".join(
                f"{item['marker']} in {item['doc']}:{item['line']}"
                for item in spec_warnings
                if item.get("severity") == "blocking"
            ),
            "anti_fake": [],
            "poc": str(source_path),
            "trace": trace,
            "judge": judge,
            "artifacts": {
                "dir": str(gate_dir),
                "poc": str(gate_dir / "CenturionAttack.t.sol"),
                "verification": str(gate_dir / "verification.json"),
            },
            **reality,
        }

    destination = (
        Path(out_dir).resolve()
        if out_dir
        else root / "centurion_output" / "CONFIRMED_POCS"
    )
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{contract}_{test_name}").strip("_")
    artifact_dir = destination / (slug or "CenturionVerified")
    artifact_dir.mkdir(parents=True, exist_ok=True)
    (artifact_dir / "CenturionAttack.t.sol").write_text(source, encoding="utf-8")
    impact = parse_impact(trace, source)
    spec_note = ""
    if spec_warnings:
        spec_note = " Spec risk warnings: " + "; ".join(
            f"{item['marker']} ({Path(item['doc']).name}:{item['line']})"
            for item in spec_warnings
        )
    report = render_submission_report(
        title=str(poc["title"]),
        severity=str(judge.get("calibrated_severity") or "high"),
        summary=(
            f"Standalone PoC verified by `verify-poc` with a real Foundry run. "
            f"Attack class: {attack_class or 'unspecified'}. "
            f"Novelty tier: {novelty['tier']}." + spec_note
        ),
        root_cause=(
            f"- **Contract:** `{contract}`\n"
            f"- **Test:** `{test_name}`\n"
            f"- **PoC:** `{source_path}`"
        ),
        attack_path=[
            line.strip()
            for line in trace.splitlines()
            if "[PASS]" in line or "CenturionAttack::" in line
        ][:12]
        or ["See the Foundry trace in verification.json."],
        impact=impact,
        poc_source=source,
        command=f"forge test --match-path {run_path} -j 4 -vvvv",
        mitigation=(
            "Apply checks-effects-interactions, explicit accounting deltas, "
            "and the invariant/guard indicated by the PoC."
        ),
        judge=judge,
    )
    (artifact_dir / "EXPORTED_REPORT.md").write_text(report, encoding="utf-8")
    (artifact_dir / "verification.json").write_text(
        json.dumps(
            {
                "status": "confirmed",
                "poc": str(source_path),
                "trace": trace,
                "judge": judge,
                "impact": impact,
                "spec_risk_warnings": spec_warnings,
                "needs_manual_override": needs_manual_override,
                "novelty_tier": novelty["tier"],
                "novelty": novelty,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    return {
        "status": "confirmed",
        "reason": "PoC passed the anti-fake filter, real Forge run and judge calibration",
        "status_warning": (
            "spec_risk: " + "; ".join(
                f"{item['marker']} in {item['doc']}:{item['line']}"
                for item in spec_warnings
            )
            if spec_warnings
            else ""
        ),
        "anti_fake": [],
        "poc": str(source_path),
        "trace": trace,
        "judge": judge,
        "artifacts": {
            "dir": str(artifact_dir),
            "poc": str(artifact_dir / "CenturionAttack.t.sol"),
            "report": str(artifact_dir / "EXPORTED_REPORT.md"),
            "verification": str(artifact_dir / "verification.json"),
        },
        **reality,
    }
