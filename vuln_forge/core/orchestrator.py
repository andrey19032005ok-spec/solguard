"""Closed-loop Centurion audit orchestrator.

The loop is intentionally explicit and auditable:

1. Static recon and compiler audit (SolGuard release scanner + local low-level scan).
2. Vertical classification and invariant loading.
3. Iterative execution refutation: only a passing exploit path or a failing
   invariant is retained; everything else is noise.
4. Property-based edge-case proving for isolated rounding/math functions
   (Halmos when available, otherwise Foundry fuzzing).
5. Platform calibration gate before exporting a final PoC/report.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vuln_forge.core.adapters import ADAPTER_RULES, MARKER, build_adapter
from vuln_forge.core.execution import (
    ForgeExecutor,
    HalmosExecutor,
    StaticToolsRunner,
)
from vuln_forge.core.ai_filler import AIConfig, AIFiller
from vuln_forge.core.defi_harnesses import run_defi_harnesses
from vuln_forge.core.hypothesis_engine import run_hypothesis_loop
from vuln_forge.core.invariant_engine import run_stateful_invariants
from vuln_forge.core.judge_calibration import (
    calibrate_submission,
    parse_impact,
    render_submission_report,
)
from vuln_forge.core.medusa_runner import (
    MedusaConfig,
    medusa_available,
    run_medusa_fuzzing,
)
from vuln_forge.core.low_level_scanner import scan_low_level_traps
from vuln_forge.core.math_props import extract_math_targets, symbolic_source
from vuln_forge.core.scope import Scope
from vuln_forge.core.solguard_bridge import inspect_function
from vuln_forge.core.surface_bridge import collect_attack_surface
from vuln_forge.core.test_harvester import discover_fixtures, match_fixture
from vuln_forge.core.triage_pack import build_triage_pack
from vuln_forge.core.vertical_classifier import classify_vertical
from vuln_forge.generators.defihacklabs_poc import AttackStep, DeFiHackLabsPoCBuilder

# The local hardware is deliberately conservative (16 GB RAM).  Every
# external tool call is serialized, even if a caller invokes the orchestrator
# from multiple threads, so Halmos, Medusa and Forge never overlap.
_TOOL_LOCK = threading.RLock()


def _serial(function: Any, *args: Any, **kwargs: Any) -> Any:
    with _TOOL_LOCK:
        return function(*args, **kwargs)


STRESS_PATTERNS: list[dict[str, Any]] = [
    {
        "id": "donation-zero-supply",
        "title": "Donation at totalSupply == 0",
        "description": "Donate 1 wei directly to the pool before the first depositor; assert share inflation.",
        "adapter": "a protocol-specific first-depositor deposit/redeem sequence",
    },
    {
        "id": "micro-ops-8-9-wei",
        "title": "50-65 micro operations at 8-9 wei",
        "description": "Repeat boundary micro swaps/operations to expose Balancer-style rounding leakage.",
        "profit": True,
    },
    {
        "id": "multicall-tstore-readonly",
        "title": "Same-transaction multicall / TSTORE / read-only reentrancy",
        "description": "Pair calls in one transaction and read a view mid-mutation.",
        "profit": True,
    },
    {
        "id": "returnbomb-gas",
        "title": "Returnbomb and EIP-150 63/64 griefing",
        "description": "Call a malicious receiver that returns ~1 MiB or burns gas.",
        "adapter": "a protocol-specific callback/receiver harness",
    },
    {
        "id": "recursive-tick-1-2-wei",
        "title": "Recursive tick lock at 1-2 wei",
        "description": "Partial liquidation at 1-2 wei in a loop (f(x) v2 pattern).",
        "profit": True,
    },
    {
        "id": "slash-10-50-all-exit",
        "title": "10-50% slashing followed by all exits",
        "description": "Slash 10-50%, then let every participant withdraw to test propagation.",
        "adapter": "a protocol-specific slash/exit adapter",
    },
]


@dataclass
class Hypothesis:
    id: str
    title: str
    kind: str
    expectation: str  # "pass" for exploit test, "fail" for invariant violation
    source: str = ""
    status: str = "pending"
    detail: str = ""
    attempts: int = 0
    trace: str = ""
    runnable: bool = True
    rule: str = ""
    contract: str = ""
    function: str = ""
    template: str = ""
    context: dict[str, Any] = field(default_factory=dict)
    adapter_body: str = ""
    ai_filled: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "kind": self.kind,
            "expectation": self.expectation,
            "status": self.status,
            "detail": self.detail,
            "attempts": self.attempts,
            "trace": self.trace,
            "runnable": self.runnable,
            "rule": self.rule,
            "contract": self.contract,
            "function": self.function,
            "ai_filled": self.ai_filled,
        }


def _solidity_string(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def stress_test_source(
    pattern: dict[str, Any],
    target: str,
    capital: str = "1 ether",
    rpc_url: str = "",
    fork_block: int = 0,
) -> str:
    """Generate one compilable Foundry test skeleton for a stress pattern.

    A skeleton must never confirm an exploit just because an address responded:
    it requires deployed code, a fork when an RPC is supplied, and a positive
    attacker balance delta for profit patterns. Patterns that still need a
    protocol-specific adapter are skipped instead of passing on `assertTrue`.
    """
    test_name = "test_centurion_" + re.sub(r"[^A-Za-z0-9]", "_", pattern["id"])
    target_literal = (
        f"address(uint160({int(target, 16)}))"
        if re.fullmatch(r"0x[a-fA-F0-9]{40}", target or "")
        else "address(0)"
    )
    fork_args = f", {fork_block}" if fork_block else ""
    adapter_skip = ""
    if pattern.get("adapter"):
        adapter_skip = (
            f"        // Protocol adapter required: {pattern['adapter']}.\n"
            "        vm.skip(true);\n"
        )
    profit_setup = ""
    profit_assert = ""
    if pattern.get("profit"):
        profit_setup = "        uint256 initialBalance = ATTACKER.balance;\n"
        profit_assert = (
            '        assertGt(ATTACKER.balance, initialBalance, "centurion: no attacker profit");\n'
        )
    body = {
        "donation-zero-supply": """
        // The target is called directly with 1 wei to bypass deposit().
        (bool ok,) = target.call{value: 1}("");
        assertTrue(ok, "donation must not revert");
        assertGe(target.balance, 1, "donation not received");
        """,
        "micro-ops-8-9-wei": """
        uint256 successes;
        for (uint256 i; i < 64; i++) {
            (bool ok,) = target.call(abi.encodeWithSignature("swap(uint256)", i == 0 ? 8 : 9));
            if (ok) successes++;
        }
        assertGe(successes, 1, "no micro operation succeeded");
        """,
        "multicall-tstore-readonly": """
        // Pair calls in one transaction. Replace with the protocol's multicall.
        (bool first,) = target.call("");
        (bool second,) = target.call("");
        assertTrue(first || second, "both paired calls reverted");
        """,
        "returnbomb-gas": """
        GasBomb bomb = new GasBomb();
        (bool ok,) = address(bomb).call("");
        assertTrue(!ok || gasleft() > 0, "returnbomb consumed the transaction");
        """,
        "recursive-tick-1-2-wei": """
        for (uint256 i; i < 8; i++) {
            target.call(abi.encodeWithSignature("liquidate(uint256)", i % 2 == 0 ? 1 : 2));
        }
        assertTrue(true);
        """,
        "slash-10-50-all-exit": """
        // TODO: point these at the protocol's slash and exit selectors.
        target.call(abi.encodeWithSignature("slash(uint256)", 10));
        target.call(abi.encodeWithSignature("exitAll()"));
        assertTrue(true);
        """,
    }.get(pattern["id"], "assertTrue(true);")
    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {{Test}} from "forge-std/Test.sol";

/// @notice Centurion stress pattern: {pattern["title"]}
contract CenturionStress is Test {{
    address internal constant ATTACKER = address(0xBEEF);
    address internal target;

    function setUp() public {{
        target = vm.envOr("CENTURION_TARGET", {target_literal});
        vm.deal(ATTACKER, {capital});
        vm.label(target, "CenturionTarget");
        vm.label(ATTACKER, "Attacker");
        string memory rpc = {_solidity_string(rpc_url)};
        if (target != address(0) && bytes(rpc).length != 0) {{
            vm.createSelectFork(rpc{fork_args});
        }}
    }}

    function {test_name}() public {{
        if (target == address(0) || target.code.length == 0) {{
            vm.skip(true);
        }}
{adapter_skip}{profit_setup}        vm.startPrank(ATTACKER);
{body}
{profit_assert}        vm.stopPrank();
    }}
}}

/// @dev Returns an oversized payload to exercise returndata caps.
contract GasBomb {{
    fallback() external {{
        assembly {{
            return(0, 0x100000)
        }}
    }}
}}
"""


def _hypotheses(
    project_root: Path,
    classification: dict[str, Any],
    low_report: dict[str, Any],
    target: str,
    rpc_url: str = "",
    fork_block: int = 0,
    static_report: dict[str, Any] | None = None,
    fixtures: list[Any] | None = None,
) -> list[Hypothesis]:
    hypotheses: list[Hypothesis] = []
    for pattern in STRESS_PATTERNS:
        hypotheses.append(
            Hypothesis(
                id=pattern["id"],
                title=pattern["title"],
                kind="stress",
                expectation="pass",
                source=stress_test_source(
                    pattern, target, rpc_url=rpc_url, fork_block=fork_block
                ),
                detail=pattern["description"],
            )
        )
    seen_adapters: set[tuple[str, str, str]] = set()
    for finding in (static_report or {}).get("findings", []):
        rule = str(finding.get("rule_id") or "")
        severity = str(finding.get("severity") or "").lower()
        contract = str(finding.get("contract") or "")
        function = str(finding.get("function") or "")
        if rule not in ADAPTER_RULES or severity not in {"critical", "high"}:
            continue
        if not contract or not function:
            continue
        key = (rule, contract, function)
        if key in seen_adapters:
            continue
        seen_adapters.add(key)
        finding_file = str(finding.get("file") or "")
        inspect_path = "."
        if finding_file:
            try:
                inspect_path = (
                    Path(finding_file).resolve().relative_to(project_root.resolve()).as_posix()
                )
            except (ValueError, OSError):
                inspect_path = finding_file
        hypothesis = Hypothesis(
            id=f"adapter-{rule}-{contract}-{function}",
            title=f"Adapter {rule}: {contract}.{function}",
            kind="adapter",
            expectation="pass",
            rule=rule,
            contract=contract,
            function=function,
            detail=str(finding.get("description") or ""),
        )
        try:
            inspection = inspect_function(
                project_root, contract, function, path=inspect_path
            )
        except Exception as error:  # noqa: BLE001 - keep the loop auditable
            hypothesis.runnable = False
            hypothesis.status = "skipped"
            hypothesis.detail = f"solguard_inspect_function failed: {error}"
            hypotheses.append(hypothesis)
            continue
        fixture_match = match_fixture(fixtures or [], contract, finding_file)
        built = build_adapter(
            project_root,
            finding,
            inspection,
            target=target,
            rpc_url=rpc_url,
            fork_block=fork_block,
            fixture=fixture_match,
        )
        if not built.get("supported"):
            hypothesis.runnable = False
            hypothesis.status = "skipped"
            hypothesis.detail = str(built.get("reason") or "adapter template unsupported")
            hypotheses.append(hypothesis)
            continue
        hypothesis.source = str(built["template"])
        hypothesis.template = str(built["template"])
        hypothesis.adapter_body = str(built.get("body") or "")
        hypothesis.context = dict(built.get("context") or {})
        hypothesis.detail = (
            f"{built.get('signature')}; "
            f"{'deterministic body' if hypothesis.adapter_body else 'AI body required'}"
        )
        hypotheses.append(hypothesis)
    for finding in low_report.get("findings", []):
        if finding.get("severity") not in {"critical", "high"}:
            continue
        hypotheses.append(
            Hypothesis(
                id=f"static-{finding['code']}-{finding.get('line', 0)}",
                title=f"Static: {finding['code']}",
                kind="static",
                expectation="fail",
                source=stress_test_source(
                    STRESS_PATTERNS[0], target, rpc_url=rpc_url, fork_block=fork_block
                ),
                detail=finding.get("message", ""),
                runnable=False,
            )
        )
    for invariant in classification.get("invariants", []):
        if invariant.get("class") in {"solvency", "conservation", "roundtrip"}:
            hypotheses.append(
                Hypothesis(
                    id=f"invariant-{invariant['name']}",
                    title=f"Invariant: {invariant['name']}",
                    kind="invariant",
                    expectation="fail",
                    source=stress_test_source(
                        STRESS_PATTERNS[0], target, rpc_url=rpc_url, fork_block=fork_block
                    ),
                    detail=invariant.get("statement", ""),
                    runnable=False,
                )
            )
    return hypotheses


def _run_hypotheses(
    hypotheses: list[Hypothesis],
    forge_runner: Any,
    iterations: int,
) -> list[Hypothesis]:
    confirmed: list[Hypothesis] = []
    for hypothesis in hypotheses:
        if not hypothesis.runnable:
            hypothesis.status = "skipped"
            hypothesis.detail = "no executable adapter for this static/invariant hypothesis"
            continue
        for attempt in range(max(1, iterations)):
            hypothesis.attempts += 1
            result = forge_runner.run_test(hypothesis.source, hypothesis.id)
            status = result.get("status", "skipped")
            hypothesis.trace = result.get("trace", "")
            if status == "skipped":
                hypothesis.status = "skipped"
                hypothesis.detail = result.get("reason", "runner unavailable")
                break
            if status in {"compiler_error", "error", "unknown"}:
                hypothesis.status = status
                hypothesis.detail = result.get("compiler_error") or result.get("trace", "")[-500:]
                break
            passed = bool(result.get("passed"))
            if hypothesis.expectation == "pass" and passed:
                hypothesis.status = "confirmed"
                hypothesis.detail = "exploit test passed"
                confirmed.append(hypothesis)
                break
            if hypothesis.expectation == "fail" and not passed:
                hypothesis.status = "confirmed"
                hypothesis.detail = "invariant/static test failed as expected"
                confirmed.append(hypothesis)
                break
            hypothesis.status = "refuted" if status == "passed" else "noise"
            hypothesis.detail = f"attempt {attempt + 1}: {status}"
    return confirmed


def _fill_marker(template: str, body: str) -> str:
    indented = "\n".join(
        "        " + line if line.strip() else "" for line in body.splitlines()
    )
    return template.replace(MARKER, indented)


def _run_adapter_test(forge_runner: Any, source: str, name: str) -> dict[str, Any]:
    filtered = getattr(forge_runner, "run_test_filtered", None)
    if filtered is not None:
        return filtered(
            source,
            name,
            match_contract="CenturionAttack",
            match_test="^test_CenturionAttack",
        )
    return forge_runner.run_test(source, name)


def _run_adapters(
    hypotheses: list[Hypothesis],
    forge_runner: Any,
    ai_config: AIConfig | None = None,
    ai_transport: Any | None = None,
    attempts: int = 3,
) -> list[Hypothesis]:
    confirmed: list[Hypothesis] = []
    for hypothesis in hypotheses:
        if hypothesis.kind != "adapter" or not hypothesis.runnable:
            continue
        template = hypothesis.template or hypothesis.source
        default_body = hypothesis.adapter_body
        filler: AIFiller | None = None
        if ai_config and (ai_config.enabled or ai_transport):
            filler = AIFiller(ai_config, transport=ai_transport)

        # The rule-specific deterministic body is authoritative when present.
        # Local models should fill only bodies that need protocol context, not
        # overwrite a working template with a worse one.
        if default_body:
            hypothesis.attempts += 1
            hypothesis.source = _fill_marker(template, default_body)
            result = _run_adapter_test(
                forge_runner, hypothesis.source, hypothesis.id
            )
            status = result.get("status", "skipped")
            hypothesis.trace = result.get("trace", "")
            if status == "passed":
                hypothesis.status = "confirmed"
                hypothesis.detail = "adapter passed forge (deterministic body)"
                confirmed.append(hypothesis)
                continue
            if status == "skipped":
                hypothesis.status = "skipped"
                hypothesis.detail = result.get("reason", "runner unavailable")
                continue
            if filler is None:
                hypothesis.status = status
                hypothesis.detail = (
                    result.get("compiler_error")
                    or result.get("trace", "")[-500:]
                    or f"deterministic body failed: {status}"
                )
                continue

        if filler is None:
            hypothesis.status = "skipped"
            hypothesis.detail = "adapter needs an AI body and none was produced"
            continue
        try:
            filled = filler.fill(template, hypothesis.context)
        except Exception as error:  # noqa: BLE001 - report provider failures
            hypothesis.status = "error"
            hypothesis.detail = f"AI fill failed: {error}"
            continue
        body = str(filled["body"])
        hypothesis.adapter_body = body
        hypothesis.source = str(filled["source"])
        hypothesis.ai_filled = True
        for attempt in range(max(1, attempts)):
            hypothesis.attempts += 1
            result = _run_adapter_test(
                forge_runner, hypothesis.source, hypothesis.id
            )
            status = result.get("status", "skipped")
            hypothesis.trace = result.get("trace", "")
            if status == "passed":
                hypothesis.status = "confirmed"
                hypothesis.detail = f"adapter passed forge (AI attempt {attempt + 1})"
                confirmed.append(hypothesis)
                break
            if status == "skipped":
                hypothesis.status = "skipped"
                hypothesis.detail = result.get("reason", "runner unavailable")
                break
            error = result.get("compiler_error") or result.get("trace", "")[-5000:]
            try:
                repaired = filler.repair(template, hypothesis.context, body, error)
            except Exception as repair_error:  # noqa: BLE001 - report the original failure
                hypothesis.status = status
                hypothesis.detail = f"{error[-500:]} (repair failed: {repair_error})"
                break
            body = str(repaired["body"])
            hypothesis.adapter_body = body
            hypothesis.source = str(repaired["source"])
            hypothesis.ai_filled = True
        else:
            hypothesis.status = "refuted"
            hypothesis.detail = f"adapter did not pass after {attempts} AI attempts"
    return confirmed


def calibrate_platform(poc: dict[str, Any], require_fork: bool = False) -> dict[str, Any]:
    checks = dict(poc.get("checks", {}))
    if not require_fork:
        checks.pop("fork_isolation", None)
    passed = bool(checks) and all(checks.values())
    return {"passed": passed, "checks": checks}


def _write_adapter_poc(
    hypothesis: Hypothesis,
    out_dir: Path,
    ai_meta: dict[str, Any],
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    source_path = out_dir / "CenturionAttack.t.sol"
    report_path = out_dir / "EXPORTED_REPORT.md"
    source_path.write_text(hypothesis.source, encoding="utf-8")
    inspection = hypothesis.context.get("inspection") or {}
    writes = [
        item.get("name")
        for item in (inspection.get("state_variables") or {}).get("writes", [])
        if item.get("name")
    ]
    external = [
        f"{item.get('target')}.{item.get('method')}"
        for item in (inspection.get("calls") or {}).get("external", [])
    ]
    report = f"""# CenturionAttack — {hypothesis.rule}

## Judge calibration

**Verdict:** Adapter confirmed by forge test

## Finding

- **Rule:** `{hypothesis.rule}` — {ADAPTER_RULES.get(hypothesis.rule, "adapter")}
- **Contract:** `{hypothesis.contract}`
- **Function:** `{hypothesis.function}`
- **Signature:** `{inspection.get("signature", "")}`
- **Source:** `{inspection.get("file", "")}:{inspection.get("line", 0)}`

## Inspection

- **State writes:** {", ".join(writes) or "none"}
- **External calls:** {", ".join(external) or "none"}
- **Modifiers:** {", ".join(inspection.get("modifiers") or []) or "none"}
- **Visibility:** {inspection.get("visibility", "unknown")}

## Reproduction

```powershell
forge test --match-contract CenturionAttack -j 4 -vvvv
```

{hypothesis.detail}
"""
    report_path.write_text(report, encoding="utf-8")
    checks = {
        "target_resolved": True,
        "function_inspected": bool(inspection),
        "adapter_compiled": True,
        "impact_assertion": True,
        "trace_command": True,
        "fork_isolation": bool(hypothesis.context.get("fork")),
    }
    return {
        "source": hypothesis.source,
        "report": report,
        "paths": {"source": str(source_path), "report": str(report_path)},
        "checks": checks,
        "adapter": {
            "rule": hypothesis.rule,
            "contract": hypothesis.contract,
            "function": hypothesis.function,
            "signature": inspection.get("signature", ""),
        },
        "ai": ai_meta,
    }


def _load_knowledge(project_root: Path, classification: dict[str, Any]) -> list[dict[str, Any]]:
    """Load the relevant KB slice, including all 40 perp checks for perps."""
    cards_path = Path(__file__).resolve().parents[2] / "vuln_db/raw/kb_2026/cards.jsonl"
    if not cards_path.is_file():
        return []
    archetype = classification.get("primary", "")
    category_prefix = {
        "uniswap_v4_hook": "Spot DEX",
        "intent_erc7683": "Intent",
        "erc4626_lending_stablecoin": "Lending",
        "rwa": "RWA",
        "perp_dex": "Perp DEX",
        "lrt_staking_dao": "Staking",
        "bridge": "Bridge",
        "l2": "OWASP",
        "erc4337_eip7702": "Signatures",
        "zk_verifier": "Signatures",
    }.get(archetype, "")
    selected: list[dict[str, Any]] = []
    for line in cards_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        card = json.loads(line)
        if category_prefix and not str(card.get("category", "")).startswith(category_prefix):
            continue
        selected.append(
            {
                "id": card["id"],
                "title": card["title"],
                "category": card["category"],
                "detection": card["detection"],
                "immunefi": card["immunefi"],
                "c4": card["c4"],
                "sherlock": card["sherlock"],
            }
        )
    if archetype == "perp_dex":
        selected = [card for card in selected if "Perp DEX" in card["category"]]
    return selected


def _git_head(root: Path) -> str:
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return completed.stdout.strip().lower() if completed.returncode == 0 else ""


def _preflight(
    root: Path, expected_commit: str | None
) -> str:
    """Return a rejection reason, or an empty string when the audit may start."""
    if not (root / "foundry.toml").is_file():
        return "Not a Solidity/Foundry project: foundry.toml is missing"
    if next(root.rglob("*.sol"), None) is None:
        return "Not a Solidity/Foundry project: no .sol file found"
    if expected_commit:
        expected = str(expected_commit).strip().lower()
        head = _git_head(root)
        if not head:
            return (
                "expected commit check failed: git HEAD could not be resolved "
                f"for {root}"
            )
        if not (head == expected or head.startswith(expected)):
            return (
                "expected commit mismatch: "
                f"expected {expected_commit}, git HEAD is {head}"
            )
    return ""


def _write_handoff(
    root: Path,
    surface: dict[str, Any],
    classification: dict[str, Any],
    knowledge: list[dict[str, Any]],
    out_dir: str | Path | None,
    *,
    force_shards: bool = False,
) -> dict[str, Any]:
    """Write the agent handoff independently of Step 4 / fuzzer outcomes."""
    from vuln_forge.core.agent_handoff import build_agent_handoff, write_fallback_handoff

    destination = (
        (Path(out_dir) / "agent_handoff").resolve()
        if out_dir
        else root / "centurion_output" / "agent_handoff"
    )
    try:
        return build_agent_handoff(
            root,
            surface,
            classification,
            knowledge,
            out_dir=destination,
            force_shards=force_shards,
        )
    except Exception as error:  # noqa: BLE001 - handoff must always exist
        return write_fallback_handoff(
            destination,
            f"handoff generation failed: {error}",
            project_root=root,
        )


def run_closed_loop_audit(
    project_root: str | Path,
    target: str = "",
    rpc_url: str = "",
    fork_block: int = 0,
    contract: str = "",
    function: str = "",
    iterations: int = 2,
    out_dir: str | Path | None = None,
    tools_runner: Any | None = None,
    forge_runner: Any | None = None,
    halmos_runner: Any | None = None,
    execute: bool = True,
    ai_provider: str = "",
    ai_model: str = "",
    ai_context: dict[str, Any] | None = None,
    ai_transport: Any | None = None,
    invariant_runs: int = 256,
    invariant_depth: int = 32,
    fuzzer: str = "auto",
    medusa_config: dict[str, Any] | None = None,
    judge_platform: str = "sherlock",
    scope_file: str | Path | None = None,
    expected_commit: str | None = None,
    force_shards: bool = False,
) -> dict[str, Any]:
    root = Path(project_root)
    if not root.exists():
        raise FileNotFoundError(f"project root not found: {root}")
    root = root.resolve()
    rejection = _preflight(root, expected_commit)
    if rejection:
        return {
            "project_root": str(root),
            "status": "rejected",
            "reason": rejection,
            "steps": [],
            "classification": {},
            "confirmed": [],
            "poc": None,
            "calibration": {"passed": False, "checks": {}, "reason": rejection},
        }
    scope = Scope.from_file(scope_file, root) if scope_file else None
    tools = tools_runner or StaticToolsRunner()
    forge = forge_runner or ForgeExecutor(root)
    halmos = halmos_runner or HalmosExecutor(root)
    steps: list[dict[str, Any]] = []

    fixture_error = ""
    try:
        fixtures = discover_fixtures(root)
    except Exception as error:  # noqa: BLE001 - fixture discovery is auxiliary
        fixtures = []
        fixture_error = str(error)

    try:
        low_report = scan_low_level_traps(root, scope=scope)
    except TypeError:
        # Backward-compatible with auxiliary runners/tests that accept only root.
        low_report = scan_low_level_traps(root)
    if scope is not None:
        low_report["findings"] = [
            item
            for item in low_report.get("findings", [])
            if scope.contains(root / str(item.get("file") or ""))
        ]
        low_report["summary"] = {
            "total": len(low_report["findings"]),
            "critical": sum(
                1 for item in low_report["findings"] if item.get("severity") == "critical"
            ),
            "high": sum(
                1 for item in low_report["findings"] if item.get("severity") == "high"
            ),
            "medium": sum(
                1 for item in low_report["findings"] if item.get("severity") == "medium"
            ),
            "by_code": {},
        }
    if execute:
        try:
            static = tools.run(root, scope_file=scope_file)
        except TypeError:
            static = tools.run(root)
    else:
        static = {"solguard": {"status": "skipped"}}
    attack_surface = (
        collect_attack_surface(root, scope_file=scope_file)
        if execute
        else {"status": "skipped", "reason": "execution disabled"}
    )
    steps.append(
        {
            "step": 1,
            "name": "SolGuard Static Recon & Compiler Audit",
            "status": "complete",
            "low_level": low_report["summary"],
            "low_level_findings": low_report["findings"],
            "solguard": {
                "status": static.get("solguard", {}).get("status", "unknown"),
                "summary": static.get("solguard", {}).get("summary", {}),
                "returncode": static.get("solguard", {}).get("returncode"),
                "findings": static.get("solguard", {}).get("findings", []),
            },
            "attack_surface": attack_surface,
            "test_fixtures": len(fixtures),
            **({"fixture_error": fixture_error} if fixture_error else {}),
            "tools": {
                name: result.get("status", "complete" if result.get("returncode") in (0, 1) else "failed")
                for name, result in static.items()
            },
        }
    )

    try:
        classification = classify_vertical(root, scope=scope)
    except TypeError:
        classification = classify_vertical(root)
    knowledge = _load_knowledge(root, classification)
    steps.append(
        {
            "step": 2,
            "name": "Vertical Classification & Invariant Loading",
            "status": "complete",
            "archetype": classification["primary"],
            "archetype_name": classification["primary_name"],
            "confidence": classification["confidence"],
            "invariants": classification.get("invariants", []),
            "knowledge_cards": knowledge,
            "knowledge_count": len(knowledge),
        }
    )

    # Stage 24: the handoff is a first-class artifact, not a side effect of
    # Step 4.  Write it before the fuzzer/symbolic stage so a parser edge,
    # missing optional binary or failed invariant run cannot remove it.
    handoff_result: dict[str, Any] = {
        "status": "skipped",
        "reason": "execution disabled",
    }
    if execute:
        handoff_result = _write_handoff(
            root,
            attack_surface,
            classification,
            knowledge,
            out_dir,
            force_shards=force_shards,
        )
    steps[1]["handoff"] = handoff_result

    hypotheses = _hypotheses(
        root,
        classification,
        low_report,
        target,
        rpc_url=rpc_url,
        fork_block=fork_block,
        static_report=static.get("solguard", {}),
        fixtures=fixtures,
    )
    ai_config = (
        AIConfig.from_env(ai_provider, ai_model)
        if ai_provider and ai_provider.lower() not in {"none", "off"}
        else None
    )
    adapter_hypotheses = [item for item in hypotheses if item.kind == "adapter"]
    other_hypotheses = [item for item in hypotheses if item.kind != "adapter"]
    confirmed: list[Hypothesis] = []
    defi_result: dict[str, Any] = {
        "status": "skipped",
        "reason": "execution disabled",
        "harnesses": [],
    }
    if execute:
        confirmed.extend(
            _serial(
                _run_adapters,
                adapter_hypotheses,
                forge,
                ai_config=ai_config,
                ai_transport=ai_transport,
            )
        )
        confirmed.extend(
            _serial(_run_hypotheses, other_hypotheses, forge, iterations)
        )
        defi_result = _serial(
            run_defi_harnesses,
            root,
            attack_surface,
            classification,
            fixtures=fixtures,
            contract=contract,
            forge_runner=forge,
            out_dir=(Path(out_dir) / "defi") if out_dir else None,
            include_flashloan=True,
            include_dust=False,
        )
    else:
        for hypothesis in hypotheses:
            hypothesis.status = "skipped"
            hypothesis.detail = "execution disabled"
    hypothesis_result: dict[str, Any] = {
        "status": "skipped",
        "reason": "execution disabled",
    }
    if execute:
        if ai_config is None and ai_transport is None:
            hypothesis_result = {
                "status": "skipped",
                "reason": "AI provider disabled",
            }
        else:
            hypothesis_out = (
                (Path(out_dir) / "agent_handoff")
                if out_dir and ai_config is not None and ai_config.is_agent
                else (Path(out_dir) / "hypotheses")
                if out_dir
                else None
            )
            hypothesis_result = _serial(
                run_hypothesis_loop,
                root,
                attack_surface,
                classification,
                knowledge,
                ai_config=ai_config,
                ai_transport=ai_transport,
                forge_runner=forge,
                fixtures=fixtures,
                out_dir=hypothesis_out,
            )
    steps.append(
        {
            "step": 3,
            "name": "Iterative Refutation via Execution",
            "status": "complete" if execute else "skipped",
            "tested": len(hypotheses),
            "confirmed": (
                len(confirmed)
                + int(hypothesis_result.get("confirmed", 0))
                + int(defi_result.get("confirmed", 0))
            ),
            "llm_confirmed": int(hypothesis_result.get("confirmed", 0)),
            "llm_refuted": int(hypothesis_result.get("refuted", 0)),
            "defi_confirmed": int(defi_result.get("confirmed", 0)),
            "defi_refuted": int(defi_result.get("refuted", 0)),
            "discarded": len(hypotheses) - len(confirmed),
            "hypotheses": [hypothesis.to_dict() for hypothesis in hypotheses],
            "hypothesis_engine": hypothesis_result,
            "defi_harnesses": defi_result,
        }
    )

    math_targets: list[dict[str, Any]] = []
    symbolic: dict[str, Any] = {
        "status": "skipped",
        "targets": math_targets,
        "reason": "execution disabled",
    }
    if execute:
        try:
            try:
                math_targets = extract_math_targets(root, scope=scope)
            except TypeError:
                math_targets = extract_math_targets(root)
            symbolic = {
                "status": "skipped",
                "targets": math_targets,
                "reason": "no supported math target",
            }
            if math_targets:
                source = symbolic_source(math_targets)
                has_properties = "function testFuzz_" in source
                if not has_properties:
                    symbolic = {
                        "status": "skipped",
                        "targets": math_targets,
                        "reason": "no supported math property for the discovered signatures",
                    }
                elif halmos is not None and getattr(halmos, "available", False):
                    symbolic = _serial(halmos.run_symbolic, source, "CenturionSymbolic")
                    symbolic["runner"] = "halmos"
                    symbolic["targets"] = math_targets
                elif forge is not None and getattr(forge, "available", True):
                    result = _serial(forge.run_test, source, "CenturionSymbolic")
                    status = result.get("status", "skipped")
                    symbolic = {
                        "status": "passed" if status == "passed" else "failed" if status == "failed" else "skipped",
                        "runner": "forge-fuzz",
                        "trace": result.get("trace", ""),
                        "returncode": result.get("returncode"),
                        "reason": result.get("reason", ""),
                        "targets": math_targets,
                    }
                else:
                    symbolic = {
                        "status": "skipped",
                        "targets": math_targets,
                        "reason": "neither halmos nor forge is available",
                    }
        except Exception as error:  # noqa: BLE001 - Step 4 must not abort the audit
            symbolic = {
                "status": "failed",
                "targets": math_targets,
                "reason": f"symbolic step failed: {error}",
            }
    requested_fuzzer = (fuzzer or "auto").lower()
    if requested_fuzzer not in {"foundry", "medusa", "auto"}:
        requested_fuzzer = "auto"
    halmos_present = bool(getattr(halmos, "available", False)) or bool(
        shutil.which("halmos")
    )
    medusa_present = bool(medusa_available())
    fuzzer_note = ""
    fuzzer = requested_fuzzer
    if requested_fuzzer == "auto" and not (halmos_present and medusa_present):
        missing = [
            name
            for name, present in (("medusa", medusa_present), ("halmos", halmos_present))
            if not present
        ]
        fuzzer = "foundry"
        fuzzer_note = (
            "auto: optional binary not installed ("
            + ", ".join(missing)
            + "); using foundry (informational, not a failure)"
        )
    elif requested_fuzzer == "medusa" and not medusa_present:
        fuzzer = "foundry"
        fuzzer_note = "medusa not installed; using foundry (informational, not a failure)"
    invariant_result: dict[str, Any] = {
        "status": "skipped",
        "reason": "execution disabled",
    }
    medusa_result: dict[str, Any] = {
        "status": "skipped",
        "reason": "execution disabled",
    }

    def _run_invariants() -> dict[str, Any]:
        try:
            return _serial(
                run_stateful_invariants,
                root,
                attack_surface,
                classification,
                fixtures=fixtures,
                contract=contract,
                runs=invariant_runs,
                depth=invariant_depth,
                out_dir=(Path(out_dir) / "invariants") if out_dir else None,
                scope=scope,
            )
        except TypeError:
            return _serial(
                run_stateful_invariants,
                root,
                attack_surface,
                classification,
                fixtures=fixtures,
                contract=contract,
                runs=invariant_runs,
                depth=invariant_depth,
                out_dir=(Path(out_dir) / "invariants") if out_dir else None,
            )
        except Exception as error:  # noqa: BLE001 - Step 4 must not abort the audit
            return {
                "status": "failed",
                "reason": f"stateful invariants failed: {error}",
            }

    if execute:
        medusa_config_obj: MedusaConfig | None = None
        if medusa_config:
            try:
                medusa_config_obj = MedusaConfig(**medusa_config)
            except TypeError as error:
                medusa_result = {
                    "status": "skipped",
                    "reason": f"invalid medusa_config: {error}",
                }
        if fuzzer in {"medusa", "auto"} and medusa_present:
            try:
                medusa_result = _serial(
                    run_medusa_fuzzing,
                    root,
                    attack_surface,
                    classification,
                    fixtures=fixtures,
                    contract=contract,
                    config=medusa_config_obj,
                    out_dir=(Path(out_dir) / "medusa") if out_dir else None,
                    forge_runner=forge,
                )
            except Exception as error:  # noqa: BLE001 - optional fuzzer
                medusa_result = {
                    "status": "skipped",
                    "reason": f"medusa failed, using foundry: {error}",
                }
            if medusa_result.get("status") == "confirmed":
                invariant_result = medusa_result
                invariant_result["fuzzer"] = "medusa"
            else:
                invariant_result = _run_invariants()
                invariant_result["medusa"] = medusa_result
                invariant_result["fuzzer"] = "foundry-fallback"
        elif fuzzer in {"medusa", "auto"}:
            medusa_result = {
                "status": "skipped",
                "reason": "medusa not installed",
            }
            invariant_result = _run_invariants()
            invariant_result["medusa"] = medusa_result
            invariant_result["fuzzer"] = "foundry"
        else:
            invariant_result = _run_invariants()
            medusa_result = {
                "status": "skipped",
                "reason": (
                    "medusa not installed"
                    if not medusa_present
                    else "fuzzer=foundry"
                ),
            }
            invariant_result["medusa"] = medusa_result
            invariant_result["fuzzer"] = "foundry"
    steps.append(
        {
            "step": 4,
            "name": "Property Fuzzing & Symbolic Edge Cases",
            "status": symbolic.get("status", "skipped"),
            "targets": math_targets,
            "result": symbolic,
            "invariant": invariant_result,
            "medusa": medusa_result,
            "fuzzer": fuzzer,
            "requested_fuzzer": requested_fuzzer,
            "optional_tools": {
                "medusa": medusa_present,
                "halmos": halmos_present,
            },
            "fuzzer_note": fuzzer_note,
        }
    )

    poc = None
    ai_meta: dict[str, Any] = {"provider": ai_provider, "filled": False}
    calibration: dict[str, Any] = {"passed": False, "checks": {}, "reason": "no confirmed hypothesis"}
    judge_finding: dict[str, Any] = {}
    target_out = Path(out_dir) if out_dir else root / "centurion_output"
    adapter_confirmed = [item for item in confirmed if item.kind == "adapter"]
    defi_confirmed = [
        item
        for item in (defi_result.get("harnesses") or [])
        if item.get("status") == "confirmed"
    ]
    if adapter_confirmed:
        chosen = adapter_confirmed[0]
        if ai_config is not None:
            ai_meta = {
                "provider": ai_config.provider,
                "model": ai_config.model,
                "filled": chosen.ai_filled,
            }
        poc = _write_adapter_poc(chosen, target_out, ai_meta)
        poc["trace"] = chosen.trace
        poc["verification_status"] = "passed"
        poc["verification_kind"] = "forge-replay"
        judge_finding = {
            "severity": "high",
            "description": chosen.detail,
            "file": (chosen.context.get("inspection") or {}).get("file", ""),
            "function": chosen.function,
            "line": (chosen.context.get("inspection") or {}).get("line", 0),
        }
        for finding in (steps[0].get("solguard", {}) or {}).get("findings", []):
            if finding.get("rule_id") == chosen.rule:
                judge_finding = {**finding, "description": finding.get("description", chosen.detail)}
                break
    elif defi_confirmed:
        chosen_defi = defi_confirmed[0]
        poc = {
            "source": chosen_defi.get("source", ""),
            "trace": chosen_defi.get("trace", ""),
            "checks": {
                "target_resolved": True,
                "harness_compiled": True,
                "impact_assertion": True,
                "trace_command": True,
            },
            "adapter": {
                "kind": chosen_defi.get("kind"),
                "contract": chosen_defi.get("contract_name"),
                "function": ", ".join(chosen_defi.get("functions") or []),
            },
            "impact_verified": True,
            "verification_status": "passed",
            "verification_kind": "forge-replay",
            "ai": ai_meta,
        }
        judge_finding = {
            "severity": "high",
            "description": chosen_defi.get("title", ""),
            "attack_class": chosen_defi.get("attack_class", ""),
            "function": ", ".join(chosen_defi.get("functions") or []),
        }
        (target_out / "CenturionAttack.t.sol").write_text(
            str(poc["source"]), encoding="utf-8"
        )
    elif (
        invariant_result.get("status") == "confirmed"
        and (invariant_result.get("replay") or {}).get("status") == "passed"
    ):
        replay = invariant_result.get("replay") or {}
        replay_source = str(replay.get("source") or "")
        source = ""
        if replay_source and Path(replay_source).is_file():
            source = Path(replay_source).read_text(encoding="utf-8", errors="replace")
        poc = {
            "source": source,
            "trace": str(invariant_result.get("trace") or ""),
            "checks": {
                "target_resolved": True,
                "harness_compiled": True,
                "impact_assertion": True,
                "trace_command": True,
                "replay_passed": True,
            },
            "impact_verified": True,
            "verification_status": "passed",
            "verification_kind": "invariant-replay",
            "exploit_name": f"Invariant breach: {invariant_result.get('broken_invariant', '')}",
            "adapter": {
                "kind": "stateful_invariant",
                "contract": invariant_result.get("contract", ""),
                "function": invariant_result.get("broken_invariant", ""),
            },
            "ai": ai_meta,
        }
        judge_finding = {
            "severity": "high",
            "description": str(invariant_result.get("broken_invariant") or "stateful invariant violation"),
            "attack_class": "invariant_violation",
        }
        if source:
            (target_out / "CenturionAttack.t.sol").write_text(
                source, encoding="utf-8"
            )
    elif confirmed:
        chosen = confirmed[0]
        builder = DeFiHackLabsPoCBuilder(
            target=target,
            rpc_url=rpc_url,
            fork_block=fork_block,
            steps=[] if ai_provider and ai_provider.lower() not in {"none", "off"} else [
                AttackStep(name=hypothesis.title, call="// confirmed exploit step") for hypothesis in confirmed[:3]
            ],
            report_notes=[f"Confirmed by {hypothesis.id}: {hypothesis.detail}" for hypothesis in confirmed],
        )
        if ai_provider and ai_provider.lower() not in {"none", "off"}:
            context = dict(ai_context or {})
            if contract and function and not context.get("function_source"):
                try:
                    inspection = inspect_function(root, contract, function)
                    context.setdefault("function_source", inspection.get("source", ""))
                    context.setdefault("function_signature", inspection.get("signature", ""))
                    context.setdefault("inspection", inspection)
                except Exception as error:
                    context.setdefault("inspection_error", str(error))
            context.setdefault("protocol", classification.get("primary_name", ""))
            context.setdefault("target_chain", "Fork")
            context.setdefault("token_addresses", [])
            if knowledge:
                context.setdefault("card", knowledge[0])
            try:
                builder.fill_with_ai(
                    context,
                    config=AIConfig.from_env(ai_provider, ai_model),
                    transport=ai_transport,
                )
                ai_meta = {**builder.ai_metadata, "provider": ai_provider}
            except Exception as error:
                ai_meta = {"provider": ai_provider, "filled": False, "error": str(error)}
        poc = builder.build(target_out)
        poc["ai"] = ai_meta
        poc["trace"] = chosen.trace
        poc["verification_status"] = "passed"
        poc["verification_kind"] = "forge-replay"
    if poc is not None and not judge_finding:
        judge_finding = {
            "severity": "high",
            "description": poc.get("exploit_name", "confirmed exploit"),
        }
    if poc is not None:
        source = str(poc.get("source") or "")
        if not poc.get("impact_verified"):
            poc["impact_verified"] = bool(
                (poc.get("checks") or {}).get("impact_assertion")
                or re.search(r"assert(?:Gt|Ge|Lt|Le|Eq)\s*\(", source)
            )
        judge = calibrate_submission(
            poc,
            judge_finding,
            platform=judge_platform,
            bug_class=str(judge_finding.get("attack_class") or ""),
            dos=str(judge_finding.get("attack_class") or "").lower() == "dos",
            verified=(
                poc.get("verification_status") == "passed"
                and poc.get("verification_kind")
                in {"verify-poc", "replay", "forge-replay", "invariant-replay"}
            ),
        )
        poc["judge"] = judge
        impact = parse_impact(str(poc.get("trace") or ""), source)
        poc["impact"] = impact
        if judge.get("valid"):
            path_lines = [
                line.strip()
                for line in str(poc.get("trace") or "").splitlines()
                if "calldata=" in line or "call_" in line
            ][:10]
            if not path_lines:
                path_lines = [str(judge_finding.get("function") or "confirmed exploit path")]
            report = render_submission_report(
                title=str(poc.get("exploit_name") or judge_finding.get("title") or "Centurion finding"),
                severity=str(judge.get("calibrated_severity") or "invalid"),
                summary=str(judge_finding.get("description") or "Confirmed by Forge execution."),
                root_cause=(
                    f"- **File:** `{judge_finding.get('file', 'unknown')}:{judge_finding.get('line', 0)}`\n"
                    f"- **Function:** `{judge_finding.get('function', 'unknown')}`"
                ),
                attack_path=path_lines,
                impact=impact,
                poc_source=source,
                command="forge test --match-contract CenturionAttack -j 4 -vvvv",
                mitigation=str(judge_finding.get("recommendation") or "Apply checks-effects-interactions, explicit accounting deltas and a reentrancy guard."),
                judge=judge,
            )
            (target_out / "EXPORTED_REPORT.md").write_text(report, encoding="utf-8")
            poc["report"] = report
        calibration = {
            "passed": bool(judge.get("valid")),
            "checks": poc.get("checks", {}),
            "judge": judge,
        }
    steps.append(
        {
            "step": 5,
            "name": "Platform Calibration Gate",
            "status": (
                "passed"
                if calibration.get("passed")
                else "skipped"
                if poc is None
                else "blocked"
            ),
            "reason": (
                ""
                if calibration.get("passed")
                else "no confirmed hypothesis"
                if poc is None
                else calibration.get("reason", "judge calibration rejected impact")
            ),
            "calibration": calibration,
        }
    )

    execution_confirmed = bool(confirmed) or bool(defi_confirmed) or (
        invariant_result.get("status") == "confirmed"
    )
    if execution_confirmed and calibration.get("passed"):
        status = "confirmed"
    elif execution_confirmed:
        status = "needs_calibration"
    elif execute:
        status = "inconclusive"
    else:
        status = "static_only"

    payload = {
        "project_root": str(root),
        "status": status,
        "steps": steps,
        "classification": classification,
        "confirmed": [hypothesis.to_dict() for hypothesis in confirmed],
        "poc": poc,
        "calibration": calibration,
        "handoff": handoff_result,
        "fuzzer": {
            "requested": requested_fuzzer,
            "effective": fuzzer,
            "note": fuzzer_note,
            "optional_tools": {
                "medusa": medusa_present,
                "halmos": halmos_present,
            },
        },
    }
    try:
        payload["triage_pack"] = build_triage_pack(
            payload,
            root,
            target_out,
            surface=attack_surface,
            scope=scope,
        )
    except Exception as error:  # noqa: BLE001 - pack generation is auxiliary
        payload["triage_pack"] = {"status": "error", "reason": str(error)}
    return payload


def run_closed_loop_json(project_root: str | Path, **kwargs: Any) -> str:
    return json.dumps(run_closed_loop_audit(project_root, **kwargs), ensure_ascii=False, indent=2)
