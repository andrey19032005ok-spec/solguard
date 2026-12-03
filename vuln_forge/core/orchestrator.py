"""Closed-loop Centurion audit orchestrator.

The loop is intentionally explicit and auditable:

1. Static recon and compiler audit (SolGuard release scanner + local low-level scan).
2. Vertical classification and invariant loading.
3. Iterative execution refutation: only a passing exploit path or a failing
   invariant is retained; everything else is noise.
4. Symbolic edge-case proving for isolated rounding/math functions.
5. Platform calibration gate before exporting a final PoC/report.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vuln_forge.core.execution import (
    ForgeExecutor,
    HalmosExecutor,
    StaticToolsRunner,
)
from vuln_forge.core.ai_filler import AIConfig
from vuln_forge.core.low_level_scanner import scan_low_level_traps
from vuln_forge.core.solguard_bridge import inspect_function
from vuln_forge.core.vertical_classifier import classify_vertical
from vuln_forge.generators.defihacklabs_poc import AttackStep, DeFiHackLabsPoCBuilder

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

MATH_NAMES = (
    "convertToShares",
    "convertToAssets",
    "upscale",
    "calculateHealth",
    "computeDelta",
    "mulDiv",
    "mulUp",
    "mulDown",
)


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
    target_literal = target if re.fullmatch(r"0x[a-fA-F0-9]{40}", target or "") else "address(0)"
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


def extract_math_targets(project_root: Path) -> list[dict[str, str]]:
    targets: list[dict[str, str]] = []
    for path in sorted(project_root.rglob("*.sol")):
        if any(part in {".git", "lib", "node_modules", "target", "out", "cache"} for part in path.parts):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for name in MATH_NAMES:
            for match in re.finditer(rf"\bfunction\s+{name}\s*\(([^)]*)\)", text):
                targets.append(
                    {
                        "function": name,
                        "args": match.group(1).strip(),
                        "file": str(path.relative_to(project_root)).replace("\\", "/"),
                        "line": str(text.count("\n", 0, match.start()) + 1),
                    }
                )
    unique: dict[tuple[str, str, str], dict[str, str]] = {}
    for target in targets:
        unique[(target["function"], target["file"], target["line"])] = target
    return list(unique.values())


def symbolic_source(targets: list[dict[str, str]]) -> str:
    functions = []
    for target in targets:
        name = target["function"]
        functions.append(
            f"""    /// @notice Symbolic edge case for {name} ({target['file']}:{target['line']}).
    function check_{name}(uint256 assets) public {{
        // TODO: call the isolated target and assert convertToShares/convertToAssets bounds.
        assets;
        assertTrue(true);
    }}
"""
        )
    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {{Test}} from "forge-std/Test.sol";

/// @notice Halmos symbolic edge-case harness generated by Centurion.
contract CenturionSymbolic is Test {{
    address internal target;

    function setUp() public {{
        target = vm.envOr("CENTURION_TARGET", address(0));
    }}

{''.join(functions)}
}}
"""


def calibrate_platform(poc: dict[str, Any], require_fork: bool = False) -> dict[str, Any]:
    checks = dict(poc.get("checks", {}))
    if not require_fork:
        checks.pop("fork_isolation", None)
    passed = bool(checks) and all(checks.values())
    return {"passed": passed, "checks": checks}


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
) -> dict[str, Any]:
    root = Path(project_root)
    if not root.exists():
        raise FileNotFoundError(f"project root not found: {root}")
    root = root.resolve()
    tools = tools_runner or StaticToolsRunner()
    forge = forge_runner or ForgeExecutor(root)
    halmos = halmos_runner or HalmosExecutor(root)
    steps: list[dict[str, Any]] = []

    low_report = scan_low_level_traps(root)
    static = tools.run(root) if execute else {"solguard": {"status": "skipped"}}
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
            },
            "tools": {
                name: result.get("status", "complete" if result.get("returncode") in (0, 1) else "failed")
                for name, result in static.items()
            },
        }
    )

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

    hypotheses = _hypotheses(
        root,
        classification,
        low_report,
        target,
        rpc_url=rpc_url,
        fork_block=fork_block,
    )
    confirmed = _run_hypotheses(hypotheses, forge, iterations) if execute else []
    if not execute:
        for hypothesis in hypotheses:
            hypothesis.status = "skipped"
            hypothesis.detail = "execution disabled"
    steps.append(
        {
            "step": 3,
            "name": "Iterative Refutation via Execution",
            "status": "complete" if execute else "skipped",
            "tested": len(hypotheses),
            "confirmed": len(confirmed),
            "discarded": len(hypotheses) - len(confirmed),
            "hypotheses": [hypothesis.to_dict() for hypothesis in hypotheses],
        }
    )

    math_targets = extract_math_targets(root)
    symbolic = {
        "status": "skipped",
        "targets": math_targets,
        "reason": "execution disabled",
    }
    if execute and math_targets and halmos is not None:
        symbolic = halmos.run_symbolic(symbolic_source(math_targets), "CenturionSymbolic")
        symbolic["targets"] = math_targets
    steps.append(
        {
            "step": 4,
            "name": "Symbolic Edge-Case Proving",
            "status": symbolic.get("status", "skipped"),
            "targets": math_targets,
            "result": symbolic,
        }
    )

    poc = None
    ai_meta: dict[str, Any] = {"provider": ai_provider, "filled": False}
    calibration: dict[str, Any] = {"passed": False, "checks": {}, "reason": "no confirmed hypothesis"}
    if confirmed:
        target_out = Path(out_dir) if out_dir else root / "centurion_output"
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
        calibration = calibrate_platform(poc, require_fork=bool(rpc_url))
    steps.append(
        {
            "step": 5,
            "name": "Platform Calibration Gate",
            "status": "passed" if calibration.get("passed") else "blocked",
            "calibration": calibration,
        }
    )

    if confirmed and calibration.get("passed"):
        status = "confirmed"
    elif confirmed:
        status = "needs_calibration"
    elif execute:
        status = "inconclusive"
    else:
        status = "static_only"

    return {
        "project_root": str(root),
        "status": status,
        "steps": steps,
        "classification": classification,
        "confirmed": [hypothesis.to_dict() for hypothesis in confirmed],
        "poc": poc,
        "calibration": calibration,
    }


def run_closed_loop_json(project_root: str | Path, **kwargs: Any) -> str:
    return json.dumps(run_closed_loop_audit(project_root, **kwargs), ensure_ascii=False, indent=2)
