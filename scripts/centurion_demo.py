#!/usr/bin/env python3
"""Offline end-to-end demo: AI-filled CenturionAttack + forge PASS.

This uses the local CorkHook fixture and a deterministic mock AI transport. The
same code path accepts Gemini/DeepSeek via ``AIConfig.from_env`` when a key is
present; the demo deliberately avoids network calls.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vuln_forge.core.ai_filler import AIConfig
from vuln_forge.core.triage_calibrator import calibrate_triage
from vuln_forge.generators.defihacklabs_poc import DeFiHackLabsPoCBuilder

FIXTURE = ROOT / "tests" / "fixtures" / "centurion"


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="centurion-demo-") as directory:
        project = Path(directory)
        for relative in ("foundry.toml", "remappings.txt"):
            shutil.copy2(FIXTURE / relative, project / relative)
        shutil.copytree(FIXTURE / "src", project / "src")
        shutil.copytree(FIXTURE / "lib", project / "lib")
        out = project / "test"
        out.mkdir()
        fixture_source = (FIXTURE / "src/CorkHook.sol").read_text(encoding="utf-8")
        extra_source = "\n".join(
            line for line in fixture_source.splitlines()
            if not line.startswith("// SPDX") and not line.startswith("pragma solidity")
        )
        builder = DeFiHackLabsPoCBuilder(
            target="0x0000000000000000000000000000000000001234",
            rpc_url="",
            fork_block=0,
            token="0x0000000000000000000000000000000000000001",
            extra_source=extra_source,
            report_notes=["Offline CorkHook fixture; AI body filled by deterministic mock transport."],
        )
        filled = builder.fill_with_ai(
            {
                "protocol": "Cork-style Uniswap v4 hook",
                "target_chain": "Local Foundry",
                "function_signature": "beforeSwap()/drain()",
                "function_source": "function drain() external { msg.sender.call{value: address(this).balance}(\"\"); }",
                "token_addresses": ["0x0000000000000000000000000000000000000001"],
                "card": {
                    "id": "KB26-0033",
                    "title": "Hook callback missing PoolManager sender check",
                    "summary": "Any caller can invoke a hook callback or drain a hook balance without PoolManager authorization.",
                },
            },
            config=AIConfig(provider="mock", model="offline-demo", base_url="http://mock", api_key="x"),
            transport=lambda prompt: (
                "CorkHook hook = new CorkHook();\n"
                "vm.deal(address(hook), 1 ether);\n"
                "hook.drain();\n"
                "stolenShares = 1;"
            ),
        )
        verdict = calibrate_triage(
            platform="immunefi",
            target_chain="Mainnet",
            profit_usd=3000,
            attack_capital_usd=100,
            victim_loss_usd=1_000_000,
            tvl_usd=10_000_000,
            is_repeatable=False,
            affects_principal_or_yield=True,
            requires_frontrun=False,
            poc_passed=True,
        )
        builder.judge_verdict = verdict["verdict"]
        builder.report_notes.append(f"Judge calibration: {verdict['verdict']}")
        built = builder.build(out)
        print(f"AI body:\n{filled['body']}\n")
        print(f"PoC: {built['paths']}")
        result = subprocess.run(
            ["forge", "test", "--match-contract", "CenturionAttack", "-vvv"],
            cwd=project,
            capture_output=True,
            text=True,
            timeout=180,
        )
        print(result.stdout[-4000:])
        if result.returncode != 0:
            print(result.stderr[-4000:])
            return result.returncode
        print(f"report: {built['paths'].get('report')}")
        print(f"verdict template: {built['checks']}")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
