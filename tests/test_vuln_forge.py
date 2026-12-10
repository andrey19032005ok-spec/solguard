"""Self-tests for the Centurion Python suite.

Run from the repository root:
    python -m unittest tests.test_vuln_forge -v
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vuln_forge.core.ai_filler import AIConfig, AIFiller
from vuln_forge.core.adapters import MARKER, build_adapter
from vuln_forge.core.invariant_gen import InvariantSuiteBuilder, generate_invariant_suite
from vuln_forge.core.low_level_scanner import scan_low_level_traps
from vuln_forge.core.math_props import extract_math_targets, symbolic_source
from vuln_forge.core.onchain import fetch_verified, prepare_workspace
from vuln_forge.core.orchestrator import (
    STRESS_PATTERNS,
    _hypotheses,
    _run_adapters,
    run_closed_loop_audit,
    stress_test_source,
)
from vuln_forge.core.vertical_classifier import classify_vertical
from vuln_forge.generators.defihacklabs_poc import DeFiHackLabsPoCBuilder
from vuln_forge.generators.halmos_runner import loop_bound
from vuln_forge.generators.medusa_runner import build_config

ROOT = Path(__file__).resolve().parents[1]


class KnowledgeBaseTests(unittest.TestCase):
    def test_auto_config_falls_back_to_agent_without_keys(self):
        detected = {
            "available": True,
            "base_url": "http://127.0.0.1:11434",
            "openai_base_url": "http://127.0.0.1:11434/v1",
            "models": [{"name": "qwen2.5-coder:7b"}],
            "preferred": "qwen2.5-coder:7b",
        }
        env = {
            "DEEPSEEK_API_KEY": "",
            "GEMINI_API_KEY": "",
            "SOLGUARD_AI_PROVIDER": "",
            "OLLAMA_HOST": "",
        }
        with patch.dict(os.environ, env, clear=False), patch(
            "vuln_forge.core.ollama.detect", return_value=detected
        ) as detect_mock:
            config = AIConfig.from_env("auto")
        self.assertEqual(config.provider, "agent")
        self.assertTrue(config.is_agent)
        self.assertFalse(config.enabled)
        detect_mock.assert_not_called()

    def test_explicit_ollama_config_uses_detection(self):
        detected = {
            "available": True,
            "base_url": "http://127.0.0.1:11434",
            "openai_base_url": "http://127.0.0.1:11434/v1",
            "models": [
                {"name": "qwen2.5-coder:7b"},
                {"name": "centurion-deep:latest"},
            ],
            "preferred": "centurion-deep:latest",
        }
        env = {
            "DEEPSEEK_API_KEY": "",
            "GEMINI_API_KEY": "",
            "SOLGUARD_AI_PROVIDER": "",
            "OLLAMA_HOST": "",
        }
        with patch.dict(os.environ, env, clear=False), patch(
            "vuln_forge.core.ollama.detect", return_value=detected
        ):
            config = AIConfig.from_env("ollama")
        self.assertEqual(config.provider, "ollama")
        self.assertEqual(config.model, "centurion-deep:latest")
        self.assertEqual(config.base_url, "http://127.0.0.1:11434/v1")
        self.assertTrue(config.enabled)
        self.assertEqual(config.extra["ollama"]["preferred"], "centurion-deep:latest")

    def test_cards_have_five_attributes(self):
        cards = [
            json.loads(line)
            for line in (ROOT / "vuln_db/raw/kb_2026/cards.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(cards), 140)
        for card in cards:
            for field in ("summary", "root_cause", "antipattern", "detection", "immunefi", "c4", "sherlock"):
                self.assertTrue(card.get(field), f"{card.get('id')} missing {field}")
        manifest = json.loads((ROOT / "vuln_db/raw/kb_2026/manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["cards"], len(cards))
        self.assertEqual(manifest["categories"].get("Perp DEX / Derivatives"), 40)

    def test_rank_vectors_self_test_and_symbol_index(self):
        result = subprocess.run(
            [sys.executable, "scripts/rank_vectors.py", "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        index = json.loads((ROOT / "vuln_db/index/symbol_index.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(index["cards"], 140)
        self.assertGreater(len(index["symbols"]), 100)


class ClassifierTests(unittest.TestCase):
    def test_uniswap_v4_hook(self):
        source = "contract AlphaHook { IPoolManager poolManager; function beforeSwap(bytes calldata) external { require(msg.sender == address(poolManager)); } }"
        result = classify_vertical(source)
        self.assertEqual(result["primary"], "uniswap_v4_hook")
        self.assertTrue(any(item["name"] == "hook_permission_bits" for item in result["invariants"]))

    def test_intent_and_erc7683(self):
        source = """
        contract IntentSettler {
            function fill(ResolvedCrossChainOrder calldata order, bytes calldata witness) external {
                require(block.timestamp <= order.openDeadline);
                filledAmount[order.orderId] += order.fillAmount;
            }
        }
        """
        result = classify_vertical(source)
        self.assertEqual(result["primary"], "intent_erc7683")

    def test_perp(self):
        source = "contract Perp { function markPrice() external; function funding() external; function liquidate() external; ADL adl; }"
        result = classify_vertical(source)
        self.assertEqual(result["primary"], "perp_dex")

    def test_bridge(self):
        source = "contract Bridge { function lzReceive(uint16 srcChainId, address trustedRemote) external; }"
        result = classify_vertical(source)
        self.assertEqual(result["primary"], "bridge")

    def test_account_abstraction(self):
        source = "contract Account { function validateUserOp(UserOperation calldata op, bytes32 userOpHash) external; }"
        result = classify_vertical(source)
        self.assertEqual(result["primary"], "erc4337_eip7702")

    def test_zk_verifier(self):
        source = "contract Groth16Verifier { function verifyProof(uint256[2] memory a, uint256[][] memory b) external view returns (bool); }"
        result = classify_vertical(source)
        self.assertEqual(result["primary"], "zk_verifier")


class ScannerTests(unittest.TestCase):
    def test_low_level_traps(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            (root / "foundry.toml").write_text(
                '[profile.default]\nsolc_version = "0.8.29"\nsrc = "src"\n',
                encoding="utf-8",
            )
            (root / "src/Low.sol").write_text(
                """
                pragma solidity ^0.8.29;
                contract Low {
                    function f(address to, string calldata a, bytes calldata b) external {
                        require(tx.origin == msg.sender);
                        tstore(0, uint256(uint160(to)));
                        (bool ok,) = to.call{value: 1}("");
                        require(ok);
                        bytes32 h = keccak256(abi.encodePacked(a, b));
                        if (extcodesize(to) == 0) {}
                    }
                }
                """,
                encoding="utf-8",
            )
            report = scan_low_level_traps(root, root / "foundry.toml")
            codes = {finding["code"] for finding in report["findings"]}
            self.assertIn("TSTORE_POISON", codes)
            self.assertIn("TX_ORIGIN_AUTH", codes)
            self.assertIn("EXTCODESIZE_EOA", codes)
            self.assertIn("CALL_GAS_UNBOUNDED", codes)
            self.assertIn("TRANSIENT_NOT_CLEARED", codes)
            self.assertIn("ABI_ENCODEPACKED_DYNAMIC", codes)

    def test_assembly_narrow_type_is_owned_by_rust_ast(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            (root / "src/Narrow.sol").write_text(
                """
                pragma solidity ^0.8.24;
                contract Narrow {
                    function f() external pure returns (uint16 value) {
                        assembly { value := calldataload(4) }
                    }
                    function safe() external pure returns (uint16 value) {
                        assembly { value := and(calldataload(4), 0xffff) }
                    }
                }
                """,
                encoding="utf-8",
            )
            report = scan_low_level_traps(root)
            codes = {finding["code"] for finding in report["findings"]}
            self.assertNotIn("ASSEMBLY_NARROW_TYPE", codes)

    def test_low_level_field_precision(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            (root / "test").mkdir()
            (root / "src/Noise.sol").write_text(
                """
                pragma solidity ^0.8.24;
                // abi.encodePacked(owner, salt) is documentation, not code.
                contract Noise {
                    address public owner;
                    modifier onlyOwner() { require(msg.sender == owner); _; }
                    function f() external view {
                        assembly ("memory-safe") {
                            mstore(0x40, add(mload(0x40), 0x20))
                        }
                    }
                    function g(bytes32 id, bytes32 slot) external pure returns (bytes32) {
                        return keccak256(abi.encodePacked(id, slot));
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "test/Noise.t.sol").write_text(
                """
                pragma solidity ^0.8.24;
                contract NoiseTest {
                    function testIt(string memory a, bytes memory b) external pure {
                        keccak256(abi.encodePacked(a, b));
                        assembly { tstore(0, 1) }
                    }
                }
                """,
                encoding="utf-8",
            )
            report = scan_low_level_traps(root)
            codes = {finding["code"] for finding in report["findings"]}
            self.assertNotIn("ABI_ENCODEPACKED_DYNAMIC", codes)
            self.assertNotIn("YUL_MEMORY_OVERWRITE", codes)
            self.assertNotIn("L2_ALIAS_MISSING", codes)
            self.assertNotIn("TRANSIENT_NOT_CLEARED", codes)
            self.assertEqual(report["files_scanned"], 1)


class AdapterTests(unittest.TestCase):
    def _project(self, directory: str) -> Path:
        root = Path(directory)
        (root / "src").mkdir()
        (root / "src/Vault.sol").write_text(
            """
            pragma solidity ^0.8.20;
            contract Vault {
                address public owner;
                function initialize(address newOwner) external { owner = newOwner; }
            }
            """,
            encoding="utf-8",
        )
        return root

    def _finding(self) -> dict:
        return {
            "rule_id": "SOL-126",
            "severity": "critical",
            "contract": "Vault",
            "function": "initialize",
            "file": "src/Vault.sol",
            "description": "unprotected initializer",
        }

    def _inspection(self) -> dict:
        return {
            "contract": "Vault",
            "function": "initialize",
            "signature": "function initialize(address newOwner) external",
            "file": "src/Vault.sol",
            "line": 4,
            "source": "function initialize(address newOwner) external { owner = newOwner; }",
            "state_variables": {"writes": [{"name": "owner", "type": "address"}]},
            "calls": {"external": [], "internal": [], "cross_contract": []},
            "modifiers": [],
            "visibility": "external",
        }

    def test_initializer_adapter_has_real_signature_and_impact_assertion(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._project(directory)
            built = build_adapter(root, self._finding(), self._inspection())
        self.assertTrue(built["supported"], built.get("reason"))
        self.assertIn("function initialize(address newOwner)", built["template"])
        self.assertIn("target.initialize(address(ATTACKER));", built["body"])
        self.assertIn("uint256(uint160(target.owner()))", built["assertion"])
        self.assertIn(MARKER, built["template"])

    def test_adapter_inherits_legacy_solidity_pragma(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            (root / "src/Legacy.sol").write_text(
                "pragma solidity =0.6.6;\n"
                "contract Legacy { address public owner; "
                "function initialize(address newOwner) external { owner = newOwner; } }",
                encoding="utf-8",
            )
            finding = {
                "rule_id": "SOL-126",
                "severity": "critical",
                "contract": "Legacy",
                "function": "initialize",
                "file": "src/Legacy.sol",
            }
            inspection = {
                "contract": "Legacy",
                "function": "initialize",
                "signature": "function initialize(address newOwner) external",
                "file": "src/Legacy.sol",
                "source": "function initialize(address newOwner) external { owner = newOwner; }",
                "state_variables": {"writes": [{"name": "owner", "type": "address"}]},
                "calls": {"external": []},
            }
            built = build_adapter(root, finding, inspection)
        self.assertTrue(built["supported"], built.get("reason"))
        self.assertIn("pragma solidity =0.6.6;", built["template"])
        self.assertNotIn("pragma solidity ^0.8.20;", built["template"])

    def test_solguard_adapter_hypothesis_is_runnable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self._project(directory)
            static_report = {"findings": [self._finding()]}
            with patch(
                "vuln_forge.core.orchestrator.inspect_function",
                return_value=self._inspection(),
            ):
                hypotheses = _hypotheses(
                    root,
                    {"invariants": []},
                    {"findings": []},
                    "",
                    static_report=static_report,
                )
            adapters = [item for item in hypotheses if item.kind == "adapter"]
            self.assertEqual(len(adapters), 1)
            self.assertTrue(adapters[0].runnable)
            self.assertTrue(adapters[0].adapter_body)
            self.assertIn("adapter-SOL-126", adapters[0].id)

    def test_adapter_runner_confirms_passing_forge(self):
        class FakeForge:
            def run_test(self, source, name):
                return {"status": "passed", "passed": True, "trace": "[PASS] adapter"}

        with tempfile.TemporaryDirectory() as directory:
            root = self._project(directory)
            with patch(
                "vuln_forge.core.orchestrator.inspect_function",
                return_value=self._inspection(),
            ):
                hypotheses = _hypotheses(
                    root,
                    {"invariants": []},
                    {"findings": []},
                    "",
                    static_report={"findings": [self._finding()]},
                )
            adapters = [item for item in hypotheses if item.kind == "adapter"]
            confirmed = _run_adapters(adapters, FakeForge())
        self.assertEqual(len(confirmed), 1)
        self.assertEqual(confirmed[0].status, "confirmed")
        self.assertNotIn(MARKER, confirmed[0].source)


class MathPropertyTests(unittest.TestCase):
    def test_roundtrip_and_monotonic_properties_are_real(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            (root / "src/Vault.sol").write_text(
                """
                pragma solidity ^0.8.20;
                contract Vault {
                    uint256 public totalSupply = 1e18;
                    uint256 public totalAssets = 1e18;
                    function convertToShares(uint256 assets) external view returns (uint256) {
                        return assets * totalSupply / totalAssets;
                    }
                    function convertToAssets(uint256 shares) external view returns (uint256) {
                        return shares * totalAssets / totalSupply;
                    }
                }
                """,
                encoding="utf-8",
            )
            targets = extract_math_targets(root)
            source = symbolic_source(targets)
        self.assertIn("testFuzz_roundtrip_Vault_convertToShares", source)
        self.assertIn("testFuzz_monotonic_Vault_convertToShares", source)
        self.assertIn("convertToAssets(convertToShares(x)) <= x", source)
        self.assertIn("convertToShares must be monotonic", source)
        self.assertNotIn("assertTrue(true)", source)

    def test_muldiv_property_rejects_more_than_one_wei_leak(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            (root / "src/Math.sol").write_text(
                """
                pragma solidity ^0.8.20;
                library Math {
                    function mulDiv(uint256 a, uint256 b, uint256 c) internal pure returns (uint256) {
                        return a * b / c;
                    }
                }
                """,
                encoding="utf-8",
            )
            targets = extract_math_targets(root)
            source = symbolic_source(targets)
        self.assertIn("testFuzz_muldiv_no_leak_Math_mulDiv", source)
        self.assertIn("mulDiv leaked more than one wei", source)
        self.assertNotIn("assertTrue(true)", source)


class OnchainTests(unittest.TestCase):
    def test_fetch_and_prepare_onchain_workspace(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            (root / "src/Vault.sol").write_text("contract Vault {}", encoding="utf-8")
            report = {"workspace": str(root), "summary": {"total": 0}}
            with patch(
                "vuln_forge.core.onchain.run_command",
                return_value={"returncode": 0, "stdout": json.dumps(report), "stderr": ""},
            ), patch(
                "vuln_forge.core.onchain.find_solguard_binary",
                return_value=Path("solguard"),
            ):
                fetched = fetch_verified(
                    "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", "mainnet"
                )
            self.assertEqual(fetched["address"], "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2")
            self.assertEqual(fetched["workspace"], str(root))
            prepare_workspace(root)
            self.assertTrue((root / "foundry.toml").is_file())
            self.assertTrue((root / "lib/forge-std/src/Test.sol").is_file())


class GeneratorTests(unittest.TestCase):
    def test_invariant_suite_and_profile(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "test/centurion"
            result = generate_invariant_suite(
                out,
                "uniswap_v4_hook",
                "DemoHook",
                foundry_toml=Path(directory) / "foundry.toml",
            )
            self.assertTrue(Path(result["files"]["handler"]).is_file())
            self.assertTrue(Path(result["files"]["invariant"]).is_file())
            self.assertTrue(Path(result["files"]["profile"]).is_file())
            handler = Path(result["files"]["handler"]).read_text(encoding="utf-8")
            invariant = Path(result["files"]["invariant"]).read_text(encoding="utf-8")
            self.assertIn("CenturionHandler", handler)
            self.assertIn("echidna_maximize_profit", handler)
            self.assertIn("useActor", handler)
            self.assertIn("afterInvariant", handler)
            self.assertIn("invariant_protocol_solvency", invariant)
            self.assertIn("invariant_hook_permission_bits", invariant)
            profile = (Path(directory) / "foundry.toml").read_text(encoding="utf-8")
            self.assertIn("[profile.centurion_fuzz]", profile)
            self.assertIn("depth = 200", profile)
            self.assertIn("runs = 1000", profile)

    def test_builder_has_six_classes(self):
        builder = InvariantSuiteBuilder("erc4626_lending_stablecoin")
        classes = {invariant["class"] for invariant in builder.invariants}
        self.assertTrue({"solvency", "conservation", "roundtrip", "monotonicity", "state_consistency", "callback_safety"} <= classes)

    def test_weird_erc20_suite(self):
        text = (ROOT / "vuln_forge/templates/mocks/WeirdERC20Suite.sol").read_text(encoding="utf-8")
        for contract in (
            "FeeOnTransferToken",
            "RebasingToken",
            "NoReturnBoolToken",
            "ReturnFalseToken",
            "BlocklistToken",
            "PausableToken",
            "ApprovalRaceToken",
            "RevertOnZeroTransferToken",
            "LowDecimalToken",
            "HighDecimalToken",
            "TransferLessThanMaxToken",
        ):
            self.assertIn(f"contract {contract}", text)

    def test_medusa_and_halmos_commands(self):
        config = build_config(".", "CenturionHandler", test_limit=10, seq_len=20)
        self.assertTrue(config["fuzzing"]["optimization"])
        self.assertEqual(config["targetContracts"], ["CenturionHandler"])
        self.assertEqual(loop_bound(64), 66)


class ClosedLoopTests(unittest.TestCase):
    class FakeTools:
        def run(self, root):
            return {"slither": {"status": "skipped"}, "aderyn": {"status": "skipped"}}

    class FakeForge:
        def run_test(self, source, name):
            return {
                "status": "passed",
                "passed": True,
                "trace": "[PASS] synthetic\nprofit (wei): 1000000000000000000",
                "reason": "",
            }

    class FakeHalmos:
        def run_symbolic(self, source, name):
            return {"status": "passed", "trace": "synthetic halmos proof"}

    def test_stress_skeleton_requires_code_fork_and_profit(self):
        pattern = next(item for item in STRESS_PATTERNS if item["id"] == "micro-ops-8-9-wei")
        source = stress_test_source(
            pattern,
            "0x0000000000000000000000000000000000001234",
            rpc_url="https://eth.example",
            fork_block=123,
        )
        self.assertIn('vm.createSelectFork(rpc, 123)', source)
        self.assertIn("target.code.length == 0", source)
        self.assertIn("uint256 initialBalance = ATTACKER.balance", source)
        self.assertIn("centurion: no attacker profit", source)

    def test_adapter_skeleton_is_skipped_not_auto_confirmed(self):
        donation = next(item for item in STRESS_PATTERNS if item["id"] == "donation-zero-supply")
        source = stress_test_source(donation, "0x0000000000000000000000000000000000001234")
        self.assertIn("Protocol adapter required", source)
        self.assertIn("vm.skip(true)", source)

    def test_closed_loop_confirms_and_exports_fork_poc(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            (root / "foundry.toml").write_text(
                '[profile.default]\nsrc = "src"\ntest = "test"\n',
                encoding="utf-8",
            )
            (root / "src/Vault.sol").write_text(
                """
                pragma solidity ^0.8.20;
                contract Vault {
                    uint256 public totalAssets;
                    function convertToShares(uint256 assets) external view returns (uint256) { return assets; }
                    function deposit(uint256 assets) external { totalAssets += assets; }
                }
                """,
                encoding="utf-8",
            )
            out = root / "centurion_output"
            result = run_closed_loop_audit(
                root,
                target="0x0000000000000000000000000000000000001234",
                rpc_url="http://127.0.0.1:8545",
                fork_block=123,
                out_dir=out,
                tools_runner=self.FakeTools(),
                forge_runner=self.FakeForge(),
                halmos_runner=self.FakeHalmos(),
                ai_provider="mock",
                ai_transport=lambda prompt: "profit = 1; stolenShares = 1;",
            )
            self.assertEqual(result["status"], "confirmed")
            self.assertEqual(len(result["steps"]), 5)
            self.assertEqual(result["steps"][3]["result"].get("runner"), "forge-fuzz")
            self.assertGreaterEqual(len(result["confirmed"]), 6)
            self.assertTrue(all(item["kind"] == "stress" for item in result["confirmed"]))
            self.assertTrue(
                all(
                    not item["runnable"]
                    for item in result["steps"][2]["hypotheses"]
                    if item["kind"] != "stress"
                )
            )
            self.assertTrue(result["calibration"]["passed"])
            self.assertTrue(result["poc"]["ai"]["filled"])
            self.assertNotIn("__CENTURION_AI_TODO__", result["poc"]["source"])
            self.assertTrue((out / "CenturionAttack.t.sol").is_file())
            self.assertTrue((out / "EXPORTED_REPORT.md").is_file())
            source = (out / "CenturionAttack.t.sol").read_text(encoding="utf-8")
            self.assertIn("vm.createSelectFork", source)
            self.assertIn("vm.label", source)
            self.assertIn("vm.deal(ATTACKER, MINIMAL_CAPITAL)", source)
            self.assertIn("flashLoan", source)
            self.assertIn("assertGt(profit", source)
            report = (out / "EXPORTED_REPORT.md").read_text(encoding="utf-8")
            self.assertIn("-vvvv", report)
            self.assertIn("Calibrated Severity", report)
            self.assertIn("Proof of Concept", report)
            self.assertIn("Mitigation", report)

    def test_no_execution_is_static_only_and_has_no_poc(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            (root / "foundry.toml").write_text(
                '[profile.default]\nsrc = "src"\ntest = "test"\n',
                encoding="utf-8",
            )
            (root / "src/Vault.sol").write_text("pragma solidity ^0.8.20; contract Vault {}", encoding="utf-8")
            result = run_closed_loop_audit(root, execute=False)
            self.assertEqual(result["status"], "static_only")
            self.assertIsNone(result["poc"])

    def test_poc_builder_has_three_required_layers(self):
        builder = DeFiHackLabsPoCBuilder(
            target="0x0000000000000000000000000000000000001234",
            rpc_url="http://127.0.0.1:8545",
            fork_block=123,
            attacker="0x000000000000000000000000000000000000BEEF",
            token="0x0000000000000000000000000000000000000001",
        )
        filled = builder.fill_with_ai(
            {
                "function_signature": "withdraw(uint256)",
                "function_source": "function withdraw(uint256 amount) external { token.transfer(msg.sender, amount); }",
                "token_addresses": ["0x0000000000000000000000000000000000000001"],
                "card": {"id": "KB26-0055", "title": "Zero-share free withdrawal"},
            },
            config=AIConfig(provider="mock", model="mock", base_url="http://mock", api_key="x"),
            transport=lambda prompt: "stolenShares = 1; profit = 1;",
        )
        self.assertIn("stolenShares = 1", filled["body"])
        built = builder.build()
        self.assertTrue(built["passed"], built["checks"])
        self.assertIn("vm.createSelectFork", built["source"])
        self.assertIn("vm.label", built["source"])
        self.assertIn("MINIMAL_CAPITAL", built["source"])
        self.assertIn("BALANCER_VAULT", built["source"])
        self.assertIn("AAVE_V3_POOL", built["source"])
        self.assertIn("assertGt", built["source"])
        self.assertNotIn("__CENTURION_AI_TODO__", built["source"])
        self.assertIn("forge test --match-contract CenturionAttack -j 4 -vvvv", built["report"])

    def test_ai_repair_replaces_failed_body(self):
        builder = DeFiHackLabsPoCBuilder(
            target="0x0000000000000000000000000000000000001234",
            token="0x0000000000000000000000000000000000000001",
        )
        config = AIConfig(provider="mock", model="mock", base_url="http://mock", api_key="x")
        context = {
            "function_signature": "deposit()/withdraw(uint256)",
            "function_source": "function withdraw(uint256 amount) external { payable(msg.sender).transfer(amount); }",
            "fixture_contract": "RoundingVault",
            "fixture_deploy_line": "RoundingVault instance = new RoundingVault();",
            "deployment_note": "TARGET is a placeholder with no code.",
        }
        builder.fill_with_ai(context, config=config, transport=lambda prompt: "broken();")
        repaired = builder.repair_with_ai(
            context,
            previous_body=builder.attack_body,
            error="Error: Undeclared identifier: broken",
            config=config,
            transport=lambda prompt: "stolenShares = 1; profit = 1;",
        )
        self.assertIn("PREVIOUS ATTEMPT", repaired["prompt"])
        self.assertIn("COMPILER/RUNTIME ERROR", repaired["prompt"])
        self.assertIn("FIXTURE CONTRACT", repaired["prompt"])
        self.assertIn("MANDATORY FIRST LINE", repaired["prompt"])
        self.assertIn("stolenShares = 1", builder.attack_body)
        self.assertTrue(builder.ai_metadata["repaired"])

    def test_workbench_status_and_poc_facade(self):
        with tempfile.TemporaryDirectory() as directory:
            from vuln_forge.api.workbench import Workbench

            root = Path(directory)
            workbench = Workbench(
                root,
                target="0x0000000000000000000000000000000000001234",
                rpc_url="http://127.0.0.1:8545",
                fork_block=1,
                out_dir=root / "poc",
            )
            self.assertEqual(workbench.status()["project_root"], str(root))
            built = workbench.build_poc()
            self.assertTrue(Path(built["paths"]["source"]).is_file())
            self.assertIn("CenturionAttack", built["source"])


if __name__ == "__main__":
    unittest.main()
