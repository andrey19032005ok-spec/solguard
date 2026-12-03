"""Self-tests for the Centurion Python suite.

Run from the repository root:
    python -m unittest tests.test_vuln_forge -v
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from vuln_forge.core.invariant_gen import InvariantSuiteBuilder, generate_invariant_suite
from vuln_forge.core.low_level_scanner import scan_low_level_traps
from vuln_forge.core.vertical_classifier import classify_vertical
from vuln_forge.generators.halmos_runner import loop_bound
from vuln_forge.generators.medusa_runner import build_config

ROOT = Path(__file__).resolve().parents[1]


class KnowledgeBaseTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
