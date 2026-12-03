"""Pytest coverage for the ten Centurion protocol archetypes."""

from __future__ import annotations

from pathlib import Path

from vuln_forge.core.vertical_classifier import classify_vertical, scan_repository


def test_uniswap_v4_hook():
    result = classify_vertical(
        "contract AlphaHook { IPoolManager poolManager; function beforeSwap(bytes calldata) external "
        "{ require(msg.sender == address(poolManager)); } }"
    )
    assert result["primary"] == "uniswap_v4_hook"
    assert any(item["name"] == "hook_permission_bits" for item in result["invariants"])


def test_intent_erc7683():
    result = classify_vertical(
        "contract IntentSettler { function fill(ResolvedCrossChainOrder calldata order, bytes calldata witness) "
        "external { require(block.timestamp <= order.openDeadline); filledAmount[order.orderId] += order.fillAmount; } }"
    )
    assert result["primary"] == "intent_erc7683"


def test_lending_erc4626():
    result = classify_vertical(
        "contract Vault { function totalAssets() external view returns (uint256); "
        "function convertToShares(uint256) external view returns (uint256); "
        "function borrow(uint256) external; function liquidate(address) external; uint256 healthFactor; }"
    )
    assert result["primary"] == "erc4626_lending_stablecoin"
    assert any(item["name"] == "erc4626_virtual_offset" for item in result["invariants"])


def test_rwa():
    result = classify_vertical(
        "contract RwaVault { mapping(address=>bool) kyc; uint256 nav; address custodian; "
        "function proofOfReserve() external; function clawback(address) external; }"
    )
    assert result["primary"] == "rwa"


def test_perp():
    result = classify_vertical(
        "contract Perp { function markPrice() external; function funding() external; "
        "function liquidate() external; ADL adl; uint256 openInterest; }"
    )
    assert result["primary"] == "perp_dex"
    assert any(item["name"] == "funding_distributed_le_collected" for item in result["invariants"])


def test_lrt_staking():
    result = classify_vertical(
        "contract Restaking { function restake(uint256) external; function slash(address) external; "
        "function delegate(address) external; address eigenLayer; address avs; uint256 operatorShares; }"
    )
    assert result["primary"] == "lrt_staking_dao"


def test_bridge():
    result = classify_vertical(
        "contract Bridge { function lzReceive(uint16 srcChainId, address trustedRemote) external; "
        "uint256 destGasLimit; }"
    )
    assert result["primary"] == "bridge"


def test_l2():
    result = classify_vertical(
        "contract L2Oracle { address sequencerUptimeFeed; function read() external { "
        "uint256 n = block.number; applyL1ToL2Alias(msg.sender); } }"
    )
    assert result["primary"] == "l2"
    assert any(item["name"] == "sequencer_uptime" for item in result["invariants"])


def test_account_abstraction():
    result = classify_vertical(
        "contract Account { function validateUserOp(UserOperation calldata op, bytes32 userOpHash) external; "
        "function postOp(bytes calldata) external; address entryPoint; }"
    )
    assert result["primary"] == "erc4337_eip7702"


def test_zk_verifier():
    result = classify_vertical(
        "contract Groth16Verifier { function verifyProof(uint256[2] memory a, uint256[][] memory b) "
        "external view returns (bool); mapping(bytes32=>bool) nullifier; }"
    )
    assert result["primary"] == "zk_verifier"


def test_scan_repository_returns_sources(tmp_path: Path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src/Hook.sol").write_text(
        "contract Hook { function beforeSwap() external {} }", encoding="utf-8"
    )
    records = scan_repository(tmp_path)
    assert len(records) == 1
    assert records[0]["contracts"] == ["Hook"]
    assert classify_vertical(tmp_path)["primary"] in {"uniswap_v4_hook", "unknown"}
