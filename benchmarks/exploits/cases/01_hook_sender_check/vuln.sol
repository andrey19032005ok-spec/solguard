// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Uniswap v4-style hook with no PoolManager caller check.
contract VulnerableHook {
    address public poolManager;

    constructor() {
        poolManager = msg.sender;
    }

    function beforeSwap(address payable recipient) external {
        // Missing: require(msg.sender == poolManager, "not pool manager");
        recipient.transfer(1 ether);
    }

    receive() external payable {}
}
