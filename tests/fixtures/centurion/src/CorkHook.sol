// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Deliberately vulnerable Cork-style hook fixture.
/// @dev `beforeSwap` lacks the PoolManager authorization check and `drain`
///      lets any caller extract the hook balance. Used only by Centurion tests.
contract CorkHook {
    address public poolManager;

    constructor() {
        poolManager = msg.sender;
    }

    function beforeSwap() external view returns (address) {
        // Missing: require(msg.sender == address(poolManager));
        return poolManager;
    }

    function drain() external {
        (bool ok,) = msg.sender.call{value: address(this).balance}("");
        require(ok, "drain failed");
    }

    receive() external payable {}
}
