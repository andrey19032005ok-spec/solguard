// SPDX-License-Identifier: MIT
// Local balance snapshot pattern from Solady SafeTransferLib.forceSafeTransferETH.
// A donation changes both sides of the equality, so this is not a permanent DoS.

pragma solidity ^0.8.20;

contract BalanceSnapshot {
    function move(address payable to, uint256 amount) external {
        uint256 selfBalanceBefore = address(this).balance;
        (bool success, ) = to.call{value: amount}("");
        if (!success && address(this).balance == selfBalanceBefore) {
            // Fallback path: no revert, no permanent invariant.
        }
    }
}
