// SPDX-License-Identifier: MIT
// Solady-style explicit `pop(call(...))` in a protected accounting path.
// This is context-dependent, so it must stay out of the blocking CI profile but
// remain visible to default/audit as Medium confidence.

pragma solidity ^0.8.20;

contract IntentionalPop {
    address public entryPoint;

    modifier onlyEntryPoint() {
        require(msg.sender == entryPoint, "not entry point");
        _;
    }

    function pay(address token) external onlyEntryPoint {
        assembly {
            pop(call(gas(), token, 0, 0, 0, 0, 0))
        }
    }
}
