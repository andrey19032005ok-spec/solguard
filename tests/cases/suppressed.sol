// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Suppressed {
    function uncheckedCalls(
        address payable first,
        address payable second,
        address payable third
    ) external {
        // Rule-specific suppression: only the first call is silenced.
        // solguard-disable-next-line SOL-104
        first.send(1 ether);
        // Generic suppression: all rules on the next line are silenced.
        // solguard-disable-next-line
        second.send(1 ether);
        third.send(1 ether);
    }
}
