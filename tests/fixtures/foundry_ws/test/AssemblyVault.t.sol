// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract AssemblyVaultTest {
    function testUncheckedCall(address payable recipient) external {
        recipient.send(1 ether);
    }
}
