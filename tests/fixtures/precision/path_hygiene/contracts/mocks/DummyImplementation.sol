// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract DummyImplementation {
    uint256 public value;

    function initialize(uint256 next) external {
        value = next;
    }
}
