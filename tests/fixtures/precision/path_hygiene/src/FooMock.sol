// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract FooMock {
    address public owner;

    function auth() external view {
        require(tx.origin == owner, "not owner");
    }
}
