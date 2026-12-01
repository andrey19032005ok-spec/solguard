// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Weird {
    address public owner;

    function auth() external view {
        require(tx.origin == owner, "not owner");
    }
}
