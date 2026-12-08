// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract SafeHook {
    address public poolManager;
    constructor() { poolManager = msg.sender; }
    function beforeSwap(address payable recipient) external {
        require(msg.sender == poolManager, "not pool manager");
        recipient.transfer(1 ether);
    }
    receive() external payable {}
}
