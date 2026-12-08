// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract WithdrawQueue {
    address[] public queue;
    mapping(address => uint256) public amount;
    uint256 public head;
    function request(uint256 value) external { amount[msg.sender] = value; queue.push(msg.sender); }
    function process(uint256 count) external {
        for (uint256 i = 0; i < count && head < queue.length; i++) {
            address user = queue[head];
            uint256 value = amount[user];
            (bool ok,) = user.call{value: value}("");
            require(ok, "send");
            amount[user] = 0;
            head++;
        }
    }
    receive() external payable {}
}
