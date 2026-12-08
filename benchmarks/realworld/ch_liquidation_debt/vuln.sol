// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract LiquidationVault {
    mapping(address => uint256) public collateral;
    mapping(address => uint256) public debt;
    function deposit() external payable { collateral[msg.sender] += msg.value; }
    function borrow(uint256 amount) external {
        debt[msg.sender] += amount;
        payable(msg.sender).transfer(amount);
    }
    function liquidate(address user) external {
        require(debt[user] > 0, "no debt");
        uint256 seize = collateral[user];
        collateral[user] = 0;
        debt[user] = 0;
        payable(msg.sender).transfer(seize);
    }
    receive() external payable {}
}
