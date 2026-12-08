// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract LiquidationVault {
    mapping(address => uint256) public collateral;
    mapping(address => uint256) public debt;
    function deposit() external payable { collateral[msg.sender] += msg.value; }
    function borrow(uint256 amount) external {
        require(amount <= collateral[msg.sender] / 2, "overborrow");
        debt[msg.sender] += amount;
        payable(msg.sender).transfer(amount);
    }
    function liquidate(address user) external payable {
        require(collateral[user] < debt[user], "healthy");
        require(msg.value >= debt[user], "repay debt");
        debt[user] = 0;
        uint256 seize = collateral[user];
        collateral[user] = 0;
        payable(msg.sender).transfer(seize);
    }
    receive() external payable {}
}
