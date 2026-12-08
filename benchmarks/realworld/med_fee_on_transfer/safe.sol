// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}
contract FeeVault {
    IERC20 public token;
    mapping(address => uint256) public shares;
    uint256 public totalAssets;
    function deposit(uint256 amount) external {
        uint256 before = token.balanceOf(address(this));
        require(token.transferFrom(msg.sender, address(this), amount), "transferFrom");
        uint256 received = token.balanceOf(address(this)) - before;
        shares[msg.sender] += received;
        totalAssets += received;
    }
}
