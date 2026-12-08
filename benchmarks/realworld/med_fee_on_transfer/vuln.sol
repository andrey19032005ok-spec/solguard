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
    function deposit(address from, uint256 amount) external {
        token.transferFrom(from, address(this), amount);
        shares[from] += amount;
        totalAssets += amount;
    }
}
