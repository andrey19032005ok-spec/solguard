// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function balanceOf(address account) external view returns (uint256); }
contract PriceOracle {
    IERC20 public token;
    function quote(uint256 amount) external view returns (uint256) {
        return amount * 1e18 / 1e6;
    }
}
