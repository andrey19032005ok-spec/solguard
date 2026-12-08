// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20Metadata { function decimals() external view returns (uint8); }
contract PriceOracle {
    IERC20Metadata public token;
    function quote(uint256 amount) external view returns (uint256) {
        return amount * (10 ** token.decimals()) / 1e6;
    }
}
