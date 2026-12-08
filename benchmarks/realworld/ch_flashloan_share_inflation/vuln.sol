// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

/// @notice ERC-4626-like vault with no virtual offset: donation inflates the first share price.
contract Vulnerable4626 {
    IERC20 public token;
    mapping(address => uint256) public shares;
    uint256 public totalSupply;

    constructor(address token_) {
        token = IERC20(token_);
    }

    function totalAssets() public view returns (uint256) {
        return token.balanceOf(address(this));
    }

    function deposit(uint256 assets, address receiver) external returns (uint256 sharesOut) {
        sharesOut = totalSupply == 0 ? assets : assets * totalSupply / totalAssets();
        token.transferFrom(msg.sender, address(this), assets);
        shares[receiver] += sharesOut;
        totalSupply += sharesOut;
    }

    function redeem(uint256 sharesIn, address receiver, address owner) external returns (uint256 assetsOut) {
        assetsOut = sharesIn * totalAssets() / totalSupply;
        shares[owner] -= sharesIn;
        totalSupply -= sharesIn;
        token.transfer(receiver, assetsOut);
    }
}
