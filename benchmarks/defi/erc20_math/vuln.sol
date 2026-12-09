// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20Like {
    function transfer(address to, uint256 amount) external returns (bool);

    function transferFrom(address from, address to, uint256 amount)
        external
        returns (bool);

    function balanceOf(address owner) external view returns (uint256);
}

/// @notice Stage 21 vulnerable fixture: ERC-20 withdraw rounds shares down, so
///         a dust withdrawal can burn zero shares while removing assets.
contract Erc20RoundingVault {
    IERC20Like public asset;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    constructor(address asset_) {
        asset = IERC20Like(asset_);
    }

    function totalAssets() public view returns (uint256) {
        return asset.balanceOf(address(this));
    }

    function deposit(uint256 assets) external returns (uint256 shares) {
        require(asset.transferFrom(msg.sender, address(this), assets), "transferFrom");
        shares = totalSupply == 0 ? assets : assets * totalSupply / totalAssets();
        balanceOf[msg.sender] += shares;
        totalSupply += shares;
    }

    function withdraw(uint256 assets) external returns (uint256 shares) {
        shares = assets * totalSupply / totalAssets();
        balanceOf[msg.sender] -= shares;
        totalSupply -= shares;
        require(asset.transfer(msg.sender, assets), "transfer");
    }

    function price() external view returns (uint256) {
        if (totalSupply == 0) return 0;
        return totalAssets() * 1e18 / totalSupply;
    }
}
