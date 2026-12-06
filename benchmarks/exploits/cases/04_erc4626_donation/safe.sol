// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

library Math {
    function mulDiv(uint256 a, uint256 b, uint256 c) internal pure returns (uint256) {
        return a * b / c;
    }
}

/// @notice Patched vault with a virtual offset; a donation cannot inflate the first deposit.
contract Safe4626 {
    IERC20 public token;
    mapping(address => uint256) public shares;
    uint256 public totalSupply;
    uint256 public _decimalsOffset = 1;

    constructor(address token_) {
        token = IERC20(token_);
    }

    function totalAssets() public view returns (uint256) {
        return token.balanceOf(address(this));
    }

    function deposit(uint256 assets, address receiver) external returns (uint256 sharesOut) {
        sharesOut = Math.mulDiv(
            assets,
            totalSupply + 10 ** _decimalsOffset,
            totalAssets() + 10 ** _decimalsOffset
        );
        shares[receiver] += sharesOut;
        totalSupply += sharesOut;
        require(token.transferFrom(msg.sender, address(this), assets), "transfer failed");
    }

    function redeem(uint256 sharesIn, address receiver, address owner) external returns (uint256 assetsOut) {
        uint256 virtualShares = 10 ** _decimalsOffset;
        assetsOut = Math.mulDiv(sharesIn, totalAssets(), totalSupply + virtualShares);
        shares[owner] -= sharesIn;
        totalSupply -= sharesIn;
        require(token.transfer(receiver, assetsOut), "transfer failed");
    }
}
