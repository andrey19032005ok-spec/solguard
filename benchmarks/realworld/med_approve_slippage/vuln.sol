// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function approve(address spender, uint256 amount) external returns (bool); }
interface IRouter {
    function swapExactTokensForTokens(
        uint256 amountIn, uint256 amountOutMin, address[] calldata path, address to, uint256 deadline
    ) external returns (uint256[] memory);
}
contract Trader {
    IERC20 public token;
    IRouter public router;
    function trade(uint256 amount, address[] calldata path) external {
        token.approve(address(router), amount);
        router.swapExactTokensForTokens(amount, 0, path, msg.sender, block.timestamp);
    }
}
