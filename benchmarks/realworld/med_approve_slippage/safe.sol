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
    function trade(uint256 amount, uint256 minOut, address[] calldata path, uint256 deadline) external {
        token.approve(address(router), 0);
        token.approve(address(router), amount);
        router.swapExactTokensForTokens(amount, minOut, path, msg.sender, deadline);
    }
}
