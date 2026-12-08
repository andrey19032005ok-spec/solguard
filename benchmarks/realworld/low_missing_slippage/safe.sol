// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IRouter {
    function swapExactTokensForTokens(
        uint256 amountIn, uint256 amountOutMin, address[] calldata path, address to, uint256 deadline
    ) external returns (uint256[] memory);
}
contract Trader {
    IRouter public router;
    function swap(uint256 amount, uint256 minOut, address[] calldata path, uint256 deadline) external {
        router.swapExactTokensForTokens(amount, minOut, path, msg.sender, deadline);
    }
}
