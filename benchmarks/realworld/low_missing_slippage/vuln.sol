// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IRouter {
    function swapExactTokensForTokens(
        uint256 amountIn, uint256 amountOutMin, address[] calldata path, address to, uint256 deadline
    ) external returns (uint256[] memory);
}
contract Trader {
    IRouter public router;
    function swap(uint256 amount, address[] calldata path) external {
        router.swapExactTokensForTokens(amount, 0, path, msg.sender, block.timestamp);
    }
}
