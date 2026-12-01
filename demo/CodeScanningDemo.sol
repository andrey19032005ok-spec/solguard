// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract CodeScanningDemo {
    address public owner;
    mapping(address => uint256) public balances;

    function withdrawAll() external {
        require(tx.origin == owner, "not owner");
        (bool ok, ) = msg.sender.call{value: address(this).balance}("");
        require(ok, "call failed");
    }

    function payToken(IERC20 token, address to, uint256 amount) external {
        token.transfer(to, amount);
    }

    function destroy(address payable recipient) external {
        selfdestruct(recipient);
    }
}
