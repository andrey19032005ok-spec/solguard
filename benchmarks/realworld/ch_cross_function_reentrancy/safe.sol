// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Stage 18.2 safe fixture: shares and totalShares are zeroed before
///         the external call, so a reentrant `transfer` cannot move live
///         shares to an accomplice.
contract CrossFunctionVault {
    mapping(address => uint256) public shares;
    uint256 public totalShares;

    function deposit() external payable {
        shares[msg.sender] += msg.value;
        totalShares += msg.value;
    }

    function withdraw() external {
        uint256 amount = shares[msg.sender];
        require(amount > 0, "no shares");
        shares[msg.sender] = 0;
        totalShares -= amount;
        (bool ok, ) = msg.sender.call{value: amount, gas: 2300}("");
        require(ok, "send failed");
    }

    function transfer(address to, uint256 amount) external {
        require(shares[msg.sender] >= amount, "insufficient shares");
        shares[msg.sender] -= amount;
        shares[to] += amount;
    }

    receive() external payable {}
}
