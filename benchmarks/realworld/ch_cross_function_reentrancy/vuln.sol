// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Stage 18.2 vulnerable fixture: withdraw sends ETH before zeroing
///         shares, so a callback can move the still-live shares to an
///         accomplice through `transfer`.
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
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        // BUG: state is cleared after the external call.
        shares[msg.sender] = 0;
        totalShares -= amount;
    }

    function transfer(address to, uint256 amount) external {
        require(shares[msg.sender] >= amount, "insufficient shares");
        shares[msg.sender] -= amount;
        shares[to] += amount;
    }

    receive() external payable {}
}
