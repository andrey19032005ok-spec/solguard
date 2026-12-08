// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Stage 18.2 vulnerable fixture: withdraw mutates totalAssets before
///         the external call but leaves totalShares for after it. A callback
///         observes a temporarily depressed share price.
contract ReadOnlyOracleVault {
    mapping(address => uint256) public shares;
    uint256 public totalShares;
    uint256 public totalAssets;

    function deposit() external payable {
        shares[msg.sender] += msg.value;
        totalShares += msg.value;
        totalAssets += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(shares[msg.sender] >= amount, "insufficient shares");
        totalAssets -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        shares[msg.sender] -= amount;
        totalShares -= amount;
    }

    function price() external view returns (uint256) {
        if (totalShares == 0) return 1e18;
        return totalAssets * 1e18 / totalShares;
    }

    receive() external payable {}
}
