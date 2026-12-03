// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Rounding/dust fixture for the Centurion AI PoC demo.
contract RoundingVault {
    mapping(address => uint256) public shares;
    uint256 public totalShares;

    function deposit() external payable {
        shares[msg.sender] += msg.value;
        totalShares += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(shares[msg.sender] >= amount, "shares");
        shares[msg.sender] -= amount;
        totalShares -= amount;
        payable(msg.sender).transfer(amount);
    }

    receive() external payable {}
}
