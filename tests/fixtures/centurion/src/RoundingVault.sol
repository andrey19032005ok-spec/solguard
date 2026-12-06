// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Donation/share-price fixture for the Centurion AI PoC demo.
/// @dev `withdraw` prices shares from `address(this).balance` instead of an
///      accounted asset total. A direct ETH donation inflates every share, so
///      the first depositor can withdraw the donation as profit. The floor
///      division is deliberate: it demonstrates a rounding-sensitive share
///      price without hiding the underlying donation bug.
contract RoundingVault {
    mapping(address => uint256) public shares;
    uint256 public totalShares;

    constructor() payable {}

    function deposit() external payable {
        require(msg.value > 0, "zero deposit");
        shares[msg.sender] += msg.value;
        totalShares += msg.value;
    }

    function withdraw(uint256 shareAmount) external {
        require(shares[msg.sender] >= shareAmount, "shares");
        uint256 assets = (shareAmount * address(this).balance) / totalShares;
        shares[msg.sender] -= shareAmount;
        totalShares -= shareAmount;
        payable(msg.sender).transfer(assets);
    }

    receive() external payable {}
}
