// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Stage 16.1 vulnerable fixture: claim() credits an unfunded reward.
/// @dev deposit -> claim -> withdraw lets the caller withdraw more than was
///      deposited. The 28 static SolGuard rules do not flag this business bug.
contract RewardVault {
    mapping(address => uint256) public balanceOf;
    uint256 public totalDeposited;
    uint256 public totalWithdrawn;
    uint256 public constant REWARD = 1 ether;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
        totalDeposited += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "insufficient balance");
        balanceOf[msg.sender] -= amount;
        totalWithdrawn += amount;
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        require(ok, "transfer failed");
    }

    function claim() external {
        // BUG: no reward reserve is consumed and no ETH backs this credit.
        balanceOf[msg.sender] += REWARD;
    }

    receive() external payable {}
}
