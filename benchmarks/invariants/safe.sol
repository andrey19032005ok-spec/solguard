// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Stage 16.1 safe fixture: claim() is paid from a funded reserve.
contract RewardVault {
    mapping(address => uint256) public balanceOf;
    uint256 public totalDeposited;
    uint256 public totalWithdrawn;
    uint256 public rewardPool;
    uint256 public constant REWARD = 1 ether;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
        totalDeposited += msg.value;
    }

    function fundRewards() external payable {
        rewardPool += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "insufficient balance");
        balanceOf[msg.sender] -= amount;
        totalWithdrawn += amount;
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        require(ok, "transfer failed");
    }

    function claim() external {
        require(rewardPool >= REWARD, "reward pool empty");
        rewardPool -= REWARD;
        balanceOf[msg.sender] += REWARD;
    }

    receive() external payable {}
}
