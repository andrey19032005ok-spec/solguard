// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Stage 16.2 vulnerable fixture: share transfer does not refresh the
///         recipient's reward debt, so a transferred share can claim an
///         unbacked reward.
/// @dev deposit alone is safe, transfer alone is safe, and claim alone by a
///      non-shareholder reverts. The bug needs deposit -> transfer -> claim.
contract RewardVault {
    mapping(address => uint256) public balanceOf;
    mapping(address => uint256) public rewardDebt;
    uint256 public totalDeposited;
    uint256 public totalWithdrawn;
    uint256 public constant REWARD = 1 ether;

    function deposit() external payable {
        require(msg.value > 0, "zero deposit");
        balanceOf[msg.sender] += msg.value;
        totalDeposited += msg.value;
        rewardDebt[msg.sender] = balanceOf[msg.sender];
    }

    function transfer(address to, uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "insufficient shares");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        // BUG: rewardDebt[to] is not refreshed to balanceOf[to].
    }

    function claim() external {
        require(balanceOf[msg.sender] > rewardDebt[msg.sender], "no new shares");
        rewardDebt[msg.sender] = balanceOf[msg.sender];
        balanceOf[msg.sender] += REWARD;
    }

    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "insufficient balance");
        balanceOf[msg.sender] -= amount;
        totalWithdrawn += amount;
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        require(ok, "transfer failed");
    }

    receive() external payable {}
}
