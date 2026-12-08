// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Withdraw burns floor(assets * supply / assets) shares.
///         The user can burn fewer shares than the assets removed.
contract VulnerableRounding {
    mapping(address => uint256) public shares;
    uint256 public totalSupply;

    function totalAssets() public view returns (uint256) {
        return address(this).balance;
    }

    function deposit() external payable {
        shares[msg.sender] += msg.value;
        totalSupply += msg.value;
    }

    function withdraw(uint256 assets) external returns (uint256 sharesBurned) {
        sharesBurned = assets * totalSupply / totalAssets();
        shares[msg.sender] -= sharesBurned;
        totalSupply -= sharesBurned;
        payable(msg.sender).transfer(assets);
    }

    receive() external payable {}
}
