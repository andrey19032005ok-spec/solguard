// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library Math {
    function mulDivUp(uint256 a, uint256 b, uint256 c) internal pure returns (uint256) {
        return (a * b + c - 1) / c;
    }
}

/// @notice Patched vault: withdraw rounds shares up, so the caller cannot burn
///         fewer shares than the assets removed.
contract SafeRounding {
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
        sharesBurned = Math.mulDivUp(assets, totalSupply, totalAssets());
        shares[msg.sender] -= sharesBurned;
        totalSupply -= sharesBurned;
        payable(msg.sender).transfer(assets);
    }

    receive() external payable {}
}
