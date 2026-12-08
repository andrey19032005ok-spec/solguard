// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract SafeVault {
    mapping(address => uint256) public shares;
    uint256 public totalSupply;
    function deposit() external payable {
        shares[msg.sender] += msg.value;
        totalSupply += msg.value;
    }
    function withdraw(uint256 amount) external {
        require(shares[msg.sender] >= amount, "insufficient");
        shares[msg.sender] -= amount;
        totalSupply -= amount;
        payable(msg.sender).transfer(amount);
    }
    receive() external payable {}
}
