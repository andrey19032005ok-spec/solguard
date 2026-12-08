// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./Base.sol";

interface IToken {
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

contract Vault is Base {
    mapping(address => uint256) public balances;
    IToken public token;
    uint256 public total;
    uint256 internal syncedFee;
    uint256 internal guardedValue;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier initializer() {
        _;
    }

    constructor(address token_) {
        token = IToken(token_);
        owner = msg.sender;
    }

    function initialize(address token_) external {
        token = IToken(token_);
        owner = msg.sender;
    }

    function setOwner(address next) external onlyOwner {
        _setOwner(next);
    }

    function initializeGuarded() external initializer {
        guardedValue = 1;
    }

    function setGuarded(uint256 next) external onlyOwner {
        guardedValue = next;
    }

    function _syncFee() internal {
        syncedFee = fee;
    }

    function setFee(uint256 next) external onlyOwner {
        fee = next;
        _syncFee();
    }

    function deposit(uint256 amount) external payable {
        balances[msg.sender] += amount;
        total += amount;
        _syncFee();
        require(token.transfer(address(this), amount), "transfer failed");
    }

    function withdraw(address payable to, uint256 amount) external {
        balances[msg.sender] -= amount;
        total -= amount;
        (bool ok, ) = to.call{value: amount}("");
        require(ok, "call failed");
    }

    function readTotal() external view returns (uint256) {
        return total + fee;
    }
}
