// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./Base.sol";

interface IToken {
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

library PoolLib {
    struct State {
        uint256 value;
    }

    function set(State storage self, uint256 value) internal {
        self.value = value;
    }
}

contract Vault is Base {
    mapping(address => uint256) public balances;
    mapping(uint256 => PoolLib.State) internal pools;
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

    modifier onlyWhenUnlocked() {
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

    function initializeDomain(bytes32 domainKey, uint256 value) external {
        total = value;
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

    function deposit(uint256 amount) external payable onlyWhenUnlocked {
        balances[msg.sender] += amount;
        total += amount;
        _syncFee();
        require(token.transfer(address(this), amount), "transfer failed");
    }

    function mint(uint256 amount) external {
        total += amount;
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

    function _getPool(uint256 id) internal view returns (PoolLib.State storage) {
        return pools[id];
    }

    function writePool(uint256 id, uint256 value) external {
        PoolLib.set(_getPool(id), value);
    }

    function writePoolAlias(uint256 id, uint256 value) external {
        PoolLib.State storage pool = _getPool(id);
        PoolLib.set(pool, value);
    }

    function _setPool(PoolLib.State storage pool, uint256 value) internal {
        PoolLib.set(pool, value);
    }

    function writePoolHelper(uint256 id, uint256 value) external {
        _setPool(_getPool(id), value);
    }

    function setPoolAdmin(uint256 id, uint256 value) external onlyOwner {
        _setPool(_getPool(id), value);
    }
}
