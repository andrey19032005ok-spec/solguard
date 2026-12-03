// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title WeirdERC20Suite
/// @notice Deterministic mocks for the 24 weird-ERC20 vectors in the Centurion KB.
/// @dev These mocks intentionally implement non-standard behaviour; do not use
///      them in production. Import this file from Foundry/Medusa handlers.

abstract contract MockERC20 {
    string public name;
    string public symbol;
    uint8 public decimals;
    uint256 public totalSupply;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    constructor(string memory name_, string memory symbol_, uint8 decimals_) {
        name = name_;
        symbol = symbol_;
        decimals = decimals_;
    }

    function transfer(address to, uint256 amount) public virtual returns (bool) {
        _transfer(msg.sender, to, amount);
        return true;
    }

    function approve(address spender, uint256 amount) public virtual returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) public virtual returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= amount, "allowance");
        if (allowed != type(uint256).max) {
            allowance[from][msg.sender] = allowed - amount;
        }
        _transfer(from, to, amount);
        return true;
    }

    function _transfer(address from, address to, uint256 amount) internal virtual {
        require(balanceOf[from] >= amount, "balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }

    function _mint(address to, uint256 amount) internal {
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function _burn(address from, uint256 amount) internal {
        require(balanceOf[from] >= amount, "balance");
        balanceOf[from] -= amount;
        totalSupply -= amount;
        emit Transfer(from, address(0), amount);
    }
}

contract FeeOnTransferToken is MockERC20 {
    uint256 public feeBps = 100;

    constructor() MockERC20("Fee Token", "FEE", 18) {
        _mint(msg.sender, 1_000_000e18);
    }

    function _transfer(address from, address to, uint256 amount) internal override {
        uint256 fee = amount * feeBps / 10_000;
        super._transfer(from, address(this), fee);
        super._transfer(from, to, amount - fee);
    }
}

contract RebasingToken is MockERC20 {
    int256 public rebaseFactor = 1e18;

    constructor() MockERC20("Rebasing Token", "REB", 18) {
        _mint(msg.sender, 1_000_000e18);
    }

    function rebase(int256 delta) external {
        rebaseFactor += delta;
        if (delta > 0) {
            totalSupply += uint256(delta);
            balanceOf[msg.sender] += uint256(delta);
        } else {
            uint256 burn = uint256(-delta);
            totalSupply -= burn;
            balanceOf[msg.sender] -= burn;
        }
    }
}

/// USDT-style: no bool return value at all.
contract NoReturnBoolToken {
    string public name = "No Return";
    string public symbol = "NRT";
    uint8 public decimals = 6;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    constructor() {
        totalSupply = 1_000_000e6;
        balanceOf[msg.sender] = totalSupply;
    }

    function transfer(address to, uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external {
        allowance[msg.sender][spender] = amount;
    }

    function transferFrom(address from, address to, uint256 amount) external {
        require(allowance[from][msg.sender] >= amount, "allowance");
        allowance[from][msg.sender] -= amount;
        require(balanceOf[from] >= amount, "balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }
}

contract ReturnFalseToken is MockERC20 {
    constructor() MockERC20("Return False", "FALSE", 18) {
        _mint(msg.sender, 1_000_000e18);
    }

    function transfer(address, uint256) public pure override returns (bool) {
        return false;
    }

    function transferFrom(address, address, uint256) public pure override returns (bool) {
        return false;
    }

    function approve(address, uint256) public pure override returns (bool) {
        return false;
    }
}

contract BlocklistToken is MockERC20 {
    mapping(address => bool) public blocked;

    constructor() MockERC20("Blocklist", "BLOCK", 18) {
        _mint(msg.sender, 1_000_000e18);
    }

    function setBlocked(address account, bool value) external {
        blocked[account] = value;
    }

    function _transfer(address from, address to, uint256 amount) internal override {
        require(!blocked[from] && !blocked[to], "blocked");
        super._transfer(from, to, amount);
    }
}

contract PausableToken is MockERC20 {
    bool public paused;

    constructor() MockERC20("Pausable", "PAUSE", 18) {
        _mint(msg.sender, 1_000_000e18);
    }

    function setPaused(bool value) external {
        paused = value;
    }

    function _transfer(address from, address to, uint256 amount) internal override {
        require(!paused, "paused");
        super._transfer(from, to, amount);
    }
}

contract ApprovalRaceToken is MockERC20 {
    constructor() MockERC20("Approval Race", "RACE", 18) {
        _mint(msg.sender, 1_000_000e18);
    }

    function approve(address spender, uint256 amount) public override returns (bool) {
        uint256 current = allowance[msg.sender][spender];
        require(current == 0 || amount == 0, "approval race");
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }
}

contract RevertOnZeroTransferToken is MockERC20 {
    constructor() MockERC20("Zero Transfer", "ZERO", 18) {
        _mint(msg.sender, 1_000_000e18);
    }

    function _transfer(address from, address to, uint256 amount) internal override {
        require(amount > 0, "zero transfer");
        super._transfer(from, to, amount);
    }
}

contract LowDecimalToken is MockERC20 {
    constructor() MockERC20("Low Decimal", "LOW6", 6) {
        _mint(msg.sender, 1_000_000e6);
    }
}

contract TwoDecimalToken is MockERC20 {
    constructor() MockERC20("Two Decimal", "LOW2", 2) {
        _mint(msg.sender, 1_000_000e2);
    }
}

contract HighDecimalToken is MockERC20 {
    constructor() MockERC20("High Decimal", "HIGH24", 24) {
        _mint(msg.sender, 1_000_000e24);
    }
}

/// cUSDCv3-style: a transfer of uint256.max moves max - 1.
contract TransferLessThanMaxToken is MockERC20 {
    constructor() MockERC20("Transfer Less", "LESS", 6) {
        _mint(msg.sender, 1_000_000e6);
    }

    function transfer(address to, uint256 amount) public override returns (bool) {
        uint256 actual = amount == type(uint256).max ? amount - 1 : amount;
        _transfer(msg.sender, to, actual);
        return true;
    }
}

/// MKR-style bytes32 metadata plus a normal ERC-20 surface.
contract Bytes32MetadataToken {
    bytes32 public name = "Maker";
    bytes32 public symbol = "MKR";
    uint8 public decimals = 18;
    uint256 public totalSupply = 1_000_000e18;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    constructor() {
        balanceOf[msg.sender] = totalSupply;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount);
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }
}
