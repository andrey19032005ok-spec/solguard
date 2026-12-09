// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Minimal ERC-20 with a recipient callback, used to model ERC-20
///         read-only reentrancy without relying on ETH `receive()`.
contract HookToken {
    string public name = "Hook Token";
    string public symbol = "HOOK";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        if (to.code.length > 0) {
            (bool ok,) = to.call(abi.encodeWithSignature("onTokenTransfer()"));
            ok;
        }
        return true;
    }

    function transferFrom(address from, address to, uint256 amount)
        external
        returns (bool)
    {
        require(balanceOf[from] >= amount, "balance");
        require(allowance[from][msg.sender] >= amount, "allowance");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// @notice Stage 21 vulnerable fixture: `totalSupply` is reduced after the
///         ERC-20 transfer, so a token callback observes an inflated price.
contract Erc20HookVault {
    HookToken public token;
    mapping(address => uint256) public shares;
    uint256 public totalSupply;

    constructor() {
        token = new HookToken();
    }

    function asset() external view returns (address) {
        return address(token);
    }

    function totalAssets() public view returns (uint256) {
        return token.balanceOf(address(this));
    }

    function deposit(uint256 assets) external returns (uint256 sharesMinted) {
        require(token.transferFrom(msg.sender, address(this), assets), "transferFrom");
        sharesMinted = totalSupply == 0 ? assets : assets * totalSupply / totalAssets();
        shares[msg.sender] += sharesMinted;
        totalSupply += sharesMinted;
    }

    function withdraw(uint256 assets) external returns (uint256 sharesBurned) {
        sharesBurned = assets * totalSupply / totalAssets();
        shares[msg.sender] -= sharesBurned;
        require(token.transfer(msg.sender, assets), "transfer");
        totalSupply -= sharesBurned;
    }

    function price() external view returns (uint256) {
        if (totalSupply == 0) return 0;
        return totalAssets() * 1e18 / totalSupply;
    }
}
