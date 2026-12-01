// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Safe patterns that must produce no findings, including one explicitly
/// acknowledged and suppressed issue.
interface IRouter {
    function swapExactTokensForTokens(
        uint256 amountIn,
        uint256 amountOutMin,
        address[] calldata path,
        address to,
        uint256 deadline
    ) external returns (uint256[] memory);
}

contract SafeVault {
    address public owner;
    address public immutable implementation;
    mapping(address => uint256) public balances;
    uint256 private _lock;
    bool private _initialized;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier initializer() {
        require(!_initialized, "initialized");
        _;
        _initialized = true;
    }

    modifier nonReentrant() {
        require(_lock == 0, "locked");
        _lock = 1;
        _;
        _lock = 0;
    }

    function initialize(address newOwner) external initializer {
        owner = newOwner;
        _initialized = true;
    }

    // Checks-Effects-Interactions: effect before interaction.
    function withdrawCei() external {
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: 1 ether}("");
        require(ok, "call failed");
    }

    // Interaction before effect, but protected by nonReentrant.
    function withdrawGuarded() external nonReentrant {
        (bool ok, ) = msg.sender.call{value: 1 ether}("");
        require(ok, "call failed");
        balances[msg.sender] = 0;
    }

    // Protected and the target is immutable/trusted.
    function execute(bytes calldata data) external onlyOwner {
        (bool success, ) = implementation.delegatecall(data);
        require(success, "delegatecall failed");
    }

    function destroy() external onlyOwner {
        selfdestruct(payable(owner));
    }

    // msg.value is used, but not inside a loop.
    function payOnce(address payable recipient) external payable {
        recipient.transfer(msg.value);
    }

    // Deliberate, documented exception. Only SOL-104 is suppressed.
    function acknowledged(address payable recipient) external {
        // solguard-disable-next-line SOL-104
        recipient.send(1 ether);
    }

    // Reading tx.origin without using it for authorization is not a finding.
    function originAddress() external view returns (address) {
        return tx.origin;
    }

    function recover(bytes32 digest, uint8 v, bytes32 r, bytes32 s)
        external
        view
        returns (address signer)
    {
        signer = ecrecover(digest, v, r, s);
        require(signer != address(0), "zero signer");
        require(block.chainid == 1, "wrong chain");
    }

    function swap(IRouter router, address[] calldata path) external {
        router.swapExactTokensForTokens(1 ether, 1, path, msg.sender, block.timestamp);
    }
}
