// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

interface IRouter {
    function swapExactTokensForTokens(
        uint256 amountIn,
        uint256 amountOutMin,
        address[] calldata path,
        address to,
        uint256 deadline
    ) external returns (uint256[] memory);
}

/// @title VulnerableVault
/// @notice Intentionally insecure demo contract for solguard.
contract VulnerableVault {
    address public owner;
    address public implementation;
    mapping(address => uint256) public balances;
    bool private _locked;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier nonReentrant() {
        require(!_locked, "locked");
        _locked = true;
        _;
        _locked = false;
    }

    constructor() payable {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    // SOL-115: tx.origin used as an authorization guard.
    function withdrawAll() external {
        require(tx.origin == owner, "not owner");
        payable(msg.sender).transfer(address(this).balance);
    }

    // SOL-104 + SOL-107: ignored call result, then a state write.
    function payout(address payable to, uint256 amount) external {
        require(msg.sender == owner, "not owner");
        to.call{value: amount}("");
        balances[to] -= amount;
    }

    // SOL-115: tx.origin comparison used as an ownership predicate.
    function isOwner() public view returns (bool) {
        return tx.origin == owner;
    }

    // SOL-107: the state write happens in an internal callee after the call.
    function withdrawCross() external {
        (bool ok, ) = msg.sender.call{value: balances[msg.sender]}("");
        require(ok, "call failed");
        _updateAccounting();
    }

    function _updateAccounting() internal {
        balances[msg.sender] = 0;
    }

    // SOL-105: anyone can delegatecall into arbitrary code.
    function execute(address target, bytes calldata data) external {
        target.delegatecall(data);
    }

    // SOL-105: anyone can destroy the contract.
    function destroy(address payable recipient) external {
        selfdestruct(recipient);
    }

    // SOL-120: msg.value is the total value, but is reused per iteration.
    function batch(address payable[] calldata recipients) external payable {
        for (uint256 i = 0; i < recipients.length; i++) {
            recipients[i].transfer(msg.value);
        }
    }

    // SOL-121: integer division truncates before multiplication.
    function fee(uint256 amount, uint256 denominator, uint256 multiplier)
        external
        pure
        returns (uint256)
    {
        return (amount / denominator) * multiplier;
    }

    // SOL-122: ERC20 transfer return value discarded.
    function payToken(IERC20 token, address to, uint256 amount) external {
        token.transfer(to, amount);
    }

    // SOL-123: block data used as randomness.
    function draw() external view returns (uint256) {
        return uint256(keccak256(abi.encodePacked(block.timestamp, msg.sender))) % 100;
    }

    // SOL-124: exact balances can be broken by forced ETH/token donations.
    function invariant(IERC20 token) external view {
        require(address(this).balance == 1 ether, "exact ETH");
        require(token.balanceOf(address(this)) == 100, "exact tokens");
    }

    // SOL-125: missing zero-signer check and replay protection.
    function recover(bytes32 digest, uint8 v, bytes32 r, bytes32 s)
        external
        view
        returns (address)
    {
        address signer = ecrecover(digest, v, r, s);
        require(signer == owner, "bad signer");
        return signer;
    }

    // SOL-126: initializer without initializer/reinitializer guard.
    function initialize(address newOwner) external {
        owner = newOwner;
    }

    // SOL-127: zero amountOutMin enables sandwich attacks.
    function swap(IRouter router, address[] calldata path) external {
        router.swapExactTokensForTokens(1 ether, 0, path, msg.sender, block.timestamp);
    }

    // Suppression demo: only this SOL-104 finding is silenced.
    function acknowledged(address payable to) external {
        // solguard-disable-next-line SOL-104
        to.send(1 ether);
    }

    // Safe: Checks-Effects-Interactions.
    function safeWithdraw() external {
        uint256 amount = balances[msg.sender];
        balances[msg.sender] = 0;
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "transfer failed");
    }

    // Safe: interaction before effect, but guarded by nonReentrant.
    function guardedWithdraw() external nonReentrant {
        (bool success, ) = msg.sender.call{value: balances[msg.sender]}("");
        require(success, "transfer failed");
        balances[msg.sender] = 0;
    }

    // Safe: protected delegatecall to a trusted target with a checked result.
    function safeExecute(bytes calldata data) external onlyOwner {
        (bool success, ) = implementation.delegatecall(data);
        require(success, "delegatecall failed");
    }

    // Safe: tx.origin is only read as an address, not used for authorization.
    function originAddress() external view returns (address) {
        return tx.origin;
    }

    // PR-only diff: diff_base must keep this new SOL-115 finding and filter
    // every unchanged finding above.
    function diffOnly() external view returns (bool) {
        return tx.origin == owner;
    }
}
