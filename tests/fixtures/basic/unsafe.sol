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

/// Intentionally vulnerable contract used by the integration suite.
contract UnsafeVault {
    address public owner;
    address public implementation;
    mapping(address => uint256) public balances;

    // Direct CEI violation: state is updated after the interaction.
    function withdrawDirect() external {
        (bool ok, ) = msg.sender.call{value: balances[msg.sender]}("");
        require(ok, "call failed");
        balances[msg.sender] = 0;
    }

    // Cross-function CEI violation: the write happens in an internal callee.
    function withdrawCross() external {
        (bool ok, ) = msg.sender.call{value: balances[msg.sender]}("");
        require(ok, "call failed");
        _updateAccounting();
    }

    function _updateAccounting() internal {
        balances[msg.sender] = 0;
    }

    // msg.value reused for every recipient in the loop.
    function batchDirect(address payable[] calldata recipients) external payable {
        for (uint256 i = 0; i < recipients.length; i++) {
            recipients[i].transfer(msg.value);
        }
    }

    // msg.value used in a helper called from a loop.
    function batchHelper(address payable[] calldata recipients) external payable {
        for (uint256 i = 0; i < recipients.length; i++) {
            _pay(recipients[i]);
        }
    }

    function _pay(address payable recipient) internal {
        recipient.transfer(msg.value);
    }

    // Unprotected delegatecall to a caller-supplied address.
    function execute(address target, bytes calldata data) external {
        target.delegatecall(data);
    }

    // Unprotected selfdestruct to a caller-supplied recipient.
    function destroy(address payable recipient) external {
        selfdestruct(recipient);
    }

    // tx.origin used as an authorization primitive.
    function privileged() external view returns (bool) {
        return tx.origin == owner;
    }

    // Ignored low-level call result.
    function payout(address payable recipient) external {
        recipient.send(1 ether);
    }

    // Integer division before multiplication.
    function fee(uint256 amount, uint256 denominator, uint256 multiplier)
        external
        pure
        returns (uint256)
    {
        return (amount / denominator) * multiplier;
    }

    // Ignored ERC20 return value.
    function erc20(IERC20 token, address to, uint256 amount) external {
        token.transfer(to, amount);
    }

    // Predictable randomness from block data.
    function draw() external view returns (uint256) {
        return uint256(keccak256(abi.encodePacked(block.timestamp, msg.sender))) % 100;
    }

    // Exact balances can be broken by forced ETH/token donations.
    function invariant(IERC20 token) external view {
        require(address(this).balance == 1 ether, "exact ETH");
        require(token.balanceOf(address(this)) == 100, "exact tokens");
    }

    // Unsafe ecrecover: missing zero-signer and replay protection.
    function recover(bytes32 digest, uint8 v, bytes32 r, bytes32 s)
        external
        view
        returns (address)
    {
        address signer = ecrecover(digest, v, r, s);
        require(signer == owner, "bad signer");
        return signer;
    }

    // Unprotected initializer.
    function initialize(address newOwner) external {
        owner = newOwner;
    }

    // Missing DEX slippage protection.
    function swap(IRouter router, address[] calldata path) external {
        router.swapExactTokensForTokens(1 ether, 0, path, msg.sender, block.timestamp);
    }
}
