// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20Permit {
    function permit(
        address owner,
        address spender,
        uint256 value,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external;

    function transferFrom(address from, address to, uint256 amount) external returns (bool);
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

contract Evm2026Fixture {
    address public owner;
    address public poolManager;
    uint256 public total;

    // SOL-133: exposed callback with a state write and no caller check.
    function unlockCallback(bytes calldata data) external returns (bytes memory) {
        total += 1;
        return data;
    }

    // SOL-134: EIP-7702 breaks the msg.sender == tx.origin assumption.
    function delegatedEoa() external view {
        require(msg.sender == tx.origin, "eoa only");
    }

    // SOL-134: code length no longer proves that the caller is a plain EOA.
    function codeLength() external view {
        require(msg.sender.code.length == 0, "eoa only");
    }

    // SOL-115 must still own the classic owner-phishing pattern.
    function classicOwnerCheck() external view {
        require(tx.origin == owner, "owner only");
    }

    // SOL-135: front-runnable permit followed by transferFrom.
    function depositWithPermit(
        IERC20Permit token,
        uint256 amount,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        token.permit(msg.sender, address(this), amount, block.timestamp, v, r, s);
        token.transferFrom(msg.sender, address(this), amount);
    }

    // SOL-135: infinite deadline.
    function swap(IRouter router, address[] calldata path) external {
        router.swapExactTokensForTokens(1 ether, 0, path, msg.sender, type(uint256).max);
    }
}
