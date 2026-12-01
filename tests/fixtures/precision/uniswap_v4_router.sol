// SPDX-License-Identifier: MIT
// Reduced from Uniswap v4-periphery BaseActionsRouter and a permissioned hook.
// The pool manager callback and hook authorization were previously reported as
// generic external-call noise.

pragma solidity ^0.8.20;

interface IPoolManager {
    function unlock(bytes calldata data) external returns (bytes memory);
}

abstract contract BaseActionsRouter {
    IPoolManager public immutable poolManager;

    error InputLengthMismatch();

    constructor(IPoolManager manager) {
        poolManager = manager;
    }

    function _executeActions(bytes calldata unlockData) internal {
        poolManager.unlock(unlockData);
    }

    function _unlockCallback(bytes calldata data) internal virtual returns (bytes memory) {
        (bytes calldata actions, bytes[] calldata params) = decodeActionsRouterParams(data);
        _executeActionsWithoutUnlock(actions, params);
        return "";
    }

    function _executeActionsWithoutUnlock(bytes calldata actions, bytes[] calldata params)
        internal
    {
        uint256 numActions = actions.length;
        if (numActions != params.length) revert InputLengthMismatch();
        for (uint256 actionIndex = 0; actionIndex < numActions; actionIndex++) {
            uint256 action = uint8(actions[actionIndex]);
            _handleAction(action, params[actionIndex]);
        }
    }

    function _handleAction(uint256 action, bytes calldata params) internal virtual;

    function msgSender() public view virtual returns (address);

    function _mapRecipient(address recipient) internal view returns (address) {
        if (recipient == address(0x01)) return msgSender();
        if (recipient == address(0x02)) return address(this);
        return recipient;
    }

    function decodeActionsRouterParams(bytes calldata data)
        internal
        pure
        returns (bytes calldata actions, bytes[] calldata params)
    {
        (actions, params) = abi.decode(data, (bytes, bytes[]));
    }
}

contract PermissionedHook {
    IPoolManager public immutable poolManager;

    error NotPoolManager();

    constructor(IPoolManager manager) {
        poolManager = manager;
    }

    modifier onlyPoolManager() {
        if (msg.sender != address(poolManager)) revert NotPoolManager();
        _;
    }

    function beforeSwap(address, address, bool, bytes calldata) external view onlyPoolManager returns (bytes4) {
        return this.beforeSwap.selector;
    }

    function afterSwap(address, address, bool, bytes calldata) external view onlyPoolManager returns (bytes4) {
        return this.afterSwap.selector;
    }

    function transferRecipient(address recipient) external view returns (address) {
        return recipient;
    }
}
