// SPDX-License-Identifier: MIT
// Safe proxy forwarding and self-delegatecall patterns. Both were previously
// reported as SOL-105 even though the delegate target cannot be attacker-chosen.

pragma solidity ^0.8.20;

contract Batch {
    function run(bytes calldata data) external {
        assembly {
            if iszero(delegatecall(gas(), address(), data.offset, data.length, 0, 0)) {
                revert(0, 0)
            }
        }
    }
}

abstract contract Proxy {
    fallback() external payable {
        _delegate(_implementation());
    }

    function _delegate(address implementation) internal {
        assembly {
            calldatacopy(0, 0, calldatasize())
            let result := delegatecall(gas(), implementation, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch result
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }

    function _implementation() internal view virtual returns (address);
}

contract DemoProxy is Proxy {
    function _implementation() internal pure override returns (address) {
        return address(0x1234567890123456789012345678901234567890);
    }
}
