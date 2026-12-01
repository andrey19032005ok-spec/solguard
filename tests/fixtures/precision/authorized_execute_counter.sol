// SPDX-License-Identifier: MIT
// EIP-6551-style authorized executor. The post-call sstore is a monotonic
// account counter/nonce, not a user balance mapping.

pragma solidity ^0.8.20;

contract TokenBoundAccount {
    address public owner;

    modifier onlyValidSigner() {
        require(msg.sender == owner, "not signer");
        _;
    }

    function execute(address target, uint256 value, bytes calldata data, uint8 operation)
        external
        payable
        onlyValidSigner
    {
        require(operation == 0, "unsupported");
        (bool ok, ) = target.call{value: value}(data);
        require(ok, "call failed");
        assembly {
            sstore(0, add(sload(0), 1))
        }
    }
}
