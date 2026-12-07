// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

abstract contract Base {
    address internal owner;
    uint256 internal fee;

    event FeeSet(uint256 fee);
    event OwnerSet(address owner);

    function _setOwner(address next) internal {
        owner = next;
        emit OwnerSet(next);
    }

    function _setFee(uint256 next) internal {
        fee = next;
        emit FeeSet(next);
    }
}
