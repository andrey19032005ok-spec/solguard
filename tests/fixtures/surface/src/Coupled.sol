// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @dev Stage 22 coupled-state anomaly fixture: three exposed writers share
///      `_accrue`, while `poke` writes the same accounting variable directly.
contract Coupled {
    uint256 public total;

    function deposit() external {
        _accrue();
    }

    function withdraw() external {
        _accrue();
    }

    function borrow() external {
        _accrue();
    }

    function poke() external {
        total += 1;
    }

    function _accrue() internal {
        total += 1;
    }
}
