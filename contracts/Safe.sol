// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Small clean contract used by the repository self-scan.
/// The intentionally vulnerable demo lives in `examples/` and is excluded
/// from directory scans by `solguard.toml`.
contract SafeSelfCheck {
    function version() external pure returns (string memory) {
        return "1.0.2";
    }
}
