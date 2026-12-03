//! Minimal forge-std-compatible Test shim for the offline Centurion demo.
//! Real projects should use foundry-rs/forge-std; this file is intentionally
//! small and only implements the cheatcodes/assertions used by the PoC.
pragma solidity ^0.8.20;

interface Vm {
    function createSelectFork(string calldata url) external returns (uint256);
    function createSelectFork(string calldata url, uint256 blockNumber) external returns (uint256);
    function label(address account, string calldata name) external;
    function deal(address account, uint256 balance) external;
    function startPrank(address sender) external;
    function stopPrank() external;
    function prank(address sender) external;
    function skip(bool skipTest) external;
    function envOr(string calldata name, address defaultValue) external returns (address);
}

contract Test {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    event log_named_uint(string key, uint256 value);

    function assertGt(uint256 left, uint256 right, string memory message) internal pure {
        require(left > right, message);
    }

    function assertGt(uint256 left, uint256 right) internal pure {
        require(left > right, "assertGt");
    }

    function assertTrue(bool value, string memory message) internal pure {
        require(value, message);
    }

    function assertTrue(bool value) internal pure {
        require(value, "assertTrue");
    }

    function assertGe(uint256 left, uint256 right, string memory message) internal pure {
        require(left >= right, message);
    }

    function assertGe(uint256 left, uint256 right) internal pure {
        require(left >= right, "assertGe");
    }

    function assertLe(uint256 left, uint256 right, string memory message) internal pure {
        require(left <= right, message);
    }

    function assertEq(uint256 left, uint256 right, string memory message) internal pure {
        require(left == right, message);
    }
}
