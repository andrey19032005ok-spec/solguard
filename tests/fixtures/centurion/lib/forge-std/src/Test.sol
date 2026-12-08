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
    function warp(uint256 timestamp) external;
    function roll(uint256 blockNumber) external;
    function envOr(string calldata name, address defaultValue) external returns (address);
}

contract Test {
    struct FuzzSelector {
        address addr;
        bytes4[] selectors;
    }

    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    address[] private _targetedContracts;
    FuzzSelector[] private _targetedSelectors;

    event log_named_uint(string key, uint256 value);

    function targetContract(address account) internal {
        _targetedContracts.push(account);
    }

    function targetSelector(FuzzSelector memory selector) internal {
        _targetedSelectors.push(selector);
    }

    function targetContracts() public view returns (address[] memory) {
        return _targetedContracts;
    }

    function targetSelectors() public view returns (FuzzSelector[] memory) {
        return _targetedSelectors;
    }

    function bound(uint256 value, uint256 minimum, uint256 maximum)
        internal
        pure
        returns (uint256)
    {
        require(minimum <= maximum, "bound");
        if (minimum == maximum) return minimum;
        return minimum + (value % (maximum - minimum + 1));
    }

    function assertGt(uint256 left, uint256 right, string memory message) internal pure {
        require(left > right, message);
    }

    function assertGt(uint256 left, uint256 right) internal pure {
        require(left > right, "assertGt");
    }

    function assertLt(uint256 left, uint256 right, string memory message) internal pure {
        require(left < right, message);
    }

    function assertLt(uint256 left, uint256 right) internal pure {
        require(left < right, "assertLt");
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
