// SPDX-License-Identifier: MIT
// Reduced from Solady SafeTransferLib / FixedPointMathLib patterns that were
// previously reported as unchecked Yul calls. The checks below are deliberate.

pragma solidity ^0.8.20;

library SoladyStyleYul {
    function safeTransfer(address token, address to, uint256 amount) internal {
        /// @solidity memory-safe-assembly
        assembly {
            mstore(0x14, to)
            mstore(0x34, amount)
            mstore(0x00, 0xa9059cbb000000000000000000000000)
            let success := call(gas(), token, 0, 0x10, 0x44, 0x00, 0x20)
            if iszero(and(eq(mload(0x00), 1), success)) {
                if iszero(lt(or(iszero(extcodesize(token)), returndatasize()), success)) {
                    mstore(0x00, 0x90b8ec18)
                    revert(0x1c, 0x04)
                }
            }
            mstore(0x34, 0)
        }
    }

    function balanceOf(address token, address account) internal view returns (uint256 amount) {
        /// @solidity memory-safe-assembly
        assembly {
            mstore(0x14, account)
            mstore(0x00, 0x70a08231000000000000000000000000)
            amount := mul(
                mload(0x20),
                and(
                    gt(returndatasize(), 0x1f),
                    staticcall(gas(), token, 0x10, 0x24, 0x20, 0x20)
                )
            )
        }
    }

    function mulDiv(uint256 x, uint256 y, uint256 denominator)
        internal
        pure
        returns (uint256 result)
    {
        /// @solidity memory-safe-assembly
        assembly {
            let mm := mulmod(x, y, not(0))
            let prod1 := sub(sub(mm, x), mul(x, y))
            let prod0 := mul(x, y)
            if iszero(prod1) {
                result := div(prod0, denominator)
                return(0x00, 0x20)
            }
            if iszero(denominator) {
                mstore(0x00, 0x4e487b71)
                mstore(0x20, 0x12)
                revert(0x1c, 0x24)
            }
            let remainder := mulmod(x, y, denominator)
            prod1 := sub(prod1, gt(remainder, prod0))
            prod0 := sub(prod0, remainder)
            let twos := and(denominator, sub(0, denominator))
            denominator := div(denominator, twos)
            prod0 := div(prod0, twos)
            twos := add(div(sub(0, twos), twos), 1)
            prod0 := or(prod0, mul(prod1, twos))
            let inverse := xor(denominator, sub(0, 1))
            inverse := mul(inverse, sub(0, 2))
            inverse := mul(inverse, sub(0, 4))
            inverse := mul(inverse, sub(0, 16))
            inverse := mul(inverse, sub(0, 256))
            result := mul(prod0, inverse)
        }
    }
}

contract SoladyYulProbe {
    using SoladyStyleYul for address;

    function pay(address token, address to, uint256 amount) external {
        token.safeTransfer(to, amount);
    }

    function shares(address token, address account) external view returns (uint256) {
        return token.balanceOf(account);
    }

    function quote(uint256 x, uint256 y, uint256 denominator) external pure returns (uint256) {
        return SoladyStyleYul.mulDiv(x, y, denominator);
    }
}
