// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {LocalMath} from "@local/LocalMath.sol";

library MathLib {
    function max(uint256 left, uint256 right) internal pure returns (uint256) {
        return left > right ? left : right;
    }
}

contract AssemblyVault is Ownable, ReentrancyGuard {
    using SafeERC20 for IERC20;
    using MathLib for uint256;
    using LocalMath for uint256;

    uint256 public total;

    event Paid(address indexed to, uint256 amount);

    constructor() {}

    // Inherited function through the child call graph; onlyOwner comes from Ownable.
    function rotate(address newOwner) external onlyOwner {
        _transferOwnership(newOwner);
    }

    // Pure using-for library calls: must NOT be classified as external.
    function pureLibrary(uint256 left, uint256 right) external {
        total = left.max(right) + left.min(right);
    }

    // SafeERC20.safeTransfer is a real external token interaction, despite
    // being called through a library. The write after it is a CEI violation.
    function pull(IERC20 token, address to, uint256 amount) external {
        token.safeTransfer(to, amount);
        total += amount;
        emit Paid(to, amount);
    }

    // Ignored Yul call return value.
    function uncheckedYul(address target) external {
        assembly {
            pop(call(gas(), target, 0, 0, 0, 0, 0))
        }
    }

    // Yul external call followed by sstore: SOL-107.
    function reentrantYul(address target) external {
        assembly {
            pop(call(gas(), target, 0, 0, 0, 0, 0))
            sstore(0, 1)
        }
    }

    // callvalue() inside a loop is the assembly analogue of msg.value in a loop.
    function loopValue() external payable {
        for (uint256 i = 0; i < 2; i++) {
            assembly {
                let value := callvalue()
                sstore(i, value)
            }
        }
    }

    // Unprotected assembly selfdestruct.
    function destroyYul(address target) external {
        assembly {
            selfdestruct(target)
        }
    }

    // nonReentrant inherited from ReentrancyGuard prevents SOL-107.
    function guarded(address target) external nonReentrant {
        assembly {
            let ok := call(gas(), target, 0, 0, 0, 0, 0)
            sstore(0, 1)
        }
    }

    // onlyOwner inherited from Ownable prevents SOL-105.
    function protectedDelegate(address target) external onlyOwner {
        assembly {
            let ok := delegatecall(gas(), target, 0, 0, 0, 0)
        }
    }
}
