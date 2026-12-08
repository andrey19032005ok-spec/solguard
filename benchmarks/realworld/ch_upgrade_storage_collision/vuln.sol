// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
abstract contract Initializable {
    modifier initializer() { _; }
    function _disableInitializers() internal {}
}
contract UpgradeableVault is Initializable {
    address public owner;
    uint256 public total;
    constructor() {}
    function initialize(address newOwner) external initializer { owner = newOwner; }
}
