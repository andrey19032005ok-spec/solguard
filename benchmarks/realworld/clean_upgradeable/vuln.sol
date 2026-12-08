// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
abstract contract Initializable {
    modifier initializer() { _; }
    function _disableInitializers() internal {}
}
contract SafeUpgradeable {
    address public owner;
    uint256 public total;
    uint256[48] private __gap;
    constructor() { initialize(msg.sender); }
    function initialize(address newOwner) public initializer { owner = newOwner; }
}
