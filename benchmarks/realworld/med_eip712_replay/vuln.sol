// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Signer {
    mapping(address => uint256) public nonces;
    function execute(bytes32 digest, uint8 v, bytes32 r, bytes32 s, uint256 nonce) external {
        require(nonce == nonces[msg.sender], "nonce");
        nonces[msg.sender]++;
        address signer = ecrecover(digest, v, r, s);
        require(signer == msg.sender, "signer");
    }
}
