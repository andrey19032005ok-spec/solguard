// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Signer {
    uint256 internal constant SECP256K1N =
        0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
    mapping(address => uint256) public nonces;
    function execute(
        bytes32 digest, uint8 v, bytes32 r, bytes32 s, uint256 nonce, uint256 deadline
    ) external {
        require(block.timestamp <= deadline, "deadline");
        require(nonce == nonces[msg.sender], "nonce");
        nonces[msg.sender]++;
        require(uint256(s) <= SECP256K1N / 2, "s");
        bytes32 bound = keccak256(abi.encode(digest, block.chainid, address(this), nonce, deadline));
        address signer = ecrecover(bound, v, r, s);
        require(signer != address(0), "zero");
        require(signer == msg.sender, "signer");
    }
}
