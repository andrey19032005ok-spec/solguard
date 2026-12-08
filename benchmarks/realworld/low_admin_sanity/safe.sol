// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract FeeConfig {
    uint256 public feeBps;
    function setFee(uint256 fee) external {
        require(fee <= 10_000, "fee too high");
        feeBps = fee;
    }
}
