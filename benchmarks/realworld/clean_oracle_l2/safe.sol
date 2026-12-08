// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IFeed {
    function latestRoundData() external view returns (
        uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound
    );
}
contract SafeOracle {
    IFeed public feed;
    IFeed public sequencerUptimeFeed;
    function price() external view returns (int256) {
        (uint80 roundId, int256 answer,, uint256 updatedAt, uint80 answeredInRound) = feed.latestRoundData();
        require(answer > 0, "price");
        require(updatedAt >= block.timestamp - 1 hours, "stale");
        require(answeredInRound >= roundId, "round");
        (, int256 up,,,) = sequencerUptimeFeed.latestRoundData();
        require(up == 0, "sequencer down");
        return answer;
    }
}
