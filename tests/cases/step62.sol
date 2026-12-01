pragma solidity ^0.8.20;

interface AggregatorV3Interface {
    function latestRoundData() external view returns (
        uint80 roundId,
        int256 answer,
        uint256 startedAt,
        uint256 updatedAt,
        uint80 answeredInRound
    );
}

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

contract BaseUpgradeable {
    uint256 public value;
}

contract Vault is BaseUpgradeable, UUPSUpgradeable {
    IERC20 public token;
    AggregatorV3Interface public feed;
    uint256 private supply;

    function initialize() external {}

    function _authorizeUpgrade(address) internal {}

    function pull(address from, address to, uint256 amount) external {
        token.transferFrom(from, to, amount);
    }

    function price() external view returns (int256) {
        (, int256 answer, , , ) = feed.latestRoundData();
        return answer;
    }

    function transientWrite() external {
        assembly {
            tstore(0, 1)
        }
    }

    function totalSupply() public view returns (uint256) {
        return supply;
    }

    function totalAssets() public view returns (uint256) {
        return token.balanceOf(address(this));
    }

    function deposit(uint256 assets, address) external returns (uint256 shares) {
        shares = assets * totalSupply() / totalAssets();
    }
}
