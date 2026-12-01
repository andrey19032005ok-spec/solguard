// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library Math {
    enum Rounding {
        Floor,
        Ceil,
        Up,
        Down
    }

    function mulDiv(uint256 a, uint256 b, uint256 c, Rounding) internal pure returns (uint256) {
        return a * b / c;
    }

    function mulDivUp(uint256 a, uint256 b, uint256 c) internal pure returns (uint256) {
        return (a * b + c - 1) / c;
    }
}

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

/// Correct protocol-favouring directions: Ceil on required inputs, Floor on outputs.
contract CorrectRounding {
    uint256 public totalSupply;
    uint256 public totalAssets;

    function withdraw(uint256 assets) external view returns (uint256 shares) {
        shares = Math.mulDiv(assets, totalSupply, totalAssets, Math.Rounding.Ceil);
    }

    function mint(uint256 shares) external view returns (uint256 assets) {
        assets = Math.mulDiv(shares, totalAssets, totalSupply, Math.Rounding.Ceil);
    }

    function deposit(uint256 assets) external view returns (uint256 shares) {
        shares = Math.mulDiv(assets, totalSupply, totalAssets, Math.Rounding.Floor);
    }

    function redeem(uint256 shares) external view returns (uint256 assets) {
        assets = Math.mulDiv(shares, totalAssets, totalSupply, Math.Rounding.Floor);
    }
}

/// Wrong directions: deposit rounds up and mint rounds down.
contract WrongRounding {
    uint256 public totalSupply;
    uint256 public totalAssets;

    function deposit(uint256 assets) external view returns (uint256 shares) {
        shares = Math.mulDiv(assets, totalSupply, totalAssets, Math.Rounding.Ceil);
    }

    function mint(uint256 shares) external view returns (uint256 assets) {
        assets = Math.mulDiv(shares, totalAssets, totalSupply, Math.Rounding.Floor);
    }
}

/// SOL-142 positive: decimal down-scaling and exact-output floor scaling.
contract ScalingBad {
    mapping(address => uint256) public debt;
    uint256 public decimals;
    uint256 public reserve;

    function borrow(uint256 amount) external {
        uint256 scaled = amount / (10 ** (18 - decimals));
        debt[msg.sender] = scaled;
    }

    function swapExactOut(uint256 amountOut, uint256 scale)
        external
        returns (uint256 amountIn)
    {
        amountIn = _downscale(amountOut, scale);
        reserve += amountIn;
    }

    function _downscale(uint256 amount, uint256 scale) internal pure returns (uint256) {
        return amount / scale;
    }
}

/// SOL-142 negative: zero check and upward scaling.
contract ScalingSafe {
    mapping(address => uint256) public debt;
    uint256 public decimals;
    uint256 public reserve;

    function borrow(uint256 amount) external {
        uint256 scaled = amount / (10 ** (18 - decimals));
        require(scaled > 0, "dust");
        debt[msg.sender] = scaled;
    }

    function swapExactOut(uint256 amountOut, uint256 scale)
        external
        returns (uint256 amountIn)
    {
        amountIn = Math.mulDivUp(amountOut, 1, scale);
        reserve += amountIn;
    }
}

/// SOL-143 positive: dust fee bypass.
contract FeeBad {
    IERC20 public token;
    uint256 public feeBps = 30;

    function withdraw(uint256 amount) external {
        uint256 fee = amount * feeBps / 10000;
        token.transfer(msg.sender, amount - fee);
    }
}

/// SOL-143 negative: minimum amount guard.
contract FeeSafe {
    IERC20 public token;
    uint256 public feeBps = 30;
    uint256 public minAmount = 1000;

    function withdraw(uint256 amount) external {
        require(amount >= minAmount, "dust");
        uint256 fee = amount * feeBps / 10000;
        token.transfer(msg.sender, amount - fee);
    }
}

/// SOL-143 positive: zero-truncated reward index.
contract IndexBad {
    uint256 public index;
    uint256 public totalSupply;
    uint256 public lastUpdateTimestamp;

    function update(uint256 reward) external {
        index += (reward * 1e18) / totalSupply;
        lastUpdateTimestamp = block.timestamp;
    }
}

/// SOL-143 negative: guarded increment.
contract IndexSafe {
    uint256 public index;
    uint256 public totalSupply;
    uint256 public lastUpdateTimestamp;

    function update(uint256 reward) external {
        uint256 increment = (reward * 1e18) / totalSupply;
        require(increment > 0, "dust");
        index += increment;
        lastUpdateTimestamp = block.timestamp;
    }
}
