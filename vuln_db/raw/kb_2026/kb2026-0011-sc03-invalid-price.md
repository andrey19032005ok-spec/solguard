---
id: "KB26-0011"
title: "Price <= 0, decimals and L2 sequencer checks"
category: "OWASP SC03 Price Oracle Manipulation"
vertical: "lending"
severity: "Critical"
tags: ["decimals", "sequencer", "negative-price"]
immunefi: "Smart Contract - Price Manipulation"
c4: "oracle-manipulation"
sherlock: "Oracle Manipulation"
---

# Price <= 0, decimals and L2 sequencer checks

## Суть

Нулевая/отрицательная цена, неверные decimals или down-sequencer создают ложную платёжеспособность.

## Корневая причина

Нет проверки answer > 0, feed decimals и sequencer uptime.

## Антипаттерн

```solidity
int256 price = feed.latestRoundData();
collateralValue = amount * uint256(price) / 1e18;
```

## Метод детекции

Искать cast int256→uint256, feed.decimals, sequencerUptimeFeed; добавлять grace period.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Price Manipulation
- **Code4rena:** oracle-manipulation
- **Sherlock:** Oracle Manipulation
