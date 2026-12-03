---
id: "KB26-0010"
title: "Missing oracle freshness and heartbeat"
category: "OWASP SC03 Price Oracle Manipulation"
vertical: "lending"
severity: "High"
tags: ["Chainlink", "heartbeat", "updatedAt"]
immunefi: "Smart Contract - Price Manipulation"
c4: "oracle-manipulation"
sherlock: "Oracle Manipulation"
---

# Missing oracle freshness and heartbeat

## Суть

Цена принимается без updatedAt/answeredInRound/heartbeat; устаревший ответ используется для ликвидации.

## Корневая причина

Проверяется только answer > 0, но не возраст и完整性 раунда.

## Антипаттерн

```solidity
(, int256 answer,,,) = feed.latestRoundData();
require(answer > 0);
```

## Метод детекции

Искать latestRoundData без updatedAt, heartbeat и answeredInRound; учитывать decimals.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Price Manipulation
- **Code4rena:** oracle-manipulation
- **Sherlock:** Oracle Manipulation
