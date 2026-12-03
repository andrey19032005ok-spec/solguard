---
id: "KB26-0009"
title: "Spot reserve oracle manipulation"
category: "OWASP SC03 Price Oracle Manipulation"
vertical: "dex"
severity: "Critical"
tags: ["spot", "getReserves", "slot0"]
immunefi: "Smart Contract - Price Manipulation"
c4: "oracle-manipulation"
sherlock: "Oracle Manipulation"
---

# Spot reserve oracle manipulation

## Суть

Цена берётся из getReserves/slot0/balanceOf и может быть сдвинута flash loan или донатом в том же блоке.

## Корневая причина

Спот-цена не является TWAP и не имеет проверки манипуляции.

## Антипаттерн

```solidity
(uint112 r0, uint112 r1,) = pair.getReserves();
price = r1 * 1e18 / r0;
```

## Метод детекции

Искать getReserves, slot0, balanceOf(address(pair)) в pricing/liquidation; предлагать TWAP/Chainlink.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Price Manipulation
- **Code4rena:** oracle-manipulation
- **Sherlock:** Oracle Manipulation
