---
id: "KB26-0090"
title: "IEEE-754 float in off-chain bots"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# IEEE-754 float in off-chain bots

## Суть

Боты используют float вместо целых чисел, накапливая ошибки.

## Корневая причина

Нет fixed-point/integer math.

## Антипаттерн

```solidity
price = float(x) / 1e18;
```

## Метод детекции

Искать float/double в keeper/oracle коде.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
