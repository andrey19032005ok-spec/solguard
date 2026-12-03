---
id: "KB26-0087"
title: "Liquidation swap without slippage bound"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Liquidation swap without slippage bound

## Суть

Своп при ликвидации без minOut.

## Корневая причина

Нет slippage bound.

## Антипаттерн

```solidity
swap(collateral, 0);
```

## Метод детекции

Искать swap с minOut=0 в liquidation.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
