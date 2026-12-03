---
id: "KB26-0075"
title: "Liquidation reverts when fees > PnL"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Liquidation reverts when fees > PnL

## Суть

Ликвидация ревертит, если комиссия больше оставшегося PnL; позиция остаётся токсичной.

## Корневая причина

Нет capped fee/insurance path.

## Антипаттерн

```solidity
require(fee <= pnl);
```

## Метод детекции

Фаззить fee > pnl; проверять partial liquidation.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
