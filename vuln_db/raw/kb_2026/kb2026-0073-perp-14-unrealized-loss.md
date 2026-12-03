---
id: "KB26-0073"
title: "Unrealized loss ignored in leverage limit"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Unrealized loss ignored in leverage limit

## Суть

Лимит плеча не учитывает нереализованный убыток.

## Корневая причина

Считается только size/notional.

## Антипаттерн

```solidity
leverage = size / collateral; // ignores PnL
```

## Метод детекции

Проверять equity = collateral + PnL.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
