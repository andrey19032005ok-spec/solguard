---
id: "KB26-0096"
title: "Deposit/withdraw arbitrage across PnL caps"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Deposit/withdraw arbitrage across PnL caps

## Суть

Арбитраж между разными PnL-капами при депозите/выводе.

## Корневая причина

Нет единого cap accounting.

## Антипаттерн

```solidity
deposit(capA); withdraw(capB);
```

## Метод детекции

Сравнивать caps; фаззить порядок операций.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
