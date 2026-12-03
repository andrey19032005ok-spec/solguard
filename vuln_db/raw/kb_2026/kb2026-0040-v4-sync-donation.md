---
id: "KB26-0040"
title: "Unsynced reserves after donation"
category: "Spot DEX / Uniswap v4 Hooks"
vertical: "uniswap_v4_hook"
severity: "High"
tags: ["sync", "donation", "reserves"]
immunefi: "Smart Contract - DEX"
c4: "dex"
sherlock: "DEX"
---

# Unsynced reserves after donation

## Суть

Донат меняет баланс, но sync() не вызван; резервы и цена расходятся.

## Корневая причина

Нет вызова sync/проверки balance delta после доната.

## Антипаттерн

```solidity
token.transfer(pair, amount); // pair.sync() missing
```

## Метод детекции

Искать донаты/transfer в pool без sync; сравнивать reserves и balanceOf.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - DEX
- **Code4rena:** dex
- **Sherlock:** DEX
