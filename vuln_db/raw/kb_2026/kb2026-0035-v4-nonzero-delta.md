---
id: "KB26-0035"
title: "Unsettled NonzeroDeltaCount"
category: "Spot DEX / Uniswap v4 Hooks"
vertical: "uniswap_v4_hook"
severity: "High"
tags: ["Uniswap v4", "NonzeroDeltaCount", "settle"]
immunefi: "Smart Contract - DEX"
c4: "dex"
sherlock: "DEX"
---

# Unsettled NonzeroDeltaCount

## Суть

После unlock остаются ненулевые дельты; PoolManager блокирует/неверно рассчитывает расчёт.

## Корневая причина

Hook не вызывает settle/take или возвращает delta без балансировки.

## Антипаттерн

```solidity
// hook returns delta but never settles
```

## Метод детекции

Проверять инвариант NonzeroDeltaCount == 0 после unlock; трассировать settle/take.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - DEX
- **Code4rena:** dex
- **Sherlock:** DEX
