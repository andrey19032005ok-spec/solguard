---
id: "KB26-0039"
title: "Tick boundary math errors"
category: "Spot DEX / Uniswap v4 Hooks"
vertical: "uniswap_v4_hook"
severity: "Critical"
tags: ["KyberSwap", "tick", "sqrtPrice"]
immunefi: "Smart Contract - DEX"
c4: "dex"
sherlock: "DEX"
---

# Tick boundary math errors

## Суть

На границах тиков sqrtPrice/tick округляются неверно, что позволяет арбитраж (KyberSwap).

## Корневая причина

Нет проверки границ MIN_TICK/MAX_TICK и направления округления.

## Антипаттерн

```solidity
tick = getTickAtSqrtRatio(sqrtPrice); // boundary truncation
```

## Метод детекции

Фаззить MIN_TICK/MAX_TICK±1, проверять roundUp/roundDown и ликвидность.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - DEX
- **Code4rena:** dex
- **Sherlock:** DEX
