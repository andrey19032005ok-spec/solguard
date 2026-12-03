---
id: "KB26-0038"
title: "Async hook global state leaked across PoolId"
category: "Spot DEX / Uniswap v4 Hooks"
vertical: "uniswap_v4_hook"
severity: "High"
tags: ["async", "PoolId", "state"]
immunefi: "Smart Contract - DEX"
c4: "dex"
sherlock: "DEX"
---

# Async hook global state leaked across PoolId

## Суть

Один storage mapping/flag используется для нескольких PoolId; асинхронные вызовы смешивают состояние пулов.

## Корневая причина

Нет ключа PoolId в storage или очистки между unlock.

## Антипаттерн

```solidity
mapping(address => uint256) pending; // missing PoolId key
```

## Метод детекции

Искать hook state без PoolId; проверять очистку в afterSwap/afterUnlock.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - DEX
- **Code4rena:** dex
- **Sherlock:** DEX
