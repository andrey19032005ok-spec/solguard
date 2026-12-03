---
id: "KB26-0033"
title: "Hook callback missing PoolManager sender check"
category: "Spot DEX / Uniswap v4 Hooks"
vertical: "uniswap_v4_hook"
severity: "Critical"
tags: ["Cork", "PoolManager", "hook auth"]
immunefi: "Smart Contract - DEX"
c4: "dex"
sherlock: "DEX"
---

# Hook callback missing PoolManager sender check

## Суть

Любой адрес вызывает beforeSwap/afterSwap напрямую и подделывает состояние/дельты (кейс Cork).

## Корневая причина

Нет require(msg.sender == address(poolManager)).

## Антипаттерн

```solidity
function beforeSwap(address, PoolKey calldata, ...) external {
    // no msg.sender check
}
```

## Метод детекции

Искать hook callbacks без immutable poolManager и msg.sender check.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - DEX
- **Code4rena:** dex
- **Sherlock:** DEX
