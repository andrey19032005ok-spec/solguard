---
id: "KB26-0032"
title: "Uniswap v4 hook permission bits mismatch"
category: "Spot DEX / Uniswap v4 Hooks"
vertical: "uniswap_v4_hook"
severity: "Critical"
tags: ["Uniswap v4", "hook flags", "CREATE2"]
immunefi: "Smart Contract - DEX"
c4: "dex"
sherlock: "DEX"
---

# Uniswap v4 hook permission bits mismatch

## Суть

Адрес хука не соответствует реализованным before/after callbacks; PoolManager вызывает не тот интерфейс или пропускает hook.

## Корневая причина

CREATE2-адрес не перемайнен после изменения набора callbacks/апгрейда.

## Антипаттерн

```solidity
address hook = address(uint160(...)); // BEFORE_SWAP_FLAG not set
contract Hook { function beforeSwap(...) external { ... } }
```

## Метод детекции

Сверять младшие 14 бит адреса с реализованными callbacks; проверять UUPS/перемайнинг.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - DEX
- **Code4rena:** dex
- **Sherlock:** DEX
