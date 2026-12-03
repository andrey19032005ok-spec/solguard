---
id: "KB26-0034"
title: "BeforeSwapDelta sign and rounding"
category: "Spot DEX / Uniswap v4 Hooks"
vertical: "uniswap_v4_hook"
severity: "Critical"
tags: ["Bunni", "BeforeSwapDelta", "BalanceDelta"]
immunefi: "Smart Contract - DEX"
c4: "dex"
sherlock: "DEX"
---

# BeforeSwapDelta sign and rounding

## Суть

Неверный знак или округление BeforeSwapDelta/BalanceDelta создаёт бесплатный своп/потерю средств (Bunni).

## Корневая причина

Смешаны int128/uint128 и направления specified/unspecified.

## Антипаттерн

```solidity
BeforeSwapDelta delta = toBeforeSwapDelta(amount, 0); // wrong sign
```

## Метод детекции

Проверять знаки, int128 bounds, сумму дельт и settle/take направления.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - DEX
- **Code4rena:** dex
- **Sherlock:** DEX
