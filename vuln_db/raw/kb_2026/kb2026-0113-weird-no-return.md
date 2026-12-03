---
id: "KB26-0113"
title: "Missing bool return (USDT-style)"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# Missing bool return (USDT-style)

## Суть

transfer/transferFrom не возвращает bool; require(token.transfer()) ревертит.

## Корневая причина

Нет SafeERC20.

## Антипаттерн

```solidity
require(token.transfer(to, amount));
```

## Метод детекции

Искать прямой вызов; требовать SafeERC20.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
