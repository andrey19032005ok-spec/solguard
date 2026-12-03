---
id: "KB26-0125"
title: "Multiple token addresses"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# Multiple token addresses

## Суть

Один токен имеет несколько адресов; сравнение адресов неверно.

## Корневая причина

Нет canonical token id.

## Антипаттерн

```solidity
if (token == expected) ...
```

## Метод детекции

Проверять canonical/aliases; фаззить alternate address.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
