---
id: "KB26-0122"
title: "Revert on approve(address(0))"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# Revert on approve(address(0))

## Суть

Токен ревертит approve нулю; cleanup ломается.

## Корневая причина

Нет try/catch.

## Антипаттерн

```solidity
token.approve(address(0), 0);
```

## Метод детекции

Фаззить approve(0); проверять cleanup.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
