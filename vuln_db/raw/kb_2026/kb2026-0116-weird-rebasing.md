---
id: "KB26-0116"
title: "Rebasing / balance change outside transfer"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# Rebasing / balance change outside transfer

## Суть

Баланс меняется без transfer; кэш/учёт расходится.

## Корневая причина

Нет rebase-aware accounting.

## Антипаттерн

```solidity
balance = token.balanceOf(this); // changes unexpectedly
```

## Метод детекции

Фаззить rebase; проверять shares.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
