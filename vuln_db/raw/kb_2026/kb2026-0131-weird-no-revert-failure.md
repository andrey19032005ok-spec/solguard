---
id: "KB26-0131"
title: "No revert on failure"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# No revert on failure

## Суть

Токен молча не переводит, возвращая true/ничего.

## Корневая причина

Нет balance delta.

## Антипаттерн

```solidity
token.transfer(to, amount);
```

## Метод детекции

Сравнивать баланс до/после.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
