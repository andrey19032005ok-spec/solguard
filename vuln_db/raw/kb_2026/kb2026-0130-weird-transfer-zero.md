---
id: "KB26-0130"
title: "Revert on transfer to address(0))"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# Revert on transfer to address(0))

## Суть

Токен ревертит transfer(0); burn/cleanup ломается.

## Корневая причина

Нет skip zero address.

## Антипаттерн

```solidity
token.transfer(address(0), amount);
```

## Метод детекции

Фаззить address(0); проверять burn path.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
