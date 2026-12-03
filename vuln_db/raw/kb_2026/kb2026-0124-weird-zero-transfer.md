---
id: "KB26-0124"
title: "Revert on zero-value transfer (LEND)"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# Revert on zero-value transfer (LEND)

## Суть

Нулевой transfer ревертит; batch/cleanup ломается.

## Корневая причина

Нет skip zero amounts.

## Антипаттерн

```solidity
token.transfer(to, 0);
```

## Метод детекции

Искать transfer(0); пропускать нули.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
