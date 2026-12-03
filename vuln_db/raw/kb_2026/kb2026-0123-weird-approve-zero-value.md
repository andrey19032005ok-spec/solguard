---
id: "KB26-0123"
title: "Revert on zero-value approve (BNB)"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# Revert on zero-value approve (BNB)

## Суть

Нулевой approve ревертит; цикл cleanup падает.

## Корневая причина

Нет per-token handling.

## Антипаттерн

```solidity
token.approve(spender, 0);
```

## Метод детекции

Фаззить 0; проверять try/catch.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
