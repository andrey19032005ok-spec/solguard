---
id: "KB26-0127"
title: "High decimals (24)"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# High decimals (24)

## Суть

Переполнение при умножении на 1e18.

## Корневая причина

Нет safe scaling.

## Антипаттерн

```solidity
amount * 1e18;
```

## Метод детекции

Фаззить 24 decimals; использовать mulDiv.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
