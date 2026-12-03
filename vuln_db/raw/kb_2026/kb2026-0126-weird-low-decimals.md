---
id: "KB26-0126"
title: "Low decimals (2/6)"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# Low decimals (2/6)

## Суть

Предположение о 18 decimals ломает суммы/округления.

## Корневая причина

Нет decimals normalization.

## Антипаттерн

```solidity
amount * 1e18; // token has 6
```

## Метод детекции

Читать decimals; фаззить 2/6.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
