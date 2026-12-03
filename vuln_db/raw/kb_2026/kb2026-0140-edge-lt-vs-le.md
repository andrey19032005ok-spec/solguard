---
id: "KB26-0140"
title: "< vs <= in limits"
category: "ERC-20 Edge Case"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - ERC-20 Edge Case"
c4: "erc20-edge-case"
sherlock: "ERC-20 Edge Case"
---

# < vs <= in limits

## Суть

Граница лимита/дедлайна использует < вместо <=.

## Корневая причина

Нет boundary tests.

## Антипаттерн

```solidity
require(amount < max);
```

## Метод детекции

Фаззить max-1/max/max+1.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - ERC-20 Edge Case
- **Code4rena:** erc20-edge-case
- **Sherlock:** ERC-20 Edge Case
