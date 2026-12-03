---
id: "KB26-0142"
title: "totalSupply == 0"
category: "ERC-20 Edge Case"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - ERC-20 Edge Case"
c4: "erc20-edge-case"
sherlock: "ERC-20 Edge Case"
---

# totalSupply == 0

## Суть

Деление на totalSupply при пустом пуле; первый депозит/вывод ревертит.

## Корневая причина

Нет zero-guard.

## Антипаттерн

```solidity
shares = assets * totalSupply / totalAssets;
```

## Метод детекции

Фаззить пустой пул; проверять virtual offset.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - ERC-20 Edge Case
- **Code4rena:** erc20-edge-case
- **Sherlock:** ERC-20 Edge Case
