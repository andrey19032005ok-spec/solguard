---
id: "KB26-0139"
title: "decreaseAllowance underflow"
category: "ERC-20 Edge Case"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - ERC-20 Edge Case"
c4: "erc20-edge-case"
sherlock: "ERC-20 Edge Case"
---

# decreaseAllowance underflow

## Суть

decreaseAllowance ревертит/неверно считает при вычитании больше allowance.

## Корневая причина

Нет проверки.

## Антипаттерн

```solidity
allowance[owner][spender] -= amount;
```

## Метод детекции

Фаззить amount > allowance.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - ERC-20 Edge Case
- **Code4rena:** erc20-edge-case
- **Sherlock:** ERC-20 Edge Case
