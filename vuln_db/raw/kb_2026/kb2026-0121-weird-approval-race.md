---
id: "KB26-0121"
title: "Approval race approve(x, M) with N>0"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# Approval race approve(x, M) with N>0

## Суть

Смена allowance с N>0 на M допускает двойное списание.

## Корневая причина

Нет increase/decreaseAllowance.

## Антипаттерн

```solidity
token.approve(spender, newAmount);
```

## Метод детекции

Искать approve; рекомендовать increaseAllowance.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
