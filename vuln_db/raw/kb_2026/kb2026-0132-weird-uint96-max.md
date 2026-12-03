---
id: "KB26-0132"
title: "uint96 max approval/transfer"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# uint96 max approval/transfer

## Суть

uint256.max не влезает в uint96; токен ревертит/обрезает.

## Корневая причина

Нет cap.

## Антипаттерн

```solidity
token.approve(spender, type(uint256).max);
```

## Метод детекции

Фаззить max; проверять cap.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
