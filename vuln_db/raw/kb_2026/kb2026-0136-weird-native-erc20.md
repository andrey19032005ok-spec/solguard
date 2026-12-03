---
id: "KB26-0136"
title: "ERC-20 representation of native coin (Celo/POL/zkSync)"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# ERC-20 representation of native coin (Celo/POL/zkSync)

## Суть

Нативная валюта имеет ERC-20 адрес; двойной учёт/неверный transfer.

## Корневая причина

Нет sentinel handling.

## Антипаттерн

```solidity
token.transferFrom(...); // native sentinel
```

## Метод детекции

Проверять 0x...1010/0x...800A/address(0).

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
