---
id: "KB26-0018"
title: "Division before multiplication"
category: "OWASP SC07/S09 Arithmetic"
vertical: "cross-cutting"
severity: "Medium"
tags: ["precision", "truncation"]
immunefi: "Smart Contract - Arithmetic"
c4: "arithmetic"
sherlock: "Arithmetic"
---

# Division before multiplication

## Суть

Деление до умножения теряет точность и может обнулить результат; классический путь округления.

## Корневая причина

Промежуточное целочисленное деление отбрасывает remainder.

## Антипаттерн

```solidity
uint256 fee = amount / 10000 * feeBps; // truncates
```

## Метод детекции

Искать Mul с Divide-операндом; требовать mulDiv/умножение до деления.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Arithmetic
- **Code4rena:** arithmetic
- **Sherlock:** Arithmetic
