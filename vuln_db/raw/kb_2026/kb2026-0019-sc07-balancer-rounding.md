---
id: "KB26-0019"
title: "Wrong rounding direction in EXACT_OUT"
category: "OWASP SC07/S09 Arithmetic"
vertical: "dex"
severity: "High"
tags: ["Balancer V2", "mulUp", "rounding"]
immunefi: "Smart Contract - Arithmetic"
c4: "arithmetic"
sherlock: "Arithmetic"
---

# Wrong rounding direction in EXACT_OUT

## Суть

В путях EXACT_OUT используется mulDown вместо mulUp; пользователь получает/платит на 8–9 wei меньше и накапливает арбитраж.

## Корневая причина

Направление округления не привязано к тому, кто получает выгоду от remainder.

## Антипаттерн

```solidity
uint256 amountIn = mulDown(amountOut, rate); // should be mulUp
```

## Метод детекции

Искать mulDown в exact-output/required-input путях и mulUp в payout; проверять минимальные суммы.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Arithmetic
- **Code4rena:** arithmetic
- **Sherlock:** Arithmetic
