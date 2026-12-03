---
id: "KB26-0046"
title: "Cumulative filledAmount reset"
category: "Intent-based / ERC-7683"
vertical: "intent"
severity: "Critical"
tags: ["1inch Aqua", "partial fill", "filledAmount"]
immunefi: "Smart Contract - Intent / Solver"
c4: "intent"
sherlock: "Intent Settlement"
---

# Cumulative filledAmount reset

## Суть

При частичных филлах filledAmount перезаписывается, а не аккумулируется (1inch Aqua).

## Корневая причина

Нет unchecked sum и проверки filledAmount + amount <= total.

## Антипаттерн

```solidity
order.filledAmount = amount; // should be +=
```

## Метод детекции

Искать присваивание filledAmount/filled; проверять частичные филлы.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Intent / Solver
- **Code4rena:** intent
- **Sherlock:** Intent Settlement
