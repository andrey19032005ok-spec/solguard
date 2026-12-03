---
id: "KB26-0044"
title: "Exclusive filler window/decay defects"
category: "Intent-based / ERC-7683"
vertical: "intent"
severity: "High"
tags: ["exclusive filler", "decay", "UniswapX"]
immunefi: "Smart Contract - Intent / Solver"
c4: "intent"
sherlock: "Intent Settlement"
---

# Exclusive filler window/decay defects

## Суть

exclusiveFiller == address(0) или истёкший дедлайн позволяет любому filler; линейный decay считается неверно.

## Корневая причина

Окно эксклюзивности и цена не проверяются на границах.

## Антипаттерн

```solidity
if (msg.sender != order.exclusiveFiller) revert; // zero address bypass
```

## Метод детекции

Фаззить zero/expired filler, decay на 0/1 wei и границы timestamp.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Intent / Solver
- **Code4rena:** intent
- **Sherlock:** Intent Settlement
