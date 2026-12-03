---
id: "KB26-0043"
title: "Nonce/openDeadline not bound"
category: "Intent-based / ERC-7683"
vertical: "intent"
severity: "High"
tags: ["nonce", "deadline", "ERC-7683"]
immunefi: "Smart Contract - Intent / Solver"
c4: "intent"
sherlock: "Intent Settlement"
---

# Nonce/openDeadline not bound

## Суть

openDeadline/fillDeadline/nonce не привязаны к order hash; просроченный или чужой ордер исполняется.

## Корневая причина

Нет проверки block.timestamp <= deadline и nonce.

## Антипаттерн

```solidity
if (block.timestamp > order.openDeadline) revert; // deadline not signed
```

## Метод детекции

Искать deadline/nonce вне подписанного struct; проверять orderStatus.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Intent / Solver
- **Code4rena:** intent
- **Sherlock:** Intent Settlement
