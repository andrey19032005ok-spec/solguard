---
id: "KB26-0045"
title: "Filler gas griefing and signature validation"
category: "Intent-based / ERC-7683"
vertical: "intent"
severity: "Medium"
tags: ["gas grief", "ERC-1271", "ERC-4337"]
immunefi: "Smart Contract - Intent / Solver"
c4: "intent"
sherlock: "Intent Settlement"
---

# Filler gas griefing and signature validation

## Суть

Валидация 1271/4337 или callback может сжечь газ филлера; нет gas cap/returnbomb защиты.

## Корневая причина

Внешний вызов перед проверкой подписи без gas limit.

## Антипаттерн

```solidity
IERC1271(filler).isValidSignature(hash, sig); // unbounded gas
```

## Метод детекции

Искать isValidSignature/ecrecover в цикле без gas cap; проверять ERC-1271/4337.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Intent / Solver
- **Code4rena:** intent
- **Sherlock:** Intent Settlement
