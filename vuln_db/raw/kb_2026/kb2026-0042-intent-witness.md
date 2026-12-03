---
id: "KB26-0042"
title: "Incomplete Permit2 Witness binding"
category: "Intent-based / ERC-7683"
vertical: "intent"
severity: "Critical"
tags: ["Permit2", "Witness", "ERC-7683"]
immunefi: "Smart Contract - Intent / Solver"
c4: "intent"
sherlock: "Intent Settlement"
---

# Incomplete Permit2 Witness binding

## Суть

Witness не включает order hash/nonce/deadline; подпись можно переиспользовать для другого ордера.

## Корневая причина

Permit2 witness typehash не покрывает все поля ResolvedCrossChainOrder.

## Антипаттерн

```solidity
PERMIT2_PERMIT_TYPEHASH = keccak256("Permit(...)"); // Witness omitted
```

## Метод детекции

Сверять EIP-712 typehash с полями order; проверять witness и nonce.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Intent / Solver
- **Code4rena:** intent
- **Sherlock:** Intent Settlement
