---
id: "KB26-0047"
title: "Cross-chain settlement proof and solver collusion"
category: "Intent-based / ERC-7683"
vertical: "intent"
severity: "Critical"
tags: ["Across", "CoW", "ERC-7683", "settlement"]
immunefi: "Smart Contract - Intent / Solver"
c4: "intent"
sherlock: "Intent Settlement"
---

# Cross-chain settlement proof and solver collusion

## Суть

Фейковый fill-пруф, двойной рефанд или сговор солверов; DestinationSettler не изолирован.

## Корневая причина

Нет проверки srcChainId/order hash/merkle proof и прав settler.

## Антипаттерн

```solidity
settle(orderId, proof); // proof not bound to destination chain
```

## Метод детекции

Проверять chainId, order hash, nullifier и double-spend; ограничивать settler.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Intent / Solver
- **Code4rena:** intent
- **Sherlock:** Intent Settlement
