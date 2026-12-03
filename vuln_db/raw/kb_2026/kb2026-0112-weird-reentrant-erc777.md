---
id: "KB26-0112"
title: "Reentrant ERC-777 token"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# Reentrant ERC-777 token

## Суть

ERC-777 hooks вызывают получателя до обновления состояния.

## Корневая причина

Протокол не учитывает tokensReceived hook.

## Антипаттерн

```solidity
token.transfer(to, amount); // re-enters
```

## Метод детекции

Фаззить ERC-777 токены и CEI; проверять reentrancy lock.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
