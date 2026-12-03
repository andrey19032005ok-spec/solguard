---
id: "KB26-0128"
title: "transferFrom(src==msg.sender) allowance check"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# transferFrom(src==msg.sender) allowance check

## Суть

Токен требует allowance даже при src==msg.sender.

## Корневая причина

Протокол не выставляет self-allowance.

## Антипаттерн

```solidity
token.transferFrom(msg.sender, this, amount);
```

## Метод детекции

Искать self-transferFrom; фаззить.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
