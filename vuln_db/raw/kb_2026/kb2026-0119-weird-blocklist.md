---
id: "KB26-0119"
title: "Blocklists (USDC/USDT)"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# Blocklists (USDC/USDT)

## Суть

Blocklisted адрес ломает переводы/ликвидации.

## Корневая причина

Нет try/catch/alternative recipient.

## Антипаттерн

```solidity
token.transfer(user, amount); // user blocked
```

## Метод детекции

Фаззить blocklist; проверять rescue.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
