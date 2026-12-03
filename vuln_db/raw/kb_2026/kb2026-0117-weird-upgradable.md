---
id: "KB26-0117"
title: "Upgradable token"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# Upgradable token

## Суть

Токен можно апгрейдить, меняя поведение/балансы.

## Корневая причина

Нет trust/allowlist.

## Антипаттерн

```solidity
token.transfer(...); // implementation changed
```

## Метод детекции

Проверять proxy/token admin trust.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
