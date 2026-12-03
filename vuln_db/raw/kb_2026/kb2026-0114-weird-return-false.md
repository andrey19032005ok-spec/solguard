---
id: "KB26-0114"
title: "Returns false instead of reverting"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# Returns false instead of reverting

## Суть

Токен возвращает false; unchecked path продолжает выполнение.

## Корневая причина

Нет проверки bool.

## Антипаттерн

```solidity
token.transfer(to, amount);
```

## Метод детекции

Проверять return value; фаззить false token.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
