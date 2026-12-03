---
id: "KB26-0133"
title: "Code injection in token name"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# Code injection in token name

## Суть

Строка name содержит HTML/JS/ABI-инъекцию; UI/отчёт уязвим.

## Корневая причина

Нет escaping.

## Антипаттерн

```solidity
name = "<script>...";
```

## Метод детекции

Экранировать metadata; проверять отчёт.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
