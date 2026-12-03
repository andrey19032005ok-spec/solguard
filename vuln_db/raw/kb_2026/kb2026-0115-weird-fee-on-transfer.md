---
id: "KB26-0115"
title: "Fee-on-transfer token"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# Fee-on-transfer token

## Суть

Получатель получает меньше amount; accounting завышен.

## Корневая причина

Кредитуется запрошенная сумма.

## Антипаттерн

```solidity
received += amount; // actual less
```

## Метод детекции

Сравнивать balance before/after; фаззить fee.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
