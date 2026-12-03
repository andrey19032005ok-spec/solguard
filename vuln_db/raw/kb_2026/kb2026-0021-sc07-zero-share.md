---
id: "KB26-0021"
title: "Zero-share burn and unsafe downcast"
category: "OWASP SC07/S09 Arithmetic"
vertical: "lending"
severity: "High"
tags: ["zero-share", "downcast", "unchecked"]
immunefi: "Smart Contract - Arithmetic"
c4: "arithmetic"
sherlock: "Arithmetic"
---

# Zero-share burn and unsafe downcast

## Суть

Сжигаемые доли округляются до 0 без revert, а uint256→uint128/uint96 downcast обрезает значение.

## Корневая причина

Нет проверки shares > 0 и bounds перед cast.

## Антипаттерн

```solidity
uint128 small = uint128(large);
shares = assets * totalSupply / totalAssets; // may be 0
```

## Метод детекции

Искать cast к меньшему типу и округление shares/amounts до нуля; требовать minSharesOut и bounds.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Arithmetic
- **Code4rena:** arithmetic
- **Sherlock:** Arithmetic
