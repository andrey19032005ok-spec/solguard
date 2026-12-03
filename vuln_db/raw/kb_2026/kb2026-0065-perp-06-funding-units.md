---
id: "KB26-0065"
title: "Asymmetric funding units"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Asymmetric funding units

## Суть

Собранный и распределённый фандинг в разных единицах (1e18 vs 1e6).

## Корневая причина

Нет нормализации decimals.

## Антипаттерн

```solidity
collected += amount; distributed += amount / 1e12;
```

## Метод детекции

Проверять единицы и инвариант collected == distributed.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
