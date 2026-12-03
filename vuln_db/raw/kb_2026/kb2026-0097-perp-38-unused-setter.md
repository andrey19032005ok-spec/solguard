---
id: "KB26-0097"
title: "Unused risk-parameter setter"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Unused risk-parameter setter

## Суть

Сеттер риск-параметра не используется в логике.

## Корневая причина

Нет wiring/теста эффекта.

## Антипаттерн

```solidity
setMaxLeverage(x); // never read
```

## Метод детекции

Искать setters без reads; проверять эффект.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
