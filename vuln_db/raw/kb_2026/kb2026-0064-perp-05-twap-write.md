---
id: "KB26-0064"
title: "Unprotected TWAP write"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Unprotected TWAP write

## Суть

Любой адрес пишет в TWAP/обновляет observation.

## Корневая причина

Нет auth/только pool.

## Антипаттерн

```solidity
function updateTwap() external { observations.push(...); }
```

## Метод детекции

Искать observation writes без auth; проверять caller.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
