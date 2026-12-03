---
id: "KB26-0061"
title: "Batch-header staleness instead of per-feed"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Batch-header staleness instead of per-feed

## Суть

Staleness проверяется по заголовку батча, а не по каждому фиду.

## Корневая причина

Один timestamp на пачку.

## Антипаттерн

```solidity
require(batch.ts + HEARTBEAT > now);
```

## Метод детекции

Требовать per-feed updatedAt/roundId; фаззить устаревший фид.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
