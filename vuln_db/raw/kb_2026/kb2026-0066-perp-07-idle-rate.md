---
id: "KB26-0066"
title: "One trade after idle sets funding for whole period"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# One trade after idle sets funding for whole period

## Суть

После простоя одна сделка задаёт ставку за весь период.

## Корневая причина

Нет time-weighted integration.

## Антипаттерн

```solidity
fundingRate = compute(lastTrade);
```

## Метод детекции

Фаззить простой; проверять интеграл по времени.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
