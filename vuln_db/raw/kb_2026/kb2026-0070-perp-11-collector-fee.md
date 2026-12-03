---
id: "KB26-0070"
title: "Collector fee without actual debit"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Collector fee without actual debit

## Суть

Комиссия начисляется коллектору без списания с позиции.

## Корневая причина

Нет balance delta.

## Антипаттерн

```solidity
collectorFee += fee; // no transfer
```

## Метод детекции

Сверять начисление и баланс коллектора.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
