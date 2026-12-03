---
id: "KB26-0067"
title: "Bankrupt funding charged to LPs"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Bankrupt funding charged to LPs

## Суть

Неоплаченный фандинг банкрота списывается с LP без bad-debt учёта.

## Корневая причина

Нет insurance/bad-debt waterfall.

## Антипаттерн

```solidity
fundingPaid -= unpaid; // LP absorbs
```

## Метод детекции

Моделировать банкрота; проверять источник выплаты.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
