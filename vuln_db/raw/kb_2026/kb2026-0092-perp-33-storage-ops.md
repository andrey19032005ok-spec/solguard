---
id: "KB26-0092"
title: "Ops scripts read different storage layout"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Ops scripts read different storage layout

## Суть

Off-chain ops читают storage по неверным слотам/типам.

## Корневая причина

Нет generated ABI/storage manifest.

## Антипаттерн

```solidity
slot = 5; // hardcoded
```

## Метод детекции

Сверять layout с артефактами/ERC-7201.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
