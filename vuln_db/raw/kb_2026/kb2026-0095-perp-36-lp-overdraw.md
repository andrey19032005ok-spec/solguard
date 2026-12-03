---
id: "KB26-0095"
title: "LP withdrawal over 100% utilization"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# LP withdrawal over 100% utilization

## Суть

LP выводит больше при нереализованных убытках трейдеров.

## Корневая причина

Нет unrealized PnL в ликвидности.

## Антипаттерн

```solidity
withdraw(lp, balance);
```

## Метод детекции

Моделировать убыток трейдера и вывод LP.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
