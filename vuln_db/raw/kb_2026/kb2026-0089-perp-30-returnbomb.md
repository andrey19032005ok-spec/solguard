---
id: "KB26-0089"
title: "External call without gas cap/returnbomb"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# External call without gas cap/returnbomb

## Суть

Внешний вызов без gas cap и ограничения returndata.

## Корневая причина

Нет gas limit/returndata cap.

## Антипаттерн

```solidity
target.call(data);
```

## Метод детекции

Искать call без gas и returndatacopy limit.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
