---
id: "KB26-0093"
title: "Impact pool/fee receiver included in poolValue"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Impact pool/fee receiver included in poolValue

## Суть

В poolValue включаются impact pool/доли fee receiver.

## Корневая причина

Нет разделения LP/протокольных средств.

## Антипаттерн

```solidity
poolValue += impactPool + feeReceiver;
```

## Метод детекции

Сверять составляющие poolValue.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
