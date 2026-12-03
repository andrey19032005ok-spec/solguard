---
id: "KB26-0091"
title: "Incomplete API payload signature"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Incomplete API payload signature

## Суть

Подпись API-пейлоада не покрывает все поля.

## Корневая причина

Нет canonical serialization/domain.

## Антипаттерн

```solidity
sign(payload.amount); // omits nonce/side
```

## Метод детекции

Сверять подписанные и используемые поля.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
