---
id: "KB26-0098"
title: "Missing OI cap locks LP"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Missing OI cap locks LP

## Суть

Нет OI-капов, LP не может выйти.

## Корневая причина

Нет cap utilization.

## Антипаттерн

```solidity
openInterest += size; // no cap
```

## Метод детекции

Проверять OI/лимиты и вывод LP.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
