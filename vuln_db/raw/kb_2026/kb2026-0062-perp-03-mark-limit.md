---
id: "KB26-0062"
title: "No mark-price limit/deadline"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# No mark-price limit/deadline

## Суть

Mark price принимается без лимита отклонения и дедлайна.

## Корневая причина

Нет circuit breaker и max deviation.

## Антипаттерн

```solidity
mark = oracle.price(); // no bound
```

## Метод детекции

Проверять deviation от index/last и deadline.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
