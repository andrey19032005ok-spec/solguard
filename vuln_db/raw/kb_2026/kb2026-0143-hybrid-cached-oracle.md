---
id: "KB26-0143"
title: "Cached oracle price"
category: "Hybrid Vector"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Hybrid"
c4: "hybrid"
sherlock: "Hybrid"
---

# Cached oracle price

## Суть

_cachedPrice не инвалидируется/не имеет timestamp; устаревшая цена используется в ликвидации.

## Корневая причина

Нет TTL/refresh.

## Антипаттерн

```solidity
price = _cachedPrice;
```

## Метод детекции

Искать cached price без TTL; фаззить update.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Hybrid
- **Code4rena:** hybrid
- **Sherlock:** Hybrid
