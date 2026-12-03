---
id: "KB26-0144"
title: "VWAP on illiquid book"
category: "Hybrid Vector"
vertical: "dex"
severity: "High"
tags: []
immunefi: "Smart Contract - Hybrid"
c4: "hybrid"
sherlock: "Hybrid"
---

# VWAP on illiquid book

## Суть

VWAP на неликвидном стакане манипулируется одной сделкой.

## Корневая причина

Нет минимального объёма/TWAP.

## Антипаттерн

```solidity
price = vwap(book);
```

## Метод детекции

Проверять ликвидность/объём; фаззить.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Hybrid
- **Code4rena:** hybrid
- **Sherlock:** Hybrid
