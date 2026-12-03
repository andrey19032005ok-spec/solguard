---
id: "KB26-0012"
title: "Batch-header-only freshness check"
category: "OWASP SC03 Price Oracle Manipulation"
vertical: "lending"
severity: "High"
tags: ["Tectonic", "batch", "staleness"]
immunefi: "Smart Contract - Price Manipulation"
c4: "oracle-manipulation"
sherlock: "Oracle Manipulation"
---

# Batch-header-only freshness check

## Суть

Свежесть проверяется по заголовку батча, а не по каждому фиду; устаревший фид внутри батча проходит.

## Корневая причина

Один timestamp на пачку цен, без per-feed updatedAt/roundId.

## Антипаттерн

```solidity
require(batch.timestamp + HEARTBEAT > block.timestamp);
for (uint i; i < feeds.length; i++) use(batch.prices[i]);
```

## Метод детекции

Искать циклы по массиву цен с единственной проверкой batch timestamp; требовать per-feed freshness.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Price Manipulation
- **Code4rena:** oracle-manipulation
- **Sherlock:** Oracle Manipulation
