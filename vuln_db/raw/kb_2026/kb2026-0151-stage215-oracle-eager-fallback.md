---
id: "KB26-0151"
title: "Oracle circuit-breaker eager parent/fallback evaluation"
category: "OWASP SC03 Price Oracle Manipulation"
vertical: "lending"
severity: "High"
tags: ["circuit-breaker", "fallback", "try-catch", "oracle"]
immunefi: "Smart Contract - Price Manipulation"
c4: "oracle-manipulation"
sherlock: "Oracle Manipulation"
---

# Oracle circuit-breaker eager parent/fallback evaluation

## Суть

Circuit-breaker selection should not eagerly evaluate an unused parent or fallback feed whose revert would prevent the intended recovery path.

## Корневая причина

Feed reads occur before the branch selecting the active source, or a reverting source is not isolated by the documented error-handling policy.

## Антипаттерн

```solidity
// Select the active feed before evaluating optional fallback sources.
```

## Метод детекции

Trace parent/fallback evaluation order and check that reverts are contained by the intended try/catch or explicit fallback path.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Price Manipulation
- **Code4rena:** oracle-manipulation
- **Sherlock:** Oracle Manipulation
