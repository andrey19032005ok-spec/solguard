---
id: "KB26-0147"
title: "Lingering infinite approvals"
category: "Hybrid Vector"
vertical: "weird"
severity: "High"
tags: []
immunefi: "Smart Contract - Hybrid"
c4: "hybrid"
sherlock: "Hybrid"
---

# Lingering infinite approvals

## Суть

Бессрочные approve остаются после операции; токен можно списать позже.

## Корневая причина

Нет revoke/allowance.

## Антипаттерн

```solidity
token.approve(router, type(uint256).max);
```

## Метод детекции

Искать max approve без revoke; рекомендовать permit2.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Hybrid
- **Code4rena:** hybrid
- **Sherlock:** Hybrid
