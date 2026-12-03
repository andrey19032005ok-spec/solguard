---
id: "KB26-0141"
title: "Permit front-run/expired"
category: "ERC-20 Edge Case"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - ERC-20 Edge Case"
c4: "erc20-edge-case"
sherlock: "ERC-20 Edge Case"
---

# Permit front-run/expired

## Суть

Permit вызывается без try/catch; фронтран/истёкший deadline ломает flow.

## Корневая причина

Нет fallback.

## Антипаттерн

```solidity
token.permit(...); token.transferFrom(...);
```

## Метод детекции

Искать permit без try/catch/deadline.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - ERC-20 Edge Case
- **Code4rena:** erc20-edge-case
- **Sherlock:** ERC-20 Edge Case
