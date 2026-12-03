---
id: "KB26-0030"
title: "Permit front-run / missing try-catch"
category: "Signatures / EIP-712"
vertical: "cross-cutting"
severity: "Medium"
tags: ["permit", "front-run", "deadline"]
immunefi: "Smart Contract - Signature Verification"
c4: "signature"
sherlock: "Signature Verification"
---

# Permit front-run / missing try-catch

## Суть

Permit вызывается напрямую и ревертит весь flow при фронтране/истёкшем deadline; либо nonce/domain не проверены.

## Корневая причина

Нет try/catch, allowance fallback и проверки deadline.

## Антипаттерн

```solidity
token.permit(owner, spender, value, deadline, v, r, s);
token.transferFrom(owner, address(this), value);
```

## Метод детекции

Искать permit без try/catch и deadline; проверять nonce/domain/ERC-1271.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Signature Verification
- **Code4rena:** signature
- **Sherlock:** Signature Verification
