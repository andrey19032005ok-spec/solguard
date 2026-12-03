---
id: "KB26-0027"
title: "Missing EIP-712 domain/nonce/deadline"
category: "Signatures / EIP-712"
vertical: "cross-cutting"
severity: "Critical"
tags: ["EIP-712", "nonce", "chainId"]
immunefi: "Smart Contract - Signature Verification"
c4: "signature"
sherlock: "Signature Verification"
---

# Missing EIP-712 domain/nonce/deadline

## Суть

Подпись не привязана к chainId, verifyingContract, nonce или deadline; её можно переиграть на другой цепи/контракте.

## Корневая причина

Domain separator не включает все поля; nonce не инкрементируется.

## Антипаттерн

```solidity
bytes32 digest = keccak256(abi.encode(order));
// no chainId, verifyingContract, nonce, deadline
```

## Метод детекции

Искать ecrecover без domain separator/nonce/deadline; проверять EIP-712 struct hash.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Signature Verification
- **Code4rena:** signature
- **Sherlock:** Signature Verification
