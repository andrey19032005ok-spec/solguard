---
id: "KB26-0028"
title: "ecrecover zero and malleability"
category: "Signatures / EIP-712"
vertical: "cross-cutting"
severity: "Critical"
tags: ["ecrecover", "malleability", "low-s"]
immunefi: "Smart Contract - Signature Verification"
c4: "signature"
sherlock: "Signature Verification"
---

# ecrecover zero and malleability

## Суть

ecrecover возвращает address(0) при неверной подписи; s > secp256k1n/2 допускает malleability.

## Корневая причина

Нет проверки recovered != address(0) и low-s.

## Антипаттерн

```solidity
address signer = ecrecover(hash, v, r, s);
require(signer == owner);
```

## Метод детекции

Искать ecrecover; проверять zero address, v ∈ {27,28}, low-s и nonce.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Signature Verification
- **Code4rena:** signature
- **Sherlock:** Signature Verification
