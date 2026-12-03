---
id: "KB26-0146"
title: "Blind multisig signing (durable nonces)"
category: "Hybrid Vector"
vertical: "signature"
severity: "High"
tags: []
immunefi: "Smart Contract - Hybrid"
c4: "hybrid"
sherlock: "Hybrid"
---

# Blind multisig signing (durable nonces)

## Суть

Мультисиг подписывает непрозрачный payload/durable nonce без domain.

## Корневая причина

Нет decode/typed data.

## Антипаттерн

```solidity
sign(bytes32 hash);
```

## Метод детекции

Проверять EIP-712/decode; фаззить nonce.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Hybrid
- **Code4rena:** hybrid
- **Sherlock:** Hybrid
