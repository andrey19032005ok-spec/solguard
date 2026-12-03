---
id: "KB26-0029"
title: "abi.encodePacked collision"
category: "Signatures / EIP-712"
vertical: "cross-cutting"
severity: "High"
tags: ["encodePacked", "hash-collision"]
immunefi: "Smart Contract - Signature Verification"
c4: "signature"
sherlock: "Signature Verification"
---

# abi.encodePacked collision

## Суть

Динамические аргументы в abi.encodePacked склеиваются без длины; разные наборы дают одинаковый hash.

## Корневая причина

Хеширование упакованных динамических значений без разделителей/длины.

## Антипаттерн

```solidity
keccak256(abi.encodePacked(a, b)) // a,b dynamic
```

## Метод детекции

Искать encodePacked с ≥2 dynamic/string/bytes/array; требовать encode или length prefixes.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Signature Verification
- **Code4rena:** signature
- **Sherlock:** Signature Verification
