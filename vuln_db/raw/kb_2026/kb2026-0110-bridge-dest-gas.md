---
id: "KB26-0110"
title: "Unbounded destGasLimit"
category: "Bridge"
vertical: "bridge"
severity: "High"
tags: []
immunefi: "Smart Contract - Bridge"
c4: "bridge"
sherlock: "Bridge"
---

# Unbounded destGasLimit

## Суть

destGasLimit не ограничен; сообщение может сжечь газ/не исполниться.

## Корневая причина

Нет cap/refund.

## Антипаттерн

```solidity
sendMessage{value: gas} (..., destGasLimit);
```

## Метод детекции

Проверять gas cap и estimate.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Bridge
- **Code4rena:** bridge
- **Sherlock:** Bridge
