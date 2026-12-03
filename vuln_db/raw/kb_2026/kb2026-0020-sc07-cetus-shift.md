---
id: "KB26-0020"
title: "Defective bit shifts / checked_shlw"
category: "OWASP SC07/S09 Arithmetic"
vertical: "dex"
severity: "Critical"
tags: ["Cetus", "shl", "overflow"]
immunefi: "Smart Contract - Arithmetic"
c4: "arithmetic"
sherlock: "Arithmetic"
---

# Defective bit shifts / checked_shlw

## Суть

Ручная реализация checked_shlw/checked_shr пропускает переполнение или теряет старшие биты.

## Корневая причина

Проверка границ не соответствует фактическому сдвигу/типу.

## Антипаттерн

```solidity
function checked_shlw(uint256 x) returns (uint256) {
    return x << 64; // no overflow check
}
```

## Метод детекции

Искать shl/shr с константой ≥ width, checked_* helpers без проверки, небезопасные downcast.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Arithmetic
- **Code4rena:** arithmetic
- **Sherlock:** Arithmetic
