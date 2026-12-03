---
id: "KB26-0006"
title: "Cross-function reentrancy"
category: "OWASP SC08 Reentrancy"
vertical: "cross-cutting"
severity: "Critical"
tags: ["cross-function", "shared-state"]
immunefi: "Smart Contract - Reentrancy"
c4: "reentrancy"
sherlock: "Reentrancy"
---

# Cross-function reentrancy

## Суть

Две функции используют общее состояние; атакующий входит во вторую до завершения записи первой.

## Корневая причина

Блокировка покрывает только одну функцию, но не общий accounting invariant.

## Антипаттерн

```solidity
function withdraw() external { ... call ...; balance -= x; }
function transfer() external { ... balance ...; }
```

## Метод детекции

Строить граф общих state writes и внешних вызовов; проверять, что lock покрывает все мутирующие пути.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Reentrancy
- **Code4rena:** reentrancy
- **Sherlock:** Reentrancy
