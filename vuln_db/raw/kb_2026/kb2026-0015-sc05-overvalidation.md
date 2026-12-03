---
id: "KB26-0015"
title: "Over-validation permanently locks funds"
category: "OWASP SC05 Input Validation"
vertical: "cross-cutting"
severity: "High"
tags: ["Akutars", "over-validation", "lock"]
immunefi: "Smart Contract - Input Validation"
c4: "input-validation"
sherlock: "Input Validation"
---

# Over-validation permanently locks funds

## Суть

Слишком строгая проверка (например, требование точного баланса) навсегда блокирует вывод при донате/комиссии.

## Корневая причина

Инвариант вывода зависит от внешнего, неконтролируемого состояния; нет rescue/emergency path.

## Антипаттерн

```solidity
require(token.balanceOf(address(this)) == accountedBalance);
// donation makes this false forever
```

## Метод детекции

Искать equality-проверки балансов и отсутствие emergency withdraw; моделировать донат/ fee-on-transfer.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Input Validation
- **Code4rena:** input-validation
- **Sherlock:** Input Validation
