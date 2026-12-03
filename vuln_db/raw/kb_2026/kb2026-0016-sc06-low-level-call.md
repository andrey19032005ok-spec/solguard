---
id: "KB26-0016"
title: "Unchecked low-level call/send"
category: "OWASP SC06 Unchecked External Calls"
vertical: "cross-cutting"
severity: "Critical"
tags: ["low-level-call", "send", "returnbomb"]
immunefi: "Smart Contract - Unchecked External Call"
c4: "unchecked-call"
sherlock: "Unchecked External Call"
---

# Unchecked low-level call/send

## Суть

Возвращаемое значение .call()/.send() игнорируется; неуспешный перевод считается успешным.

## Корневая причина

Нет проверки bool success и returndata; ошибка проглатывается.

## Антипаттерн

```solidity
payable(to).send(amount);
// or
(to).call{value: amount}("");
```

## Метод детекции

Искать expression statements с call/send, pop(call(...)), отсутствие require(success).

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Unchecked External Call
- **Code4rena:** unchecked-call
- **Sherlock:** Unchecked External Call
