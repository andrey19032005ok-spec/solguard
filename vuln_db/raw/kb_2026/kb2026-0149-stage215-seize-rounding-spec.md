---
id: "KB26-0149"
title: "Liquidation / seize rounding direction against protocol specification"
category: "OWASP SC07/S09 Arithmetic"
vertical: "lending"
severity: "Medium"
tags: ["liquidation", "seize", "rounding", "specification"]
immunefi: "Smart Contract - Arithmetic"
c4: "arithmetic"
sherlock: "Arithmetic"
---

# Liquidation / seize rounding direction against protocol specification

## Суть

Rounding in _seizeCollateral/liquidate must follow the protocol's documented direction and preserve any explicit accounting invariant.

## Корневая причина

The implementation's floor/ceil choice is reviewed without comparing the README or specification's allocation of remainder and liquidation bonus.

## Антипаттерн

```solidity
// Compare the rounding direction with the published protocol invariant.
```

## Метод детекции

Read protocol specifications first; compare the exact-input/output rounding direction and treat protocol-favouring rounding according to the stated rules.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Arithmetic
- **Code4rena:** arithmetic
- **Sherlock:** Arithmetic
