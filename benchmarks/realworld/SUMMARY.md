# Stage 19 real-world benchmark

- AI provider: `disabled`
- Cases: **20**
- Overall recall: **81.2%**
- Static recall: **100.0%**
- PoC confirmation rate: **85.7%**
- Safe FPR: **10.0%**
- Noise budget: **23.78** false findings / 10k safe LOC

## Recall by severity

| Severity | Recall |
|---|---|
| critical | 100.0% |
| high | 75.0% |
| low | 50.0% |
| medium | 85.7% |

## Per-case results

| Case | Severity | Static | Execution | Detected | Safe FP | LOC |
|---|---|---|---|---|---|---|
| ch_accounting_desync | high | - | HIT | YES | ok | 88 |
| ch_cross_function_reentrancy | high | - | HIT | YES | FP | 65 |
| ch_flashloan_share_inflation | critical | HIT | HIT | YES | ok | 86 |
| ch_hook_callback_auth | critical | HIT | HIT | YES | ok | 36 |
| ch_liquidation_debt | high | - | - | NO | FP | 42 |
| ch_read_only_reentrancy | high | - | HIT | YES | ok | 65 |
| ch_upgrade_storage_collision | critical | HIT | MISS | YES | ok | 26 |
| clean_erc4626 | clean | - | - | - | ok | 36 |
| clean_oracle_l2 | clean | - | - | - | ok | 42 |
| clean_upgradeable | clean | - | - | - | ok | 28 |
| clean_v4_hook | clean | - | - | - | ok | 24 |
| low_admin_sanity | low | - | - | NO | ok | 17 |
| low_missing_slippage | low | HIT | - | YES | ok | 28 |
| med_approve_slippage | medium | HIT | - | YES | ok | 35 |
| med_decimals_mismatch | medium | HIT | - | YES | ok | 20 |
| med_eip712_replay | medium | HIT | - | YES | ok | 32 |
| med_fee_on_transfer | medium | HIT | - | YES | ok | 36 |
| med_rounding_drain | medium | HIT | HIT | YES | ok | 60 |
| med_stale_chainlink | medium | HIT | - | YES | ok | 33 |
| med_withdraw_queue_dos | medium | - | - | NO | ok | 42 |

## Misses

- **ch_liquidation_debt** (high): expected `none`; static=None, execution=None.
- **low_admin_sanity** (low): expected `none`; static=None, execution=None.
- **med_withdraw_queue_dos** (medium): expected `none`; static=None, execution=None.

## PoC source counts

{
  "adapter": 3,
  "defi_harness": 2,
  "stateful_invariant": 3
}

