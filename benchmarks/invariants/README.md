# Stage 16.1 invariant corpus

`vuln.sol` and `safe.sol` exercise a multistep business-logic bug that the 28
static SolGuard rules do not detect:

1. `deposit()` credits ETH and increments `totalDeposited`.
2. `claim()` credits `REWARD` to the caller's internal balance.
3. `withdraw()` pays out the credited balance.

In `vuln.sol`, `claim()` creates unbacked credit, so `solvency` fails as soon as
the credit exists. In `safe.sol`, `claim()` consumes a funded `rewardPool` and
the same invariant passes.

Reproduce with the real Forge runner:

```bash
python scripts/benchmark_invariants.py
```

Expected:

```text
vuln: confirmed (Sequence: ...)
safe: passed
```
