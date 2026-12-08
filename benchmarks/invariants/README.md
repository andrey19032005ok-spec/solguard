# Stage 16.1/16.2 invariant corpus

Two deterministic stateful cases that the static SolGuard rules do not detect.
Both are run with a real Forge handler and invariant suite:

```bash
python scripts/benchmark_invariants.py --runs 64 --depth 16
```

Expected: every `vuln` is `confirmed` with a real `Sequence`, every `safe` is
`passed`.

## `01_basic_claim` (`vuln.sol`, `safe.sol`)

1. `deposit()` credits ETH and increments `totalDeposited`.
2. `claim()` credits `REWARD` to the caller's internal balance.
3. `withdraw()` pays out the credited balance.

In `vuln.sol`, `claim()` creates unbacked credit, so `solvency` fails as soon as
the credit exists. In `safe.sol`, `claim()` consumes a funded `rewardPool` and
the same invariant passes.

## `02_multistep_desync` (`02_multistep_desync/vuln.sol`)

A single call is safe: `deposit()` initialises the caller's reward debt,
`transfer()` only moves shares, and `claim()` by a non-shareholder reverts.
The bug needs `deposit -> transfer -> claim`:

1. Alice deposits and receives shares with `rewardDebt == balanceOf`.
2. Alice transfers shares to Bob. In `vuln.sol`, Bob's `rewardDebt` is not
   refreshed, so `balanceOf[Bob] > rewardDebt[Bob]`.
3. Bob calls `claim()` and receives an unbacked `REWARD` credit.

The generated handler finds a sequence with at least two calls (in practice the
shrunk sequence contains `deposit`, `transfer` and `claim`), and `solvency`
fails. In `02_multistep_desync/safe.sol`, `transfer()` refreshes the recipient's
reward debt, so the claim reverts and the invariant suite passes.
