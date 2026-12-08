# Stage Debt

Known limitations and deliberate simplifications. These are tracked, not
silently ignored.

- [Stage 17.1] [P2] `src/detectors/token_decimals_mismatch.rs` — a file that mentions `decimals(` anywhere suppresses the hard-coded-1e18 rule; a vulnerable function in a contract that also exposes its own ERC-20 metadata can be hidden.
- [Stage 17.1] [P2] `src/detectors/fee_on_transfer_inbound.rs` — rebasing detection is conservative: it needs an inbound transfer, a live `balanceOf(address(this))` read and a share/asset state write; proxy/delegatecall and struct-heavy flows are not modeled.
- [Stage 17.1] [P3] `src/detectors/erc20_approve_deadline.rs` — allowance reset tracking is function-local; an earlier zero-approve in a helper or a prior transaction is not correlated.
