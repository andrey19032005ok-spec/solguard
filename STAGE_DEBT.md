# Stage Debt

Known limitations and deliberate simplifications. These are tracked, not
silently ignored.

- [Stage 17.1] [P2] `src/detectors/token_decimals_mismatch.rs` â€” a file that mentions `decimals(` anywhere suppresses the hard-coded-1e18 rule; a vulnerable function in a contract that also exposes its own ERC-20 metadata can be hidden.
- [Stage 17.1] [P2] `src/detectors/fee_on_transfer_inbound.rs` â€” rebasing detection is conservative: it needs an inbound transfer, a live `balanceOf(address(this))` read and a share/asset state write; proxy/delegatecall and struct-heavy flows are not modeled.
- [Stage 17.1] [P3] `src/detectors/erc20_approve_deadline.rs` â€” allowance reset tracking is function-local; an earlier zero-approve in a helper or a prior transaction is not correlated.
- [Stage 17.2] [P2] `src/detectors/l2_sequencer_oracle.rs` — L2 context is inferred from source/path identifiers; a consumer that lives in a chain-agnostic file but is deployed only on an L2 is not detected.
- [Stage 17.2] [P2] `src/detectors/eip712_signature.rs` — domain/malleability checks are text-level over the function plus one level of internal callees; deeply nested signing libraries can be over-suppressed or missed.
- [Stage 17.2] [P3] `src/detectors/l2_timing.rs` — block-number windows are keyword-gated and do not model every L2 block-rate schedule; `prevrandao` remains covered by SOL-123.
