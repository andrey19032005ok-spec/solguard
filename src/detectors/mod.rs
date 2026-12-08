//! Detector registry.

mod arbitrary_external_call;
mod arbitrary_from_erc20;
mod callback_auth;
mod cross_contract_reentrancy;
mod decimal_scaling;
mod delegate_storage;
mod divide_before_multiply;
mod donation_attack;
mod eip712_signature;
mod eip7702;
mod erc20_approve_deadline;
mod erc4626_inflation;
mod fee_on_transfer;
mod fee_on_transfer_inbound;
mod l2_sequencer_oracle;
mod l2_timing;
mod l2_utils;
mod missing_slippage;
mod msg_value_loop;
mod permit_deadline;
mod read_only_reentrancy;
mod reentrancy;
mod rounding_direction;
mod stale_oracle;
mod storage_collision_upgradeable;
mod token_decimals_mismatch;
mod token_utils;
mod transient_branch;
mod transient_storage;
mod tx_origin;
mod unchecked_call;
mod unchecked_erc20;
mod unprotected_call;
mod unprotected_initializer;
mod unsafe_ecrecover;
mod upgradeable_utils;
mod weak_randomness;
mod yul_narrow_type;
mod zero_truncation;

use crate::detector::Detector;

pub use arbitrary_external_call::ArbitraryExternalCallDetector;
pub use arbitrary_from_erc20::ArbitraryFromErc20Detector;
pub use callback_auth::UnprotectedCallbackDetector;
pub use cross_contract_reentrancy::CrossContractReentrancyDetector;
pub use decimal_scaling::DecimalScalingDetector;
pub use delegate_storage::DelegateStorageDetector;
pub use divide_before_multiply::DivideBeforeMultiplyDetector;
pub use donation_attack::DonationAttackDetector;
pub use eip712_signature::Eip712SignatureDetector;
pub use eip7702::Eip7702BrokenEoaAssumptionDetector;
pub use erc20_approve_deadline::Erc20ApproveDeadlineDetector;
pub use erc4626_inflation::Erc4626InflationDetector;
pub use fee_on_transfer::FeeOnTransferDetector;
pub use fee_on_transfer_inbound::FeeOnTransferInboundDetector;
pub use l2_sequencer_oracle::L2SequencerOracleDetector;
pub use l2_timing::L2TimingDetector;
pub use missing_slippage::MissingSlippageDetector;
pub use msg_value_loop::MsgValueInLoopDetector;
pub use permit_deadline::UnsafePermitOrInfiniteDeadlineDetector;
pub use read_only_reentrancy::ReadOnlyReentrancyDetector;
pub use reentrancy::ReentrancyDetector;
pub use rounding_direction::WrongRoundingDirectionDetector;
pub use stale_oracle::StaleOraclePriceDetector;
pub use storage_collision_upgradeable::StorageCollisionUpgradeableDetector;
pub use token_decimals_mismatch::TokenDecimalsMismatchDetector;
pub use transient_branch::TransientBranchClearDetector;
pub use transient_storage::TransientStorageNotClearedDetector;
pub use tx_origin::TxOriginDetector;
pub use unchecked_call::UncheckedCallDetector;
pub use unchecked_erc20::UncheckedErc20Detector;
pub use unprotected_call::UnprotectedCallDetector;
pub use unprotected_initializer::UnprotectedInitializerDetector;
pub use unsafe_ecrecover::UnsafeEcrecoverDetector;
pub use weak_randomness::WeakRandomnessDetector;
pub use yul_narrow_type::YulNarrowTypeDetector;
pub use zero_truncation::ZeroTruncationDetector;

/// All detectors enabled by the scanner.
///
/// Adding a detector is a one-line change: implement [`Detector`] and push an
/// instance here.
pub fn default_detectors() -> Vec<Box<dyn Detector>> {
    vec![
        Box::new(TxOriginDetector),
        Box::new(Eip7702BrokenEoaAssumptionDetector),
        Box::new(UncheckedCallDetector),
        Box::new(ReentrancyDetector),
        Box::new(UnprotectedCallDetector),
        Box::new(MsgValueInLoopDetector),
        Box::new(DivideBeforeMultiplyDetector),
        Box::new(UncheckedErc20Detector),
        Box::new(WeakRandomnessDetector),
        Box::new(DonationAttackDetector),
        Box::new(UnsafeEcrecoverDetector),
        Box::new(UnprotectedInitializerDetector),
        Box::new(MissingSlippageDetector),
        Box::new(StaleOraclePriceDetector),
        Box::new(ArbitraryFromErc20Detector),
        Box::new(StorageCollisionUpgradeableDetector),
        Box::new(TransientStorageNotClearedDetector),
        Box::new(Erc4626InflationDetector),
        Box::new(UnprotectedCallbackDetector),
        Box::new(UnsafePermitOrInfiniteDeadlineDetector),
        Box::new(ArbitraryExternalCallDetector),
        Box::new(CrossContractReentrancyDetector),
        Box::new(ReadOnlyReentrancyDetector),
        Box::new(DelegateStorageDetector),
        Box::new(FeeOnTransferDetector),
        Box::new(WrongRoundingDirectionDetector),
        Box::new(DecimalScalingDetector),
        Box::new(ZeroTruncationDetector),
        Box::new(FeeOnTransferInboundDetector),
        Box::new(TokenDecimalsMismatchDetector),
        Box::new(Erc20ApproveDeadlineDetector),
        Box::new(L2SequencerOracleDetector),
        Box::new(Eip712SignatureDetector),
        Box::new(L2TimingDetector),
        Box::new(YulNarrowTypeDetector),
        Box::new(TransientBranchClearDetector),
    ]
}
