//! SOL-149: L2 block-number windows and gas-price-dependent critical logic.

use solang_parser::pt::{Expression, Loc};

use crate::ast::{for_each_expr_child, for_each_statement, for_each_statement_expression};
use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::AnalysisContext;

use super::l2_utils::is_l2_context;
use super::token_utils::function_text;

const RULE_ID: &str = "SOL-149";
const RULE_NAME: &str = "l2-block-number-or-gas-price-logic";
const TITLE: &str = "L2-unsafe block-number window or gas-price dependency";
const RECOMMENDATION: &str =
    "Use `block.timestamp` (or a chain-aware block-rate conversion) for time windows on \
     Arbitrum/Optimism/Base, and never make liquidation, auction, fee or withdrawal decisions \
     depend on `tx.gasprice`.";

pub struct L2TimingDetector;

impl Detector for L2TimingDetector {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn name(&self) -> &'static str {
        RULE_NAME
    }

    fn severity(&self) -> Severity {
        Severity::Medium
    }

    fn check(&self, context: &AnalysisContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        if !is_l2_context(context) {
            return findings;
        }
        for function in &context.functions {
            if function.inherited || function.is_view_or_pure() {
                continue;
            }
            let Some(body) = function.body() else {
                continue;
            };
            let text = function_text(context, function).to_ascii_lowercase();
            let critical_context = text.contains("require(")
                || text.contains("if (")
                || text.contains("if(")
                || !function.writes_state.is_empty();
            if !critical_context {
                continue;
            }

            let mut block_number = Vec::new();
            let mut gas_price = Vec::new();
            for_each_statement(body, &mut |statement| {
                for_each_statement_expression(statement, &mut |expression| {
                    collect_l2_sources(expression, &mut block_number, &mut gas_price);
                });
            });

            let mut reasons = Vec::new();
            let mut loc = None;
            if !block_number.is_empty()
                && [
                    "deadline", "expiry", "maturity", "lock", "window", "period", "auction",
                    "epoch", "duration", "withdraw", "unstake", "claim",
                ]
                .iter()
                .any(|needle| text.contains(needle))
            {
                reasons.push(
                    "derives a time window/deadline from `block.number`, which advances at a \
                     different rate on L2s",
                );
                loc = Some(block_number[0]);
            }
            if !gas_price.is_empty()
                && [
                    "liquidat", "auction", "bid", "fee", "price", "withdraw", "claim", "swap",
                    "order",
                ]
                .iter()
                .any(|needle| text.contains(needle))
            {
                reasons.push(
                    "uses `tx.gasprice` in a critical decision, so a relayer/miner can steer the \
                     branch by paying more gas",
                );
                loc = loc.or_else(|| Some(gas_price[0]));
            }
            let Some(loc) = loc else {
                continue;
            };
            findings.push(
                context
                    .finding(
                        RULE_ID,
                        TITLE,
                        Severity::Medium,
                        format!(
                            "`{}` {}. This is unsafe on Arbitrum/Optimism/Base and creates a \
                             predictable or manipulable path for keepers and validators.",
                            function.display_name,
                            reasons.join("; ")
                        ),
                        RECOMMENDATION,
                        loc,
                    )
                    .with_confidence(Confidence::Medium),
            );
        }
        findings
    }
}

fn collect_l2_sources(
    expression: &Expression,
    block_number: &mut Vec<Loc>,
    gas_price: &mut Vec<Loc>,
) {
    if let Expression::MemberAccess(loc, base, member) = expression {
        if matches!(base.as_ref(), Expression::Variable(identifier) if identifier.name == "block")
            && member.name == "number"
        {
            block_number.push(*loc);
        }
        if matches!(base.as_ref(), Expression::Variable(identifier) if identifier.name == "tx")
            && member.name == "gasprice"
        {
            gas_price.push(*loc);
        }
    }
    for_each_expr_child(expression, &mut |child| {
        collect_l2_sources(child, block_number, gas_price)
    });
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::L2TimingDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;

    fn context(name: &str, source: &str) -> AnalysisContext {
        let (unit, comments) = solang_parser::parse(source, 0).expect("test source must parse");
        AnalysisContext::new(PathBuf::from(name), source.to_owned(), unit, comments)
    }

    #[test]
    fn flags_l2_block_number_window_and_gas_price_liquidation() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract OptimismMarket {
                mapping(address => uint256) public debt;
                uint256 public startBlock;
                function liquidate(address user) external {
                    require(block.number >= startBlock + 100, "window");
                    require(tx.gasprice < 100 gwei, "gas");
                    debt[user] = 0;
                }
            }
        "#;
        let findings = L2TimingDetector.check(&context("OptimismMarket.sol", source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule_id, "SOL-149");
        assert!(findings[0].description.contains("block.number"));
        assert!(findings[0].description.contains("tx.gasprice"));
    }

    #[test]
    fn accepts_timestamp_windows_and_non_l2_contracts() {
        let l2_safe = r#"
            pragma solidity ^0.8.20;
            contract BaseMarket {
                uint256 public startTime;
                mapping(address => uint256) public debt;
                function liquidate(address user) external {
                    require(block.timestamp >= startTime + 1 days, "window");
                    debt[user] = 0;
                }
            }
        "#;
        assert!(L2TimingDetector
            .check(&context("BaseMarket.sol", l2_safe))
            .is_empty());

        let mainnet = r#"
            pragma solidity ^0.8.20;
            contract MainnetMarket {
                uint256 public startBlock;
                mapping(address => uint256) public debt;
                function liquidate(address user) external {
                    require(block.number >= startBlock + 100, "window");
                    debt[user] = 0;
                }
            }
        "#;
        assert!(L2TimingDetector
            .check(&context("MainnetMarket.sol", mainnet))
            .is_empty());
    }
}
