//! SOL-147: L2 Chainlink consumers that omit the sequencer uptime feed.

use solang_parser::pt::{Expression, Loc};

use crate::ast::{for_each_expr_child, for_each_statement, for_each_statement_expression};
use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::AnalysisContext;

use super::l2_utils::is_l2_context;
use super::token_utils::function_text;

const RULE_ID: &str = "SOL-147";
const RULE_NAME: &str = "l2-oracle-sequencer-uptime";
const TITLE: &str = "Chainlink L2 oracle without sequencer uptime check";
const RECOMMENDATION: &str =
    "On Arbitrum/Optimism/Base, read the Chainlink `sequencerUptimeFeed`, require the sequencer \
     to be up, and apply a grace period after it recovers before accepting `latestRoundData()` \
     prices.";

pub struct L2SequencerOracleDetector;

impl Detector for L2SequencerOracleDetector {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn name(&self) -> &'static str {
        RULE_NAME
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn check(&self, context: &AnalysisContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        if !is_l2_context(context) {
            return findings;
        }
        let source = context.source.to_ascii_lowercase();
        if source.contains("sequenceruptimefeed")
            || source.contains("sequencer_uptime_feed")
            || source.contains("sequencer uptime")
        {
            return findings;
        }

        for function in &context.functions {
            if function.inherited {
                continue;
            }
            let Some(body) = function.body() else {
                continue;
            };
            let calls = latest_round_calls(body);
            if calls.is_empty() {
                continue;
            }
            let text = function_text(context, function).to_ascii_lowercase();
            // SOL-128 owns the answer/staleness checks. Only add the L2-specific
            // finding when the consumer already validates the price round.
            if !text.contains("updatedat") || !text.contains("answer") {
                continue;
            }
            findings.push(
                context
                    .finding(
                        RULE_ID,
                        TITLE,
                        Severity::High,
                        format!(
                            "`{}` reads `latestRoundData()` on an L2 but does not consult the \
                             Chainlink sequencer uptime feed. During an Arbitrum/Optimism/Base \
                             sequencer outage the feed can return a stale price that passes the \
                             normal round checks.",
                            function.display_name
                        ),
                        RECOMMENDATION,
                        calls[0],
                    )
                    .with_confidence(Confidence::High),
            );
        }
        findings
    }
}

fn latest_round_calls(body: &solang_parser::pt::Statement) -> Vec<Loc> {
    let mut calls = Vec::new();
    for_each_statement(body, &mut |statement| {
        for_each_statement_expression(statement, &mut |expression| {
            collect_latest_calls(expression, &mut calls)
        });
    });
    calls
}

fn collect_latest_calls(expression: &Expression, calls: &mut Vec<Loc>) {
    if let Expression::FunctionCall(loc, callee, _) = expression {
        if matches!(
            callee.as_ref(),
            Expression::MemberAccess(_, _, member) if member.name == "latestRoundData"
        ) {
            calls.push(*loc);
        }
    }
    for_each_expr_child(expression, &mut |child| collect_latest_calls(child, calls));
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::L2SequencerOracleDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;

    fn context(name: &str, source: &str) -> AnalysisContext {
        let (unit, comments) = solang_parser::parse(source, 0).expect("test source must parse");
        AnalysisContext::new(PathBuf::from(name), source.to_owned(), unit, comments)
    }

    #[test]
    fn flags_l2_consumer_without_sequencer_feed() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IFeed {
                function latestRoundData() external view returns (
                    uint80 roundId, int256 answer, uint256 startedAt,
                    uint256 updatedAt, uint80 answeredInRound
                );
            }
            contract ArbitrumOracle {
                IFeed public feed;
                function price() external view returns (int256) {
                    (uint80 roundId, int256 answer,, uint256 updatedAt, uint80 answeredInRound) =
                        feed.latestRoundData();
                    require(answer > 0, "price");
                    require(updatedAt >= block.timestamp - 1 hours, "stale");
                    require(answeredInRound >= roundId, "round");
                    return answer;
                }
            }
        "#;
        let findings = L2SequencerOracleDetector.check(&context("ArbitrumOracle.sol", source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule_id, "SOL-147");
    }

    #[test]
    fn accepts_sequencer_feed_and_non_l2_consumer() {
        let safe = r#"
            pragma solidity ^0.8.20;
            interface IFeed {
                function latestRoundData() external view returns (
                    uint80 roundId, int256 answer, uint256 startedAt,
                    uint256 updatedAt, uint80 answeredInRound
                );
            }
            contract BaseOracle {
                IFeed public feed;
                IFeed public sequencerUptimeFeed;
                function price() external view returns (int256) {
                    (uint80 roundId, int256 answer,, uint256 updatedAt, uint80 answeredInRound) =
                        feed.latestRoundData();
                    require(answer > 0, "price");
                    require(updatedAt >= block.timestamp - 1 hours, "stale");
                    require(answeredInRound >= roundId, "round");
                    (, int256 up,,,) = sequencerUptimeFeed.latestRoundData();
                    require(up == 0, "sequencer down");
                    return answer;
                }
            }
        "#;
        assert!(L2SequencerOracleDetector
            .check(&context("BaseOracle.sol", safe))
            .is_empty());

        let mainnet = safe.replace("sequencerUptimeFeed", "unusedFeed");
        assert!(L2SequencerOracleDetector
            .check(&context("MainnetOracle.sol", &mainnet))
            .is_empty());
    }
}
