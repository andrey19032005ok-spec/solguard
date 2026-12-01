//! SOL-120: `msg.value` used inside a loop.
//!
//! In a payable batch function `msg.value` is the total value sent with the
//! transaction, not the value for one iteration. Reusing it inside a loop (or
//! in an internal function called from a loop) commonly lets every recipient be
//! credited the full amount. The semantic layer records both direct loop uses
//! and loop -> internal-call relationships.

use std::collections::BTreeSet;

use crate::detector::{Detector, Finding, Severity};
use crate::sema::AnalysisContext;
use crate::source;

const RULE_ID: &str = "SOL-120";
const RULE_NAME: &str = "msg-value-in-loop";
const TITLE: &str = "msg.value used inside a loop";
const RECOMMENDATION: &str =
    "Do not reuse `msg.value` for every iteration. Pass the per-recipient amount explicitly, \
     validate the total (`require(msg.value == total)`), and prefer pull payments. If a helper \
     is called from a loop, pass the already-computed `amount` as a parameter instead of \
     reading `msg.value` again.";

pub struct MsgValueInLoopDetector;

impl Detector for MsgValueInLoopDetector {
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
        let mut seen = BTreeSet::new();

        for function in &context.functions {
            if function.inherited {
                continue;
            }
            for usage in &function.msg_value_in_loops {
                let key = (start_of(usage.value_loc), start_of(usage.loop_loc));
                if !seen.insert(key) {
                    continue;
                }

                let description = format!(
                    "`msg.value` is read inside a loop in `{}`. `msg.value` is the total value \
                     of the transaction and is constant for every iteration; using it per \
                     recipient typically over-credits the batch.",
                    function.display_name
                );
                let related = context.related(
                    usage.loop_loc,
                    "loop that reuses msg.value on every iteration",
                );
                findings.push(
                    context
                        .finding(
                            RULE_ID,
                            TITLE,
                            Severity::High,
                            description,
                            RECOMMENDATION,
                            usage.value_loc,
                        )
                        .with_related(related),
                );
            }

            for loop_call in &function.loop_internal_calls {
                let Some(target) = loop_call.call.target else {
                    continue;
                };
                let Some(callee) = context.function(target) else {
                    continue;
                };
                if !callee.transitive_msg_value {
                    continue;
                }

                if callee.inherited {
                    let key = (start_of(loop_call.call.loc), start_of(loop_call.loop_loc));
                    if !seen.insert(key) {
                        continue;
                    }
                    let description = format!(
                        "Inherited `{}` reads `msg.value`, and it is called from a loop in \
                         `{}`. The transaction-wide value is therefore observed on every \
                         iteration, allowing a batch call to over-credit recipients.",
                        callee.display_name, function.display_name
                    );
                    let loop_label = context.related(
                        loop_call.loop_loc,
                        format!("loop calling inherited `{}`", loop_call.call.name),
                    );
                    findings.push(
                        context
                            .finding(
                                RULE_ID,
                                TITLE,
                                Severity::High,
                                description,
                                RECOMMENDATION,
                                loop_call.call.loc,
                            )
                            .with_related(loop_label),
                    );
                    continue;
                }

                for value_loc in &callee.transitive_msg_value_sites {
                    let key = (start_of(*value_loc), start_of(loop_call.loop_loc));
                    if !seen.insert(key) {
                        continue;
                    }

                    let description = format!(
                        "`msg.value` is read inside `{}`, which is called from a loop in `{}`. \
                         The same transaction-wide value is therefore observed on every \
                         iteration, allowing a batch call to credit the full amount multiple \
                         times.",
                        callee.display_name, function.display_name
                    );
                    let loop_label = context.related(
                        loop_call.loop_loc,
                        format!("loop calling `{}`", loop_call.call.name),
                    );
                    let call_label = context.related(
                        loop_call.call.loc,
                        format!("internal call to `{}` inside the loop", loop_call.call.name),
                    );
                    findings.push(
                        context
                            .finding(
                                RULE_ID,
                                TITLE,
                                Severity::High,
                                description,
                                RECOMMENDATION,
                                *value_loc,
                            )
                            .with_related(loop_label)
                            .with_related(call_label),
                    );
                }
            }
        }

        findings
    }
}

fn start_of(loc: solang_parser::pt::Loc) -> usize {
    source::loc_span(loc).map(|(start, _)| start).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::MsgValueInLoopDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("msgvalue.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_direct_and_internal_loop_uses() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Batch {
                function direct(address payable[] calldata recipients) external payable {
                    for (uint256 i = 0; i < recipients.length; i++) {
                        recipients[i].transfer(msg.value);
                    }
                }

                function indirect(address payable[] calldata recipients) external payable {
                    for (uint256 i = 0; i < recipients.length; i++) {
                        _pay(recipients[i]);
                    }
                }

                function _pay(address payable recipient) internal {
                    recipient.transfer(msg.value);
                }
            }
        "#;

        let context = context(source);
        let findings = MsgValueInLoopDetector.check(&context);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|finding| finding.rule_id == "SOL-120"));
        assert!(findings
            .iter()
            .all(|finding| !finding.secondary_spans.is_empty()));
    }

    #[test]
    fn ignores_msg_value_outside_loops() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Single {
                function pay(address payable recipient) external payable {
                    recipient.transfer(msg.value);
                }
            }
        "#;

        let context = context(source);
        assert!(MsgValueInLoopDetector.check(&context).is_empty());
    }
}
