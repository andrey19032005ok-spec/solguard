//! Detects low-level calls whose success flag is silently discarded.
//!
//! Solidity's `call`, `delegatecall`, `staticcall`, `callcode`, and `send` do
//! not revert on failure; they return a boolean. When such a call is used as a
//! bare expression statement, the return value is thrown away and execution
//! continues even if the callee failed.
//!
//! This is a structural AST check over the semantic model's function bodies:
//! only calls that *are* the whole statement are flagged. Assigning the result,
//! wrapping the call in `require`, or using it in a condition is treated as
//! checked.

use solang_parser::pt::{Expression, Identifier, Loc, Statement};

use crate::ast::for_each_statement;
use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::AnalysisContext;
use crate::source;

const RULE_ID: &str = "SOL-104";
const RULE_NAME: &str = "unchecked-low-level-call";
const TITLE: &str = "Unchecked low-level call return value";
const RECOMMENDATION: &str =
    "Capture and validate the success flag, for example: `(bool success, ) = \
     target.call{value: amount}(\"\"); require(success, \"call failed\");`. Prefer a vetted \
     helper such as OpenZeppelin `Address.functionCall`. For `delegatecall`, also verify the \
     target and check the returned data.";

pub struct UncheckedCallDetector;

impl Detector for UncheckedCallDetector {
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

        for function in &context.functions {
            if function.inherited {
                continue;
            }
            let Some(body) = function.body() else {
                continue;
            };

            for_each_statement(body, &mut |statement| {
                let Statement::Expression(_, expression) = statement else {
                    return;
                };
                let Some((method, loc)) = ignored_low_level_call(expression) else {
                    return;
                };

                let description = format!(
                    "The low-level `{method}` inside `{}` returns a success flag, but \
                     the result is discarded. If the call fails (reverts or returns false), \
                     the surrounding transaction continues, so subsequent state changes are \
                     still applied and callers may believe the call succeeded.",
                    function.display_name
                );
                let severity = if method == "staticcall" {
                    Severity::Low
                } else {
                    Severity::High
                };
                let confidence = if method == "staticcall" {
                    Confidence::Low
                } else {
                    Confidence::High
                };

                findings.push(
                    context
                        .finding(RULE_ID, TITLE, severity, description, RECOMMENDATION, loc)
                        .with_confidence(confidence),
                );
            });

            for call in &function.external_calls {
                if !call.yul || !call.result_ignored {
                    continue;
                }
                if call.yul_target_is_precompile {
                    continue;
                }
                if call.method == "staticcall" && yul_result_observed(context, function, call.loc) {
                    continue;
                }
                let description = format!(
                    "The Yul `{}` inside `{}` returns a success flag, but the result is \
                     discarded (bare call or `pop(call(...))`). If the low-level call fails, \
                     execution continues and the assembly block may commit inconsistent state.",
                    call.method, function.display_name
                );
                let severity = if call.method == "staticcall" {
                    Severity::Low
                } else {
                    Severity::High
                };
                let confidence = if call.yul_result_popped {
                    Confidence::Medium
                } else if call.method == "staticcall" {
                    Confidence::Low
                } else {
                    Confidence::High
                };
                findings.push(
                    context
                        .finding(
                            RULE_ID,
                            TITLE,
                            severity,
                            description,
                            RECOMMENDATION,
                            call.loc,
                        )
                        .with_confidence(confidence),
                );
            }
        }

        findings
    }
}

/// Detects a nearby return-data observation after a Yul staticcall. Solady and
/// similar libraries often use `pop(staticcall(...))` and then inspect
/// `returndatasize()`/`returndatacopy()`/the output buffer.
fn yul_result_observed(
    context: &AnalysisContext,
    function: &crate::sema::FunctionInfo,
    call: Loc,
) -> bool {
    let Some((_, call_end)) = source::loc_span(call) else {
        return false;
    };
    let Some((_, function_end)) = source::loc_span(function.loc) else {
        return false;
    };
    let Some(tail) = context.source.get(call_end..function_end) else {
        return false;
    };
    let tail = &tail[..tail.len().min(800)];
    tail.contains("returndatasize") || tail.contains("returndatacopy") || tail.contains("mload(")
}

/// Returns the called member and the call's location when `expression` is a
/// bare low-level call statement.
fn ignored_low_level_call(expression: &Expression) -> Option<(&str, Loc)> {
    let (callee, loc) = match expression {
        Expression::FunctionCall(loc, callee, _)
        | Expression::FunctionCallBlock(loc, callee, _) => (callee.as_ref(), *loc),
        _ => return None,
    };

    let member = called_member(callee)?;
    let method = member.name.as_str();
    if !matches!(
        method,
        "call" | "delegatecall" | "staticcall" | "callcode" | "send"
    ) {
        return None;
    }

    Some((method, loc))
}

/// Resolves the function/member being called, transparently unwrapping call
/// options such as `{ value: 1 }` and redundant parentheses.
fn called_member(expression: &Expression) -> Option<&Identifier> {
    match expression {
        Expression::MemberAccess(_, _, member) => Some(member),
        Expression::FunctionCallBlock(_, inner, _) => called_member(inner),
        Expression::Parenthesis(_, inner) => called_member(inner),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::UncheckedCallDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    #[test]
    fn flags_bare_low_level_calls_only() {
        let source = r#"
            pragma solidity ^0.8.20;

            contract Payouts {
                function drain(address payable to, bytes calldata data) external {
                    to.call{value: 1 ether}("");
                    (bool ok, ) = to.call{value: 1 ether}("");
                    require(ok, "call failed");
                    to.send(1 ether);
                    to.delegatecall(data);
                    to.transfer(1 ether);
                }
            }
        "#;

        let (unit, comments) = parse(source, 0).expect("test source must parse");
        let context =
            AnalysisContext::new(PathBuf::from("test.sol"), source.to_owned(), unit, comments);
        let findings = UncheckedCallDetector.check(&context);

        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|finding| finding.rule_id == "SOL-104"));
        assert!(findings
            .iter()
            .all(|finding| finding.severity == crate::detector::Severity::High));
        assert!(findings
            .iter()
            .all(|finding| finding.line > 0 && finding.column > 0));
    }

    #[test]
    fn handles_yul_precompiles_and_indirect_return_checks() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract YulCalls {
                function precompile() external {
                    assembly { pop(staticcall(gas(), 1, 0x00, 0x00, 0x00, 0x00)) }
                }
                function uncheckedCall(address target) external {
                    assembly { pop(staticcall(gas(), target, 0x00, 0x00, 0x00, 0x00)) }
                }
                function checked(address target) external {
                    assembly {
                        pop(staticcall(gas(), target, 0x00, 0x00, 0x00, 0x00))
                        let size := returndatasize()
                    }
                }
            }
        "#;
        let (unit, comments) = parse(source, 0).expect("test source must parse");
        let context =
            AnalysisContext::new(PathBuf::from("test.sol"), source.to_owned(), unit, comments);
        let findings = UncheckedCallDetector.check(&context);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, crate::detector::Severity::Low);
        assert!(findings[0].description.contains("uncheckedCall"));
    }

    #[test]
    fn explicit_yul_pop_is_medium_but_bare_call_stays_high() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract YulCalls {
                function explicitPop(address target) external {
                    assembly { pop(call(gas(), target, 0, 0, 0, 0, 0)) }
                }
                function bareCall(address target) external {
                    assembly { call(gas(), target, 0, 0, 0, 0, 0) }
                }
            }
        "#;
        let (unit, comments) = parse(source, 0).expect("test source must parse");
        let context =
            AnalysisContext::new(PathBuf::from("test.sol"), source.to_owned(), unit, comments);
        let findings = UncheckedCallDetector.check(&context);
        assert_eq!(findings.len(), 2);
        assert!(findings
            .iter()
            .any(|finding| finding.description.contains("explicitPop")
                && finding.confidence == crate::detector::Confidence::Medium));
        assert!(findings
            .iter()
            .any(|finding| finding.description.contains("bareCall")
                && finding.confidence == crate::detector::Confidence::High));
    }
}
