//! SOL-123: predictable on-chain randomness.
//!
//! Flags block-derived values used inside `keccak256(...)` or a modulo operation.
//! These values are observable/biased by miners/validators and are not a secure
//! source of randomness.

use solang_parser::pt::Expression;

use crate::ast::{for_each_expr_child, for_each_statement, for_each_statement_expression};
use crate::detector::{Detector, Finding, Severity};
use crate::sema::AnalysisContext;
use crate::source;

const RULE_ID: &str = "SOL-123";
const RULE_NAME: &str = "weak-randomness";
const TITLE: &str = "Weak on-chain randomness";
const RECOMMENDATION: &str =
    "Use a verifiable randomness source such as Chainlink VRF, or a commit-reveal scheme. \
     Never derive lottery, mint, or liquidation outcomes from block fields, timestamps, \
     `blockhash`, or `block.prevrandao`.";

pub struct WeakRandomnessDetector;

impl Detector for WeakRandomnessDetector {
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
        let mut seen = std::collections::BTreeSet::new();

        for function in &context.functions {
            if function.inherited {
                continue;
            }
            let Some(body) = function.body() else {
                continue;
            };

            for_each_statement(body, &mut |statement| {
                for_each_statement_expression(statement, &mut |expression| {
                    visit(
                        context,
                        function.display_name.as_str(),
                        expression,
                        false,
                        &mut findings,
                        &mut seen,
                    );
                });
            });
        }

        findings
    }
}

fn visit(
    context: &AnalysisContext,
    function: &str,
    expression: &Expression,
    inside_keccak: bool,
    findings: &mut Vec<Finding>,
    seen: &mut std::collections::BTreeSet<usize>,
) {
    match expression {
        Expression::FunctionCall(loc, callee, args)
            if matches!(callee.as_ref(), Expression::Variable(id) if id.name == "keccak256")
                && args.iter().any(contains_weak_source) =>
        {
            add(context, function, "keccak256", *loc, findings, seen);
            for arg in args {
                visit(context, function, arg, true, findings, seen);
            }
            return;
        }
        Expression::Modulo(loc, left, right)
            if !inside_keccak
                && !contains_keccak_with_weak_source(expression)
                && (contains_weak_source(left) || contains_weak_source(right)) =>
        {
            add(
                context,
                function,
                "the modulo operator",
                *loc,
                findings,
                seen,
            );
        }
        _ => {}
    }

    for_each_expr_child(expression, &mut |child| {
        visit(context, function, child, inside_keccak, findings, seen)
    });
}

fn add(
    context: &AnalysisContext,
    function: &str,
    operator: &str,
    loc: solang_parser::pt::Loc,
    findings: &mut Vec<Finding>,
    seen: &mut std::collections::BTreeSet<usize>,
) {
    let Some((offset, _)) = source::loc_span(loc) else {
        return;
    };
    if !seen.insert(offset) {
        return;
    }

    let description = format!(
        "`{function}` derives randomness with {operator} from block data. Validators can \
         observe and bias the result, and users can simulate it before submitting a \
         transaction, making the outcome predictable."
    );
    findings.push(context.finding(
        RULE_ID,
        TITLE,
        Severity::Medium,
        description,
        RECOMMENDATION,
        loc,
    ));
}

fn contains_weak_source(expression: &Expression) -> bool {
    match expression {
        Expression::MemberAccess(_, base, member)
            if matches!(
                member.name.as_str(),
                "timestamp" | "prevrandao" | "difficulty"
            ) =>
        {
            matches!(base.as_ref(), Expression::Variable(id) if id.name == "block")
        }
        Expression::Variable(identifier) if identifier.name == "now" => true,
        Expression::FunctionCall(_, callee, _)
            if matches!(
                callee.as_ref(),
                Expression::Variable(id) if id.name == "blockhash"
            ) =>
        {
            true
        }
        _ => {
            let mut found = false;
            for_each_expr_child(expression, &mut |child| {
                if contains_weak_source(child) {
                    found = true;
                }
            });
            found
        }
    }
}

fn contains_keccak_with_weak_source(expression: &Expression) -> bool {
    if let Expression::FunctionCall(_, callee, args) = expression {
        if matches!(callee.as_ref(), Expression::Variable(id) if id.name == "keccak256")
            && args.iter().any(contains_weak_source)
        {
            return true;
        }
    }

    let mut found = false;
    for_each_expr_child(expression, &mut |child| {
        if contains_keccak_with_weak_source(child) {
            found = true;
        }
    });
    found
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::WeakRandomnessDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("random.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_keccak_and_modulo_block_sources() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Lottery {
                function draw(bytes32 salt) external view returns (uint256) {
                    return uint256(keccak256(abi.encodePacked(block.timestamp, msg.sender, salt))) % 100;
                }

                function pick() external view returns (uint256) {
                    return block.prevrandao % 10;
                }

                function hash() external view returns (bytes32) {
                    return keccak256(abi.encodePacked(blockhash(block.number - 1)));
                }
            }
        "#;

        let findings = WeakRandomnessDetector.check(&context(source));
        assert!(findings.len() >= 3);
        assert!(findings.iter().all(|finding| finding.rule_id == "SOL-123"));
        assert!(findings
            .iter()
            .all(|finding| finding.severity == crate::detector::Severity::Medium));
    }

    #[test]
    fn ignores_block_data_outside_randomness_contexts() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Timing {
                function deadline() external view returns (uint256) {
                    return block.timestamp + 1 days;
                }

                function hashAmount(uint256 amount) external pure returns (bytes32) {
                    return keccak256(abi.encodePacked(amount));
                }
            }
        "#;

        assert!(WeakRandomnessDetector.check(&context(source)).is_empty());
    }
}
