//! SOL-125: unsafe `ecrecover` usage and signature replay risk.

use solang_parser::pt::{Expression, Loc, Statement, Type};

use crate::ast::{for_each_expr_child, for_each_statement, for_each_statement_expression};
use crate::detector::{Detector, Finding, Severity};
use crate::sema::AnalysisContext;

const RULE_ID: &str = "SOL-125";
const RULE_NAME: &str = "unsafe-ecrecover-or-replay";
const TITLE: &str = "Unsafe ecrecover / signature replay";
const RECOMMENDATION: &str =
    "Reject `address(0)` signers (`require(signer != address(0))`), bind signatures to \
     `block.chainid`, the verifying contract and a unique nonce, and mark used nonces before \
     processing the signed action.";

pub struct UnsafeEcrecoverDetector;

impl Detector for UnsafeEcrecoverDetector {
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

            let mut calls = Vec::new();
            let mut assigned = Vec::new();
            for_each_statement(body, &mut |statement| {
                match statement {
                    Statement::VariableDefinition(_, declaration, Some(initializer)) => {
                        if is_ecrecover(initializer) {
                            if let Some(name) = &declaration.name {
                                assigned.push(name.name.clone());
                            }
                        }
                    }
                    Statement::Expression(_, Expression::Assign(_, left, right))
                        if is_ecrecover(right) =>
                    {
                        if let Expression::Variable(identifier) = left.as_ref() {
                            assigned.push(identifier.name.clone());
                        }
                    }
                    _ => {}
                }
                for_each_statement_expression(statement, &mut |expression| {
                    collect_ecrecover(expression, &mut calls);
                });
            });
            if calls.is_empty() {
                continue;
            }

            let has_zero_check = has_zero_signer_check(body, &assigned);
            let has_chain_id = expression_contains_chain_id(body);
            let has_nonce = uses_nonce(function, body);
            let replay_risk = function.is_exposed() && !has_chain_id && !has_nonce;

            for loc in calls {
                let mut reasons = Vec::new();
                if !has_zero_check {
                    reasons.push(
                        "the recovered address is never checked against `address(0)`, so an \
                         invalid signature can return the zero address",
                    );
                }
                if replay_risk {
                    reasons.push(
                        "the exposed function does not bind the signature to `block.chainid` or \
                         consume a mutable nonce, allowing replay on the same chain or another \
                         deployment",
                    );
                }
                if reasons.is_empty() {
                    continue;
                }

                let description = format!(
                    "`{}` calls `ecrecover` without complete validation: {}.",
                    function.display_name,
                    reasons.join("; ")
                );
                findings.push(context.finding(
                    RULE_ID,
                    TITLE,
                    Severity::High,
                    description,
                    RECOMMENDATION,
                    loc,
                ));
            }
        }

        findings
    }
}

fn collect_ecrecover(expression: &Expression, calls: &mut Vec<Loc>) {
    if let Expression::FunctionCall(loc, callee, _) = expression {
        if matches!(callee.as_ref(), Expression::Variable(id) if id.name == "ecrecover") {
            calls.push(*loc);
        }
    }
    for_each_expr_child(expression, &mut |child| collect_ecrecover(child, calls));
}

fn is_ecrecover(expression: &Expression) -> bool {
    match expression {
        Expression::FunctionCall(_, callee, _) => {
            matches!(callee.as_ref(), Expression::Variable(id) if id.name == "ecrecover")
        }
        Expression::Parenthesis(_, inner) => is_ecrecover(inner),
        _ => false,
    }
}

fn has_zero_signer_check(statement: &Statement, assigned: &[String]) -> bool {
    let mut found = false;
    for_each_statement(statement, &mut |statement| {
        for_each_statement_expression(statement, &mut |expression| {
            if zero_check(expression, assigned) {
                found = true;
            }
        });
    });
    found
}

fn zero_check(expression: &Expression, assigned: &[String]) -> bool {
    match expression {
        Expression::Equal(_, left, right) | Expression::NotEqual(_, left, right) => {
            (is_zero_address(left) && is_signer(right, assigned))
                || (is_zero_address(right) && is_signer(left, assigned))
        }
        Expression::Parenthesis(_, inner) => zero_check(inner, assigned),
        Expression::And(_, left, right) | Expression::Or(_, left, right) => {
            zero_check(left, assigned) || zero_check(right, assigned)
        }
        Expression::Not(_, inner) => zero_check(inner, assigned),
        _ => {
            let mut found = false;
            for_each_expr_child(expression, &mut |child| {
                if zero_check(child, assigned) {
                    found = true;
                }
            });
            found
        }
    }
}

fn is_signer(expression: &Expression, assigned: &[String]) -> bool {
    match expression {
        Expression::FunctionCall(_, callee, _) => {
            matches!(callee.as_ref(), Expression::Variable(id) if id.name == "ecrecover")
        }
        Expression::Variable(identifier) => assigned.contains(&identifier.name),
        Expression::Parenthesis(_, inner) => is_signer(inner, assigned),
        _ => false,
    }
}

fn is_zero_address(expression: &Expression) -> bool {
    match expression {
        Expression::NumberLiteral(_, value, _, _) => value == "0",
        Expression::AddressLiteral(_, value) => {
            value.eq_ignore_ascii_case("0x0000000000000000000000000000000000000000")
        }
        Expression::FunctionCall(_, callee, args) if args.len() == 1 => {
            is_address_cast(callee) && is_zero_address(&args[0])
        }
        Expression::Parenthesis(_, inner) => is_zero_address(inner),
        _ => false,
    }
}

fn is_address_cast(expression: &Expression) -> bool {
    match expression {
        Expression::Variable(identifier) => {
            matches!(identifier.name.as_str(), "address" | "payable")
        }
        Expression::Type(_, ty) => {
            matches!(ty, Type::Address | Type::AddressPayable | Type::Payable)
        }
        Expression::Parenthesis(_, inner) => is_address_cast(inner),
        _ => false,
    }
}

fn expression_contains_chain_id(statement: &Statement) -> bool {
    let mut found = false;
    for_each_statement(statement, &mut |statement| {
        for_each_statement_expression(statement, &mut |expression| {
            walk(expression, &mut |node| {
                if matches!(
                    node,
                    Expression::MemberAccess(_, base, member)
                        if member.name == "chainid"
                            && matches!(base.as_ref(), Expression::Variable(id) if id.name == "block")
                ) {
                    found = true;
                }
            });
        });
    });
    found
}

fn uses_nonce(function: &crate::sema::FunctionInfo, _statement: &Statement) -> bool {
    function
        .writes_state
        .iter()
        .chain(function.transitive_writes.iter())
        .any(|name| name.to_ascii_lowercase().contains("nonce"))
        || function
            .internal_calls
            .iter()
            .any(|call| call.name.to_ascii_lowercase().contains("nonce"))
}

fn walk(expression: &Expression, visit: &mut impl FnMut(&Expression)) {
    visit(expression);
    for_each_expr_child(expression, &mut |child| walk(child, visit));
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::UnsafeEcrecoverDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("test source must parse");
        AnalysisContext::new(PathBuf::from("sig.sol"), source.to_owned(), unit, comments)
    }

    #[test]
    fn flags_missing_zero_check_and_replay() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Signatures {
                mapping(address => uint256) public nonces;

                function claim(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external {
                    address signer = ecrecover(hash, v, r, s);
                    require(signer == msg.sender, "bad signer");
                }

                function safe(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external {
                    address signer = ecrecover(hash, v, r, s);
                    require(signer != address(0), "zero");
                    nonces[signer] += 1;
                }

                function chainBound(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external view {
                    address signer = ecrecover(hash, v, r, s);
                    require(signer != address(0), "zero");
                    require(block.chainid == 1, "chain");
                }
            }
        "#;

        let findings = UnsafeEcrecoverDetector.check(&context(source));
        assert!(findings
            .iter()
            .any(|finding| finding.title.contains("ecrecover")));
        assert!(findings.iter().all(|finding| finding.rule_id == "SOL-125"));
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn flags_zero_check_missing_even_when_nonce_used() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Signatures {
                mapping(address => uint256) public nonces;
                function claim(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external {
                    address signer = ecrecover(hash, v, r, s);
                    nonces[signer] += 1;
                }
            }
        "#;
        assert_eq!(UnsafeEcrecoverDetector.check(&context(source)).len(), 1);
    }

    #[test]
    fn flags_replay_when_zero_check_exists_but_no_chain_or_nonce() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Signatures {
                address owner;
                function claim(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external view {
                    address signer = ecrecover(hash, v, r, s);
                    require(signer != address(0), "zero");
                    require(signer == owner, "owner");
                }
            }
        "#;
        assert_eq!(UnsafeEcrecoverDetector.check(&context(source)).len(), 1);
    }
}
