//! SOL-124: donation attack via exact balance equality.
//!
//! Strict `==` comparisons against the contract's ETH balance or token balance
//! can be broken by forced ETH (`selfdestruct`) or direct token donations. When
//! the comparison gates a critical path, the contract can be permanently
//! blocked for an acceptable cost.

use std::collections::{BTreeSet, HashSet};

use solang_parser::pt::{CodeLocation, Expression, Identifier, Statement, Type};

use crate::ast::for_each_statement;
use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::AnalysisContext;
use crate::source;

const RULE_ID: &str = "SOL-124";
const RULE_NAME: &str = "donation-attack-balance";
const TITLE: &str = "Donation attack on exact balance check";
const RECOMMENDATION: &str =
    "Do not gate logic on an exact ETH/token balance. Track internal accounting separately, use \
     `>=`/`<=` where appropriate, and never assume `address(this).balance` or \
     `balanceOf(address(this))` can only change through your own code.";

pub struct DonationAttackDetector;

impl Detector for DonationAttackDetector {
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
            let Some(body) = function.body() else {
                continue;
            };
            let snapshots = balance_snapshots(body);

            for_each_statement(body, &mut |statement| match statement {
                Statement::If(_, condition, then_branch, else_branch) => {
                    let critical = branch_aborts(then_branch)
                        || else_branch.as_deref().is_some_and(branch_aborts);
                    find_balance_equalities(
                        context,
                        function.display_name.as_str(),
                        condition,
                        &snapshots,
                        critical,
                        &mut findings,
                        &mut seen,
                    );
                }
                Statement::Expression(_, expression) => {
                    if let Some(condition) = require_or_assert_condition(expression) {
                        find_balance_equalities(
                            context,
                            function.display_name.as_str(),
                            condition,
                            &snapshots,
                            true,
                            &mut findings,
                            &mut seen,
                        );
                    }
                }
                _ => {}
            });
        }

        findings
    }
}

fn balance_snapshots(body: &Statement) -> HashSet<String> {
    let mut snapshots = HashSet::new();
    for_each_statement(body, &mut |statement| match statement {
        Statement::VariableDefinition(_, declaration, Some(initializer))
            if is_balance_expression(initializer) =>
        {
            if let Some(name) = &declaration.name {
                snapshots.insert(name.name.clone());
            }
        }
        Statement::Expression(_, Expression::Assign(_, left, right))
            if is_balance_expression(right) =>
        {
            if let Expression::Variable(identifier) = left.as_ref() {
                snapshots.insert(identifier.name.clone());
            }
        }
        _ => {}
    });
    snapshots
}

fn branch_aborts(statement: &Statement) -> bool {
    match statement {
        Statement::Block { statements, .. } => statements.iter().any(branch_aborts),
        Statement::If(_, _, then_branch, else_branch) => {
            branch_aborts(then_branch) || else_branch.as_deref().is_some_and(branch_aborts)
        }
        Statement::Return(..) | Statement::Revert(..) | Statement::RevertNamedArgs(..) => true,
        _ => false,
    }
}

fn find_balance_equalities(
    context: &AnalysisContext,
    function: &str,
    expression: &Expression,
    snapshots: &HashSet<String>,
    critical: bool,
    findings: &mut Vec<Finding>,
    seen: &mut BTreeSet<usize>,
) {
    match expression {
        Expression::Equal(_, left, right) => {
            for (balance, other) in [
                (left.as_ref(), right.as_ref()),
                (right.as_ref(), left.as_ref()),
            ] {
                if is_balance_expression(balance) && !is_balance_snapshot(other, snapshots) {
                    add(context, function, balance, critical, findings, seen);
                }
            }
        }
        Expression::Parenthesis(_, inner) | Expression::Not(_, inner) => find_balance_equalities(
            context, function, inner, snapshots, critical, findings, seen,
        ),
        Expression::And(_, left, right) | Expression::Or(_, left, right) => {
            find_balance_equalities(context, function, left, snapshots, critical, findings, seen);
            find_balance_equalities(
                context, function, right, snapshots, critical, findings, seen,
            );
        }
        _ => {}
    }
}

fn is_balance_snapshot(expression: &Expression, snapshots: &HashSet<String>) -> bool {
    match expression {
        Expression::Variable(identifier) => snapshots.contains(&identifier.name),
        Expression::Parenthesis(_, inner) => is_balance_snapshot(inner, snapshots),
        _ => false,
    }
}

fn add(
    context: &AnalysisContext,
    function: &str,
    balance: &Expression,
    critical: bool,
    findings: &mut Vec<Finding>,
    seen: &mut BTreeSet<usize>,
) {
    let Some((offset, _)) = source::loc_span(balance.loc()) else {
        return;
    };
    if !seen.insert(offset) {
        return;
    }

    let description = format!(
        "`{function}` requires an exact balance equality. `address(this).balance` can be \
         forced up with `selfdestruct`, and ERC20 balances can be donated directly. Once the \
         balance differs, this equality can never be satisfied and the guarded path is \
         permanently blocked."
    );
    let confidence = if critical {
        Confidence::High
    } else {
        Confidence::Low
    };
    findings.push(
        context
            .finding(
                RULE_ID,
                TITLE,
                Severity::High,
                description,
                RECOMMENDATION,
                balance.loc(),
            )
            .with_confidence(confidence),
    );
}

fn require_or_assert_condition(expression: &Expression) -> Option<&Expression> {
    match expression {
        Expression::Parenthesis(_, inner) => require_or_assert_condition(inner),
        Expression::FunctionCall(_, callee, args) => match callee.as_ref() {
            Expression::Variable(identifier)
                if matches!(identifier.name.as_str(), "require" | "assert") =>
            {
                args.first()
            }
            _ => None,
        },
        _ => None,
    }
}

fn is_balance_expression(expression: &Expression) -> bool {
    match expression {
        Expression::MemberAccess(_, base, member) if member.name == "balance" => {
            is_address_this(base)
        }
        Expression::FunctionCall(_, callee, args)
            if args.len() == 1
                && is_address_this(&args[0])
                && called_member(callee).is_some_and(|member| member.name == "balanceOf") =>
        {
            true
        }
        Expression::Parenthesis(_, inner) => is_balance_expression(inner),
        _ => false,
    }
}

fn is_address_this(expression: &Expression) -> bool {
    match expression {
        Expression::FunctionCall(_, callee, args) if args.len() == 1 => {
            let address_cast = match callee.as_ref() {
                Expression::Variable(identifier) => {
                    matches!(identifier.name.as_str(), "address" | "payable")
                }
                Expression::Type(_, ty) => {
                    matches!(ty, Type::Address | Type::AddressPayable | Type::Payable)
                }
                _ => false,
            };
            address_cast
                && matches!(
                    &args[0],
                    Expression::Variable(identifier) if identifier.name == "this"
                )
        }
        Expression::Parenthesis(_, inner) => is_address_this(inner),
        _ => false,
    }
}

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

    use super::DonationAttackDetector;
    use crate::detector::{Confidence, Detector};
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("donation.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_exact_balance_equalities_in_guards() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function balanceOf(address account) external view returns (uint256);
            }
            contract Vault {
                function eth() external view {
                    require(address(this).balance == 1 ether, "empty");
                    if (address(this).balance == 2 ether) {
                        revert();
                    }
                }

                function token(IERC20 asset) external view {
                    assert(asset.balanceOf(address(this)) == 1000);
                }
            }
        "#;

        let findings = DonationAttackDetector.check(&context(source));
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|finding| finding.rule_id == "SOL-124"));
        assert!(findings
            .iter()
            .all(|finding| finding.severity == crate::detector::Severity::High));
    }

    #[test]
    fn ignores_inequalities_and_non_guard_comparisons() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function balanceOf(address account) external view returns (uint256);
            }
            contract Vault {
                function safe(IERC20 token, address owner) external view {
                    require(token.balanceOf(owner) >= 1000);
                    require(address(this).balance != 0);
                    require(token.balanceOf(address(this)) > 0);
                }

                function notAGuard(IERC20 token) external view returns (bool) {
                    return token.balanceOf(address(this)) == 1;
                }
            }
        "#;

        assert!(DonationAttackDetector.check(&context(source)).is_empty());
    }

    #[test]
    fn ignores_balance_snapshots_and_lowers_non_aborting_if() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Vault {
                function snapshot(address payable to) external {
                    uint256 selfBalanceBefore = address(this).balance;
                    (bool success, ) = to.call{value: 1}("");
                    if (!success && address(this).balance == selfBalanceBefore) {
                        to.transfer(0);
                    }
                }

                function benign() external view {
                    if (address(this).balance == 1 ether) {
                        // informational branch, no revert/return
                    }
                }
            }
        "#;

        let findings = DonationAttackDetector.check(&context(source));
        assert_eq!(findings.len(), 1, "findings: {findings:?}");
        assert!(findings[0].description.contains("benign"));
        assert_eq!(findings[0].confidence, Confidence::Low);
    }
}
