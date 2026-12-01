//! SOL-140: fee-on-transfer tokens break amount-based balance assumptions.

use std::collections::HashSet;

use solang_parser::pt::{CodeLocation, Expression, Loc, Statement};

use crate::ast::{for_each_expr_child, for_each_statement, for_each_statement_expression};
use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::AnalysisContext;
use crate::source;

const RULE_ID: &str = "SOL-140";
const RULE_NAME: &str = "fee-on-transfer-balance-assumption";
const TITLE: &str = "Fee-on-transfer balance assumption";
const RECOMMENDATION: &str =
    "Measure the actual received amount with `balanceAfter - balanceBefore` and credit only that \
     delta, or use an immutable/known token without transfer fees. Never credit the requested \
     `amount` after an arbitrary ERC20 transferFrom.";

pub struct FeeOnTransferDetector;

impl Detector for FeeOnTransferDetector {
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
            if function.inherited || !function.is_exposed() || function.is_view_or_pure() {
                continue;
            }
            let Some(body) = function.body() else {
                continue;
            };
            let params = function
                .params
                .iter()
                .filter_map(|parameter| parameter.name.clone())
                .collect::<HashSet<_>>();
            if params.is_empty() || has_balance_delta(body) {
                continue;
            }

            let mut transfers = Vec::<Transfer>::new();
            let mut credits = Vec::<Credit>::new();
            for_each_statement(body, &mut |statement| {
                for_each_statement_expression(statement, &mut |expression| {
                    collect_events(context, expression, &params, &mut transfers, &mut credits);
                });
            });

            for transfer in &transfers {
                let Some(_credit) = credits.iter().find(|credit| {
                    credit.start > transfer.start && credit.amount == transfer.amount
                }) else {
                    continue;
                };
                findings.push(
                    context
                        .finding(
                            RULE_ID,
                            TITLE,
                            Severity::High,
                            format!(
                                "`{}` credits the requested `{}` after `{}` from an arbitrary \
                                 user-supplied token. A fee-on-transfer token delivers less than \
                                 the requested amount, so internal balances/shares become \
                                 overfunded and can be drained.",
                                function.display_name, transfer.amount, transfer.method
                            ),
                            RECOMMENDATION,
                            transfer.loc,
                        )
                        .with_confidence(Confidence::Medium),
                );
                break;
            }
        }

        findings
    }
}

struct Transfer {
    start: usize,
    loc: Loc,
    method: String,
    amount: String,
}

struct Credit {
    start: usize,
    amount: String,
}

fn collect_events(
    context: &AnalysisContext,
    expression: &Expression,
    params: &HashSet<String>,
    transfers: &mut Vec<Transfer>,
    credits: &mut Vec<Credit>,
) {
    match expression {
        Expression::FunctionCall(loc, callee, args) => {
            if let Expression::MemberAccess(_, base, member) = callee.as_ref() {
                let method = member.name.as_str();
                if matches!(method, "transferFrom" | "safeTransferFrom") {
                    if let Some((token, from, amount)) = transfer_parts(base, method, args) {
                        if is_msg_sender(from) && is_arbitrary_token(context, params, token) {
                            if let Some((start, amount)) = expression_text(context, amount) {
                                transfers.push(Transfer {
                                    start,
                                    loc: *loc,
                                    method: method.to_owned(),
                                    amount,
                                });
                            }
                        }
                    }
                }
            }
            if is_mint_call(callee) {
                if let Some(amount) = args.get(1) {
                    if let Some((start, amount)) = expression_text(context, amount) {
                        credits.push(Credit { start, amount });
                    }
                }
            }
        }
        Expression::Assign(_, left, right)
        | Expression::AssignAdd(_, left, right)
        | Expression::AssignSubtract(_, left, right)
        | Expression::AssignMultiply(_, left, right)
        | Expression::AssignDivide(_, left, right)
            if root_name(left).is_some_and(is_balance_name) =>
        {
            if let Some((start, amount)) = expression_text(context, right) {
                credits.push(Credit { start, amount });
            }
        }
        _ => {}
    }

    for_each_expr_child(expression, &mut |child| {
        collect_events(context, child, params, transfers, credits)
    });
}

/// Extracts `(token, from, amount)` from a transfer call.
///
/// Handles both `token.safeTransferFrom(from, to, amount)` and the library form
/// `SafeERC20.safeTransferFrom(token, from, to, amount)`.
fn transfer_parts<'a>(
    base: &'a Expression,
    method: &str,
    args: &'a [Expression],
) -> Option<(&'a Expression, &'a Expression, &'a Expression)> {
    if method == "safeTransferFrom" && args.len() == 4 {
        if !is_safe_erc20(base) {
            return None;
        }
        return Some((args.first()?, args.get(1)?, args.get(3)?));
    }
    if args.len() >= 3 {
        return Some((base, args.first()?, args.get(2)?));
    }
    None
}

fn is_safe_erc20(expression: &Expression) -> bool {
    root_name(expression).is_some_and(|name| name.to_ascii_lowercase().contains("safeerc20"))
}

fn is_mint_call(callee: &Expression) -> bool {
    match callee {
        Expression::Variable(identifier) => matches!(identifier.name.as_str(), "_mint" | "mint"),
        Expression::MemberAccess(_, _, member) => {
            matches!(member.name.as_str(), "_mint" | "mint")
        }
        _ => false,
    }
}

fn is_arbitrary_token(
    context: &AnalysisContext,
    params: &HashSet<String>,
    token: &Expression,
) -> bool {
    let Some(name) = root_name(unwrap_cast(token)) else {
        return false;
    };
    if params.contains(name) {
        return true;
    }
    context
        .state_variables
        .iter()
        .find(|variable| variable.name == name)
        .map(|variable| !variable.is_constant && !variable.is_immutable)
        .unwrap_or(false)
}

fn is_msg_sender(expression: &Expression) -> bool {
    match unwrap_cast(expression) {
        Expression::MemberAccess(_, base, member) => {
            member.name == "sender"
                && matches!(base.as_ref(), Expression::Variable(identifier) if identifier.name == "msg")
        }
        _ => false,
    }
}

fn unwrap_cast(expression: &Expression) -> &Expression {
    match expression {
        Expression::Parenthesis(_, inner) => unwrap_cast(inner),
        Expression::FunctionCall(_, callee, args) if args.len() == 1 && is_address_cast(callee) => {
            unwrap_cast(&args[0])
        }
        _ => expression,
    }
}

fn is_address_cast(expression: &Expression) -> bool {
    match expression {
        Expression::Variable(identifier) => {
            matches!(identifier.name.as_str(), "address" | "payable")
        }
        Expression::Type(_, ty) => matches!(
            ty,
            solang_parser::pt::Type::Address
                | solang_parser::pt::Type::AddressPayable
                | solang_parser::pt::Type::Payable
        ),
        Expression::Parenthesis(_, inner) => is_address_cast(inner),
        _ => false,
    }
}

fn root_name(expression: &Expression) -> Option<&str> {
    match expression {
        Expression::Variable(identifier) => Some(identifier.name.as_str()),
        Expression::Parenthesis(_, inner) => root_name(inner),
        Expression::ArraySubscript(_, base, _) | Expression::ArraySlice(_, base, _, _) => {
            root_name(base)
        }
        Expression::MemberAccess(_, base, _) => root_name(base),
        Expression::FunctionCall(_, callee, args) if args.len() == 1 && is_address_cast(callee) => {
            root_name(&args[0])
        }
        _ => None,
    }
}

fn is_balance_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "balances" | "shares" | "balance" | "deposits" | "credit" | "credits"
    )
}

fn expression_text(context: &AnalysisContext, expression: &Expression) -> Option<(usize, String)> {
    let (start, end) = source::loc_span(expression.loc())?;
    let text = context.source.get(start..end)?.trim().to_owned();
    (!text.is_empty()).then_some((start, text))
}

/// True when the function measures the actual balance delta around the transfer.
fn has_balance_delta(body: &Statement) -> bool {
    let mut balance_reads = 0;
    let mut subtracts_balance = false;
    for_each_statement(body, &mut |statement| {
        for_each_statement_expression(statement, &mut |expression| {
            count_balance_reads(expression, &mut balance_reads);
            if let Expression::Subtract(_, left, right) = expression {
                if contains_balance_read(left) || contains_balance_read(right) {
                    subtracts_balance = true;
                }
            }
        });
    });
    balance_reads >= 2 && subtracts_balance
}

fn count_balance_reads(expression: &Expression, count: &mut usize) {
    if is_contract_balance_read(expression) {
        *count += 1;
    }
    for_each_expr_child(expression, &mut |child| count_balance_reads(child, count));
}

fn contains_balance_read(expression: &Expression) -> bool {
    if is_contract_balance_read(expression) {
        return true;
    }
    let mut found = false;
    for_each_expr_child(expression, &mut |child| {
        if contains_balance_read(child) {
            found = true;
        }
    });
    found
}

fn is_contract_balance_read(expression: &Expression) -> bool {
    let Expression::FunctionCall(_, callee, args) = expression else {
        return false;
    };
    args.len() == 1
        && matches!(
            callee.as_ref(),
            Expression::MemberAccess(_, _, member) if member.name == "balanceOf"
        )
        && is_address_this(&args[0])
}

fn is_address_this(expression: &Expression) -> bool {
    match expression {
        Expression::FunctionCall(_, callee, args) if args.len() == 1 => {
            let address_cast = matches!(
                callee.as_ref(),
                Expression::Type(_, solang_parser::pt::Type::Address)
                    | Expression::Type(_, solang_parser::pt::Type::AddressPayable)
            ) || matches!(
                callee.as_ref(),
                Expression::Variable(identifier) if identifier.name == "address"
            );
            address_cast
                && matches!(&args[0], Expression::Variable(identifier) if identifier.name == "this")
        }
        Expression::Parenthesis(_, inner) => is_address_this(inner),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::FeeOnTransferDetector;
    use crate::detector::{Confidence, Detector};
    use crate::sema::AnalysisContext;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = solang_parser::parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("vault.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_requested_amount_credited_after_transfer_from() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function transferFrom(address from, address to, uint256 amount) external returns (bool);
            }
            contract Vault {
                mapping(address => uint256) public balances;
                function deposit(IERC20 token, uint256 amount) external {
                    token.transferFrom(msg.sender, address(this), amount);
                    balances[msg.sender] += amount;
                }
            }
        "#;
        let findings = FeeOnTransferDetector.check(&context(source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule_id, "SOL-140");
        assert_eq!(findings[0].confidence, Confidence::Medium);
    }

    #[test]
    fn flags_mint_of_requested_amount() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function safeTransferFrom(address from, address to, uint256 amount) external;
            }
            contract Vault {
                function deposit(IERC20 token, uint256 amount) external {
                    token.safeTransferFrom(msg.sender, address(this), amount);
                    _mint(msg.sender, amount);
                }
                function _mint(address, uint256) internal {}
            }
        "#;
        let findings = FeeOnTransferDetector.check(&context(source));
        assert_eq!(findings.len(), 1, "{findings:?}");
    }

    #[test]
    fn accepts_measured_balance_delta() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function transferFrom(address from, address to, uint256 amount) external returns (bool);
                function balanceOf(address owner) external view returns (uint256);
            }
            contract Vault {
                mapping(address => uint256) public balances;
                function deposit(IERC20 token, uint256 amount) external {
                    uint256 before = token.balanceOf(address(this));
                    token.transferFrom(msg.sender, address(this), amount);
                    uint256 received = token.balanceOf(address(this)) - before;
                    balances[msg.sender] += received;
                }
            }
        "#;
        assert!(FeeOnTransferDetector.check(&context(source)).is_empty());
    }

    #[test]
    fn accepts_immutable_known_token() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function transferFrom(address from, address to, uint256 amount) external returns (bool);
            }
            contract Vault {
                IERC20 public immutable token;
                mapping(address => uint256) public balances;
                function deposit(uint256 amount) external {
                    token.transferFrom(msg.sender, address(this), amount);
                    balances[msg.sender] += amount;
                }
            }
        "#;
        assert!(FeeOnTransferDetector.check(&context(source)).is_empty());
    }
}
