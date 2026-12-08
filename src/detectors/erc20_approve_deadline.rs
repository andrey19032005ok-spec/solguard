//! SOL-146: unsafe ERC-20 approve overwrite and same-block swap deadlines.

use solang_parser::pt::{CodeLocation, Expression, Loc, NamedArgument};

use crate::ast::for_each_expr_child;
use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::AnalysisContext;

use super::token_utils::{expression_text, is_arbitrary_token_expression, token_names};

const RULE_ID: &str = "SOL-146";
const RULE_NAME: &str = "erc20-approve-overwrite-or-same-block-deadline";
const TITLE: &str = "Unsafe ERC-20 approve or same-block swap deadline";
const RECOMMENDATION: &str =
    "Use `SafeERC20.forceApprove`/`safeIncreaseAllowance` (or reset the allowance to zero first) \
     before setting a non-zero allowance. For swaps, pass a user-supplied deadline strictly in \
     the future; `block.timestamp` gives MEV bots the whole block to sandwich the trade.";

pub struct Erc20ApproveDeadlineDetector;

impl Detector for Erc20ApproveDeadlineDetector {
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
        for function in &context.functions {
            if function.inherited || function.kind == solang_parser::pt::FunctionTy::Constructor {
                continue;
            }
            let Some(body) = function.body() else {
                continue;
            };
            let tokens = token_names(context, function);
            if tokens.is_empty() {
                continue;
            }
            let text = super::token_utils::function_text(context, function).to_ascii_lowercase();
            let uses_safe_wrapper = text.contains("forceapprove")
                || text.contains("safeincreaseallowance")
                || text.contains("safeapprove");
            let mut approvals = Vec::<Approval>::new();
            let mut deadlines = Vec::<Loc>::new();
            collect_calls(context, body, &tokens, &mut approvals, &mut deadlines);
            approvals.sort_by_key(|approval| approval.start);
            if !uses_safe_wrapper {
                let mut zeroed = Vec::<String>::new();
                for approval in approvals {
                    if approval.zero {
                        zeroed.push(approval.spender.clone());
                        continue;
                    }
                    if zeroed.iter().any(|spender| spender == &approval.spender) {
                        continue;
                    }
                    findings.push(
                        context
                            .finding(
                                RULE_ID,
                                TITLE,
                                Severity::Medium,
                                format!(
                                    "`{}` calls `approve` with a non-zero amount on an arbitrary \
                                     token without resetting the existing allowance first. \
                                     Non-standard tokens such as USDT revert on a non-zero -> \
                                     non-zero allowance change.",
                                    function.display_name
                                ),
                                RECOMMENDATION,
                                approval.loc,
                            )
                            .with_confidence(Confidence::Medium),
                    );
                }
            }
            for loc in deadlines {
                findings.push(
                    context
                        .finding(
                            RULE_ID,
                            TITLE,
                            Severity::Medium,
                            format!(
                                "`{}` uses `block.timestamp` as the swap deadline. The transaction \
                                 is executable for the whole block, so a sandwich attacker is not \
                                 constrained by a real user deadline.",
                                function.display_name
                            ),
                            RECOMMENDATION,
                            loc,
                        )
                        .with_confidence(Confidence::Medium),
                );
            }
        }
        findings
    }
}

struct Approval {
    start: usize,
    loc: Loc,
    spender: String,
    zero: bool,
}

fn collect_calls(
    context: &AnalysisContext,
    statement: &solang_parser::pt::Statement,
    tokens: &[String],
    approvals: &mut Vec<Approval>,
    deadlines: &mut Vec<Loc>,
) {
    crate::ast::for_each_statement(statement, &mut |nested| {
        crate::ast::for_each_statement_expression(nested, &mut |expression| {
            collect_expression(context, expression, tokens, approvals, deadlines);
        });
    });
}

fn collect_expression(
    context: &AnalysisContext,
    expression: &Expression,
    tokens: &[String],
    approvals: &mut Vec<Approval>,
    deadlines: &mut Vec<Loc>,
) {
    match expression {
        Expression::FunctionCall(loc, callee, args) => {
            if let Expression::MemberAccess(_, base, member) = callee.as_ref() {
                if member.name == "approve"
                    && args.len() == 2
                    && is_arbitrary_token_expression(context, tokens, base)
                {
                    let spender = expression_text(context, &args[0])
                        .map(|(_, text)| text)
                        .unwrap_or_default();
                    let zero = is_zero(&args[1]);
                    if !spender.is_empty() {
                        approvals.push(Approval {
                            start: expression_start(expression),
                            loc: *loc,
                            spender,
                            zero,
                        });
                    }
                }
                if is_swap_method(&member.name) {
                    if let Some(deadline) = deadline_argument(&member.name, args) {
                        if is_immediate_deadline(deadline) {
                            deadlines.push(*loc);
                        }
                    }
                }
            }
        }
        Expression::NamedFunctionCall(loc, callee, args) => {
            let method = called_name(callee);
            if method.is_some_and(is_swap_method) {
                if let Some(deadline) = named_deadline_from(args) {
                    if is_immediate_deadline(deadline) {
                        deadlines.push(*loc);
                    }
                }
            }
        }
        _ => {}
    }
    for_each_expr_child(expression, &mut |child| {
        collect_expression(context, child, tokens, approvals, deadlines)
    });
}

fn expression_start(expression: &Expression) -> usize {
    crate::source::loc_span(expression.loc())
        .map(|(start, _)| start)
        .unwrap_or(0)
}

fn called_name(expression: &Expression) -> Option<&str> {
    match expression {
        Expression::MemberAccess(_, _, member) => Some(member.name.as_str()),
        Expression::Variable(identifier) => Some(identifier.name.as_str()),
        Expression::Parenthesis(_, inner) => called_name(inner),
        _ => None,
    }
}

fn is_swap_method(method: &str) -> bool {
    let lower = method.to_ascii_lowercase();
    lower.starts_with("swapexact")
        || lower.starts_with("exactinput")
        || lower == "swap"
        || lower == "addliquidity"
        || lower == "removeliquidity"
}

fn deadline_argument<'a>(method: &str, args: &'a [Expression]) -> Option<&'a Expression> {
    let index = match method {
        "swapExactTokensForTokens"
        | "swapExactTokensForETH"
        | "swapExactTokensForTokensSupportingFeeOnTransferTokens"
        | "swapExactTokensForETHSupportingFeeOnTransferTokens" => 4,
        "swapExactETHForTokens" | "swapExactETHForTokensSupportingFeeOnTransferTokens" => 3,
        "addLiquidity" => 7,
        "addLiquidityETH" => 5,
        "removeLiquidity" => 6,
        "removeLiquidityETH" => 4,
        _ => return named_deadline(args),
    };
    args.get(index)
}

fn named_deadline(args: &[Expression]) -> Option<&Expression> {
    for arg in args {
        if let Expression::NamedFunctionCall(_, _, named) = arg {
            if let Some(deadline) = named_deadline_from(named) {
                return Some(deadline);
            }
        }
    }
    None
}

fn named_deadline_from(args: &[NamedArgument]) -> Option<&Expression> {
    args.iter()
        .find(|arg| {
            arg.name.name.to_ascii_lowercase().contains("deadline")
                || arg.name.name.to_ascii_lowercase().contains("expiry")
        })
        .map(|arg| &arg.expr)
}

fn is_immediate_deadline(expression: &Expression) -> bool {
    match expression {
        Expression::MemberAccess(_, base, member) => {
            member.name == "timestamp"
                && matches!(base.as_ref(), Expression::Variable(identifier) if identifier.name == "block")
        }
        Expression::Add(_, left, right) => {
            (is_immediate_deadline(left) && is_zero(right))
                || (is_immediate_deadline(right) && is_zero(left))
        }
        Expression::Parenthesis(_, inner) => is_immediate_deadline(inner),
        _ => false,
    }
}

fn is_zero(expression: &Expression) -> bool {
    match expression {
        Expression::NumberLiteral(_, value, exponent, _) => {
            exponent.is_empty() && value.chars().all(|character| character == '0')
        }
        Expression::HexNumberLiteral(_, value, _) => value
            .trim_start_matches("0x")
            .trim_start_matches("0X")
            .chars()
            .all(|character| character == '0'),
        Expression::Parenthesis(_, inner) => is_zero(inner),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::Erc20ApproveDeadlineDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = solang_parser::parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("router.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_nonzero_approve_and_same_block_deadline() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function approve(address spender, uint256 amount) external returns (bool);
            }
            interface IRouter {
                function swapExactTokensForTokens(
                    uint256 amountIn, uint256 amountOutMin, address[] calldata path,
                    address to, uint256 deadline
                ) external returns (uint256[] memory);
            }
            contract Trader {
                IERC20 public token;
                IRouter public router;
                function trade(uint256 amount, address[] calldata path) external {
                    token.approve(address(router), amount);
                    router.swapExactTokensForTokens(amount, 0, path, msg.sender, block.timestamp);
                }
            }
        "#;
        let findings = Erc20ApproveDeadlineDetector.check(&context(source));
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(findings.iter().all(|finding| finding.rule_id == "SOL-146"));
    }

    #[test]
    fn accepts_force_approve_and_future_deadline() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function approve(address spender, uint256 amount) external returns (bool);
            }
            interface IRouter {
                function swapExactTokensForTokens(
                    uint256 amountIn, uint256 amountOutMin, address[] calldata path,
                    address to, uint256 deadline
                ) external returns (uint256[] memory);
            }
            contract Trader {
                IERC20 public token;
                IRouter public router;
                function trade(uint256 amount, address[] calldata path, uint256 deadline) external {
                    token.approve(address(router), 0);
                    token.approve(address(router), amount);
                    router.swapExactTokensForTokens(amount, 1, path, msg.sender, deadline);
                }
            }
        "#;
        assert!(Erc20ApproveDeadlineDetector
            .check(&context(source))
            .is_empty());
    }

    #[test]
    fn ignores_constant_token_and_named_swap_struct() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function approve(address spender, uint256 amount) external returns (bool);
            }
            contract Safe {
                IERC20 public constant USDC = IERC20(address(1));
                function approveOnce(address spender, uint256 amount) external {
                    USDC.approve(spender, amount);
                }
            }
        "#;
        assert!(Erc20ApproveDeadlineDetector
            .check(&context(source))
            .is_empty());
    }
}
