//! SOL-127: missing DEX slippage protection (`amountOutMin == 0`).

use solang_parser::pt::{Expression, NamedArgument};

use crate::ast::{for_each_expr_child, for_each_statement, for_each_statement_expression};
use crate::detector::{Detector, Finding, Severity};
use crate::sema::AnalysisContext;

const RULE_ID: &str = "SOL-127";
const RULE_NAME: &str = "missing-slippage-protection";
const TITLE: &str = "Missing slippage protection";
const RECOMMENDATION: &str =
    "Compute a realistic minimum output off-chain and pass it as `amountOutMin` / \
     `amountOutMinimum` (or `minShares`). A literal zero makes every trade sandwichable and \
     can drain the full output to MEV.";

pub struct MissingSlippageDetector;

impl Detector for MissingSlippageDetector {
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
                for_each_statement_expression(statement, &mut |expression| {
                    check_expression(
                        context,
                        function.display_name.as_str(),
                        expression,
                        &mut findings,
                    );
                });
            });
        }

        findings
    }
}

fn check_expression(
    context: &AnalysisContext,
    function: &str,
    expression: &Expression,
    findings: &mut Vec<Finding>,
) {
    if let Expression::FunctionCall(loc, callee, args) = expression {
        if let Some(method) = called_member(callee) {
            if let Some(problem) = zero_slippage_argument(method, args) {
                let description = format!(
                    "`{function}` calls `{method}` with zero slippage protection ({problem}). \
                     MEV bots can sandwich the transaction and extract the entire output, and \
                     the user has no on-chain minimum received."
                );
                findings.push(context.finding(
                    RULE_ID,
                    TITLE,
                    Severity::High,
                    description,
                    RECOMMENDATION,
                    *loc,
                ));
            }
        }
    }

    for_each_expr_child(expression, &mut |child| {
        check_expression(context, function, child, findings)
    });
}

fn zero_slippage_argument(method: &str, args: &[Expression]) -> Option<String> {
    let index = match method {
        "swapExactTokensForTokens"
        | "swapExactTokensForETH"
        | "swapExactTokensForTokensSupportingFeeOnTransferTokens" => Some(1),
        "swapExactETHForTokens" | "swapExactETHForTokensSupportingFeeOnTransferTokens" => Some(0),
        _ => None,
    };

    if let Some(index) = index {
        return args
            .get(index)
            .filter(|argument| is_zero(argument))
            .map(|_| "`amountOutMin` is zero".to_owned());
    }

    match method {
        "exactInputSingle" | "exactInput" => {
            if args.iter().any(has_zero_named_field) {
                Some("`amountOutMinimum` is zero".to_owned())
            } else {
                None
            }
        }
        "deposit" => {
            if args.iter().any(has_zero_named_field) {
                Some("a `minShares`/`minOut` field is zero".to_owned())
            } else if args.get(1).is_some_and(is_zero) {
                Some("the `minShares`/`minOut` argument is zero".to_owned())
            } else {
                None
            }
        }
        _ => None,
    }
}

fn has_zero_named_field(expression: &Expression) -> bool {
    match expression {
        Expression::NamedFunctionCall(_, _, args) => args.iter().any(named_argument_zero),
        _ => {
            let mut found = false;
            for_each_expr_child(expression, &mut |child| {
                if has_zero_named_field(child) {
                    found = true;
                }
            });
            found
        }
    }
}

fn named_argument_zero(argument: &NamedArgument) -> bool {
    let name = argument.name.name.to_ascii_lowercase();
    matches!(
        name.as_str(),
        "amountoutminimum" | "amountoutmin" | "minout" | "minamountout" | "minshares"
    ) && is_zero(&argument.expr)
}

fn is_zero(expression: &Expression) -> bool {
    match expression {
        Expression::NumberLiteral(_, value, _, _) => {
            value.chars().all(|character| character == '0')
        }
        Expression::HexNumberLiteral(_, value, _) => value
            .trim_start_matches("0x")
            .trim_start_matches("0X")
            .chars()
            .all(|character| character == '0'),
        Expression::Parenthesis(_, inner) | Expression::UnaryPlus(_, inner) => is_zero(inner),
        _ => false,
    }
}

fn called_member(expression: &Expression) -> Option<&str> {
    match expression {
        Expression::MemberAccess(_, _, member) => Some(member.name.as_str()),
        Expression::FunctionCallBlock(_, inner, _) => called_member(inner),
        Expression::Parenthesis(_, inner) => called_member(inner),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::MissingSlippageDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("test source must parse");
        AnalysisContext::new(PathBuf::from("dex.sol"), source.to_owned(), unit, comments)
    }

    #[test]
    fn flags_zero_min_out_swaps_and_deposit() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IRouter {
                function swapExactTokensForTokens(
                    uint256 amountIn, uint256 amountOutMin, address[] calldata path,
                    address to, uint256 deadline
                ) external returns (uint256[] memory);
                function swapExactETHForTokens(
                    uint256 amountOutMin, address[] calldata path, address to, uint256 deadline
                ) external payable returns (uint256[] memory);
                function exactInputSingle(bytes calldata params) external returns (uint256);
                function deposit(uint256 assets, uint256 minShares) external returns (uint256);
            }
            contract Trader {
                function swap(IRouter router, address[] calldata path) external {
                    router.swapExactTokensForTokens(1 ether, 0, path, msg.sender, block.timestamp);
                }
                function swapEth(IRouter router, address[] calldata path) external payable {
                    router.swapExactETHForTokens{value: msg.value}(0, path, msg.sender, block.timestamp);
                }
                function deposit(IRouter router) external {
                    router.deposit(1 ether, 0);
                }
            }
        "#;

        let findings = MissingSlippageDetector.check(&context(source));
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|finding| finding.rule_id == "SOL-127"));
        assert!(findings
            .iter()
            .all(|finding| finding.severity == crate::detector::Severity::High));
    }

    #[test]
    fn flags_zero_amount_out_minimum_in_uniswap_struct() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface ISwapRouter {
                struct ExactInputSingleParams {
                    address tokenIn;
                    address tokenOut;
                    uint24 fee;
                    address recipient;
                    uint256 deadline;
                    uint256 amountIn;
                    uint256 amountOutMinimum;
                    uint160 sqrtPriceLimitX96;
                }
                function exactInputSingle(ExactInputSingleParams calldata params)
                    external payable returns (uint256 amountOut);
            }
            contract Trader {
                function swap(ISwapRouter router, address token, address recipient) external {
                    router.exactInputSingle(ISwapRouter.ExactInputSingleParams({
                        tokenIn: token,
                        tokenOut: token,
                        fee: 3000,
                        recipient: recipient,
                        deadline: block.timestamp,
                        amountIn: 1 ether,
                        amountOutMinimum: 0,
                        sqrtPriceLimitX96: 0
                    }));
                }
            }
        "#;
        assert_eq!(MissingSlippageDetector.check(&context(source)).len(), 1);
    }

    #[test]
    fn accepts_nonzero_slippage() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IRouter {
                function swapExactTokensForTokens(
                    uint256 amountIn, uint256 amountOutMin, address[] calldata path,
                    address to, uint256 deadline
                ) external returns (uint256[] memory);
                function deposit(uint256 assets, uint256 minShares) external returns (uint256);
            }
            contract SafeTrader {
                function swap(IRouter router, address[] calldata path, uint256 minOut) external {
                    router.swapExactTokensForTokens(1 ether, minOut, path, msg.sender, block.timestamp);
                }
                function deposit(IRouter router) external {
                    router.deposit(1 ether, 1);
                }
            }
        "#;
        assert!(MissingSlippageDetector.check(&context(source)).is_empty());
    }
}
