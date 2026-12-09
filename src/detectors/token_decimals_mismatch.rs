//! SOL-145: hard-coded 18-decimal scaling and cross-token decimal mismatch.

use solang_parser::pt::{Expression, Loc, Statement};

use crate::ast::{for_each_expr_child, for_each_statement, for_each_statement_expression};
use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::{render_type, AnalysisContext, FunctionInfo};

use super::token_utils::{is_application_contract, is_token_type, root_name, token_names};

const RULE_ID: &str = "SOL-145";
const RULE_NAME: &str = "token-decimals-mismatch";
const TITLE: &str = "Hard-coded token decimals or cross-token mismatch";
const RECOMMENDATION: &str =
    "Normalize every external token with `10 ** token.decimals()` (or a cached, validated \
     decimals value), scale both sides to the same precision, and reject zero/unsupported \
     decimals. Never assume 18 decimals or add/subtract amounts from two different tokens.";

pub struct TokenDecimalsMismatchDetector;

impl Detector for TokenDecimalsMismatchDetector {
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
            if function.inherited
                || !is_application_contract(context, function)
                || function.kind == solang_parser::pt::FunctionTy::Constructor
            {
                continue;
            }
            let Some(body) = function.body() else {
                continue;
            };
            let mut tokens = token_names(context, function);
            collect_local_tokens(body, &mut tokens);
            if tokens.is_empty() {
                continue;
            }
            // Suppression is function-local: a correctly normalized helper in
            // one function (or a helper it calls) must not hide a hard-coded
            // 1e18 in another function.
            let normalizes = function_normalizes_decimals(context, function, 0);

            let mut candidates = Vec::<(Loc, CandidateKind, String)>::new();
            for_each_statement(body, &mut |statement| {
                for_each_statement_expression(statement, &mut |expression| {
                    inspect_expression(expression, &tokens, &mut candidates);
                });
            });
            let Some((loc, _, reason)) = candidates
                .into_iter()
                .find(|(_, kind, _)| !normalizes || *kind != CandidateKind::HardcodedE18)
            else {
                continue;
            };
            findings.push(
                context
                    .finding(
                        RULE_ID,
                        TITLE,
                        Severity::Medium,
                        format!(
                            "`{}` {reason}. A token with non-18 decimals (USDC/USDT, WBTC) is \
                             scaled incorrectly, and arithmetic between two tokens with different \
                             decimals mixes incompatible units.",
                            function.display_name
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

fn collect_local_tokens(body: &Statement, tokens: &mut Vec<String>) {
    for_each_statement(body, &mut |statement| {
        let Statement::VariableDefinition(_, declaration, _) = statement else {
            return;
        };
        let type_name = render_type(&declaration.ty);
        if !is_token_type(&type_name) {
            return;
        }
        if let Some(name) = &declaration.name {
            if !tokens.iter().any(|existing| existing == &name.name) {
                tokens.push(name.name.clone());
            }
        }
    });
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CandidateKind {
    HardcodedE18,
    MixedTokens,
}

fn inspect_expression(
    expression: &Expression,
    tokens: &[String],
    candidates: &mut Vec<(Loc, CandidateKind, String)>,
) {
    match expression {
        Expression::Multiply(loc, left, right)
        | Expression::Divide(loc, left, right)
        | Expression::Add(loc, left, right)
        | Expression::Subtract(loc, left, right) => {
            if (is_e18(left) && contains_amount_or_token(right, tokens))
                || (is_e18(right) && contains_amount_or_token(left, tokens))
            {
                candidates.push((
                    *loc,
                    CandidateKind::HardcodedE18,
                    "hard-codes 1e18 while scaling a token amount".to_owned(),
                ));
            }
            let left_token =
                root_name(left).filter(|name| tokens.iter().any(|token| token == name));
            let right_token =
                root_name(right).filter(|name| tokens.iter().any(|token| token == name));
            if let (Some(left_token), Some(right_token)) = (left_token, right_token) {
                if left_token != right_token
                    && matches!(expression, Expression::Add(..) | Expression::Subtract(..))
                {
                    candidates.push((
                        *loc,
                        CandidateKind::MixedTokens,
                        format!(
                            "combines `{left_token}` and `{right_token}` without normalizing their decimals"
                        ),
                    ));
                }
            }
        }
        _ => {}
    }
    for_each_expr_child(expression, &mut |child| {
        inspect_expression(child, tokens, candidates)
    });
}

/// A function is considered decimal-normalizing when its own body scales by
/// `10 ** <...>decimals` or when it calls a local helper that does. The check is
/// intentionally per function: an unrelated `decimals()` call in a sibling
/// function must not suppress this rule.
fn function_normalizes_decimals(
    context: &AnalysisContext,
    function: &FunctionInfo,
    depth: usize,
) -> bool {
    if depth > 2 {
        return false;
    }
    let Some(body) = function.body() else {
        return false;
    };
    if body_has_decimals_scale(body) {
        return true;
    }
    function.internal_calls.iter().any(|call| {
        call.target.is_some_and(|target| {
            context
                .functions
                .get(target)
                .is_some_and(|callee| function_normalizes_decimals(context, callee, depth + 1))
        })
    })
}

fn body_has_decimals_scale(body: &Statement) -> bool {
    let mut found = false;
    for_each_statement(body, &mut |statement| {
        for_each_statement_expression(statement, &mut |expression| {
            if expression_has_decimals_scale(expression) {
                found = true;
            }
        });
    });
    found
}

fn expression_has_decimals_scale(expression: &Expression) -> bool {
    if is_decimals_scale(expression) {
        return true;
    }
    let mut found = false;
    for_each_expr_child(expression, &mut |child| {
        if expression_has_decimals_scale(child) {
            found = true;
        }
    });
    found
}

fn is_decimals_scale(expression: &Expression) -> bool {
    match expression {
        Expression::Power(_, base, exponent) if is_literal(base, "10") => {
            is_decimals_exponent(exponent)
        }
        Expression::Parenthesis(_, inner) | Expression::UnaryPlus(_, inner) => {
            is_decimals_scale(inner)
        }
        _ => false,
    }
}

fn is_decimals_exponent(expression: &Expression) -> bool {
    match expression {
        Expression::FunctionCall(_, callee, _) => is_decimals_callee(callee),
        Expression::Variable(identifier) => {
            identifier.name.to_ascii_lowercase().contains("decimals")
        }
        Expression::Parenthesis(_, inner) => is_decimals_exponent(inner),
        _ => false,
    }
}

fn is_decimals_callee(expression: &Expression) -> bool {
    match expression {
        Expression::MemberAccess(_, _, member) => member.name.eq_ignore_ascii_case("decimals"),
        Expression::Variable(identifier) => identifier.name.eq_ignore_ascii_case("decimals"),
        Expression::Parenthesis(_, inner) => is_decimals_callee(inner),
        _ => false,
    }
}

fn is_e18(expression: &Expression) -> bool {
    match expression {
        Expression::NumberLiteral(_, value, exponent, unit) => {
            unit.as_ref()
                .is_some_and(|unit| unit.name.eq_ignore_ascii_case("ether"))
                || (value == "1" && exponent == "18")
                || value.replace('_', "") == "1000000000000000000"
        }
        Expression::Power(_, base, exponent) => {
            is_literal(base, "10") && is_literal(exponent, "18")
        }
        Expression::Parenthesis(_, inner) | Expression::UnaryPlus(_, inner) => is_e18(inner),
        _ => false,
    }
}

fn is_literal(expression: &Expression, expected: &str) -> bool {
    match expression {
        Expression::NumberLiteral(_, value, exponent, _) => {
            value == expected && exponent.is_empty()
        }
        Expression::Parenthesis(_, inner) => is_literal(inner, expected),
        _ => false,
    }
}

fn contains_amount_or_token(expression: &Expression, tokens: &[String]) -> bool {
    let Some(name) = root_name(expression) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    tokens.iter().any(|token| token == name)
        || [
            "amount", "value", "price", "balance", "supply", "share", "asset", "debt", "reserve",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::TokenDecimalsMismatchDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = solang_parser::parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("decimals.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_hard_coded_e18_with_external_token() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function balanceOf(address owner) external view returns (uint256);
            }
            contract Price {
                IERC20 public token;
                function quote(uint256 amount) external view returns (uint256) {
                    return amount * 1e18 / 1e6;
                }
            }
        "#;
        let findings = TokenDecimalsMismatchDetector.check(&context(source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule_id, "SOL-145");
    }

    #[test]
    fn flags_arithmetic_between_two_tokens() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function balanceOf(address owner) external view returns (uint256);
            }
            contract Mixer {
                IERC20 public tokenA;
                IERC20 public tokenB;
                function total() external view returns (uint256) {
                    return tokenA.balanceOf(address(this)) + tokenB.balanceOf(address(this));
                }
            }
        "#;
        assert_eq!(
            TokenDecimalsMismatchDetector.check(&context(source)).len(),
            1
        );
    }

    #[test]
    fn flags_buggy_function_even_when_sibling_normalizes() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20Metadata {
                function decimals() external view returns (uint8);
            }
            contract Price {
                IERC20Metadata public token;
                function quote(uint256 amount) external view returns (uint256) {
                    return amount * (10 ** token.decimals()) / 1e6;
                }
                function broken(uint256 amount) external view returns (uint256) {
                    return amount * 1e18 / 1e6;
                }
            }
        "#;
        let findings = TokenDecimalsMismatchDetector.check(&context(source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].description.contains("broken"), "{findings:?}");
    }

    #[test]
    fn accepts_normalization_via_local_helper() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20Metadata {
                function decimals() external view returns (uint8);
            }
            contract Price {
                IERC20Metadata public token;
                function _scale() internal view returns (uint256) {
                    return 10 ** token.decimals();
                }
                function quote(uint256 amount) external view returns (uint256) {
                    return amount * 1e18 / _scale();
                }
            }
        "#;
        assert!(TokenDecimalsMismatchDetector
            .check(&context(source))
            .is_empty());
    }

    #[test]
    fn accepts_decimals_normalization_and_pure_math() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20Metadata {
                function decimals() external view returns (uint8);
            }
            contract Safe {
                IERC20Metadata public token;
                function quote(uint256 amount) external view returns (uint256) {
                    return amount * (10 ** token.decimals()) / 1e6;
                }
            }
            contract Math {
                function wad() external pure returns (uint256) {
                    return 1e18;
                }
            }
        "#;
        assert!(TokenDecimalsMismatchDetector
            .check(&context(source))
            .is_empty());
    }
}
