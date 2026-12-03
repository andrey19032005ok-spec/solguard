//! SOL-121: integer division before multiplication.
//!
//! `(a / b) * c` truncates before multiplying and can lose precision. The
//! detector ignores constant-only divisions such as `(1 / 2) * 3` and the
//! deliberate "round down to a multiple" idiom `(a / b) * b`.

use solang_parser::pt::{CodeLocation, Expression};

use crate::ast::{for_each_expr_child, for_each_statement, for_each_statement_expression};
use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::AnalysisContext;

const RULE_ID: &str = "SOL-121";
const RULE_NAME: &str = "divide-before-multiply";
const TITLE: &str = "Division before multiplication";
const RECOMMENDATION: &str =
    "Multiply before dividing, or keep full precision until the final step: use \
     `(a * c) / b` (with a suitable wide type), fixed-point math such as `mulDiv`, or explicit \
     rounding that matches the protocol's accounting rules.";

pub struct DivideBeforeMultiplyDetector;

impl Detector for DivideBeforeMultiplyDetector {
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
            if function.inherited {
                continue;
            }
            let Some(body) = function.body() else {
                continue;
            };

            for_each_statement(body, &mut |statement| {
                for_each_statement_expression(statement, &mut |expression| {
                    visit_expression(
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

fn visit_expression(
    context: &AnalysisContext,
    function: &str,
    expression: &Expression,
    findings: &mut Vec<Finding>,
) {
    if let Expression::Multiply(_, left, right) = expression {
        let division = division_operands(left)
            .map(|operands| (operands, right))
            .or_else(|| division_operands(right).map(|operands| (operands, left)));
        if let Some(((numerator, denominator), other)) = division {
            if !(is_literal(numerator) && is_literal(denominator))
                && !same_expression(denominator, other)
            {
                let description = format!(
                    "`{function}` divides before multiplying. Integer division truncates, so \
                     `(a / b) * c` can be smaller than `(a * c) / b`; the lost remainder is \
                     especially dangerous in share, fee, and collateral accounting."
                );
                findings.push(
                    context
                        .finding(
                            RULE_ID,
                            TITLE,
                            Severity::Medium,
                            description,
                            RECOMMENDATION,
                            expression.loc(),
                        )
                        .with_confidence(Confidence::Medium),
                );
            }
        }
    }

    for_each_expr_child(expression, &mut |child| {
        visit_expression(context, function, child, findings)
    });
}

fn division_operands(expression: &Expression) -> Option<(&Expression, &Expression)> {
    match expression {
        Expression::Divide(_, numerator, denominator) => Some((numerator, denominator)),
        Expression::Parenthesis(_, inner) => division_operands(inner),
        _ => None,
    }
}

fn is_literal(expression: &Expression) -> bool {
    match expression {
        Expression::BoolLiteral(..)
        | Expression::NumberLiteral(..)
        | Expression::RationalNumberLiteral(..)
        | Expression::HexNumberLiteral(..)
        | Expression::StringLiteral(..)
        | Expression::HexLiteral(..)
        | Expression::AddressLiteral(..)
        | Expression::Type(..) => true,
        Expression::Parenthesis(_, inner)
        | Expression::Negate(_, inner)
        | Expression::UnaryPlus(_, inner) => is_literal(inner),
        _ => false,
    }
}

fn same_expression(left: &Expression, right: &Expression) -> bool {
    match (left, right) {
        (Expression::Variable(left), Expression::Variable(right)) => left.name == right.name,
        (
            Expression::MemberAccess(_, left_base, left_member),
            Expression::MemberAccess(_, right_base, right_member),
        ) => left_member.name == right_member.name && same_expression(left_base, right_base),
        (Expression::Parenthesis(_, inner), other) | (other, Expression::Parenthesis(_, inner)) => {
            same_expression(inner, other)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::DivideBeforeMultiplyDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("divide.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_non_constant_division_before_multiplication() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Math {
                function bad(uint256 a, uint256 b, uint256 c) external pure returns (uint256) {
                    return (a / b) * c;
                }

                function badParenthesized(uint256 a, uint256 b, uint256 c)
                    external pure returns (uint256)
                {
                    return a * (b / c);
                }
            }
        "#;

        let findings = DivideBeforeMultiplyDetector.check(&context(source));
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|finding| finding.rule_id == "SOL-121"));
        assert!(findings
            .iter()
            .all(|finding| finding.severity == crate::detector::Severity::Medium));
    }

    #[test]
    fn ignores_rounding_down_to_a_multiple() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract TickMath {
                int24 internal constant MAX_TICK = 887272;

                function maxUsableTick(int24 tickSpacing) internal pure returns (int24) {
                    unchecked {
                        return (MAX_TICK / tickSpacing) * tickSpacing;
                    }
                }

                function scale(uint256 value, uint256 unit) internal pure returns (uint256) {
                    return (value / unit) * unit;
                }
            }
        "#;

        assert!(DivideBeforeMultiplyDetector
            .check(&context(source))
            .is_empty());
    }

    #[test]
    fn ignores_multiplication_then_division_and_constant_math() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Math {
                function safe(uint256 a, uint256 b, uint256 c) external pure returns (uint256) {
                    return (a * b) / c;
                }

                function constantMath() external pure returns (uint256) {
                    return (1 / 2) * 3;
                }
            }
        "#;

        assert!(DivideBeforeMultiplyDetector
            .check(&context(source))
            .is_empty());
    }
}
