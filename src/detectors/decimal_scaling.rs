//! SOL-142: asymmetric decimal scaling and truncation in exact-output paths.

use std::collections::HashSet;

use solang_parser::pt::{CodeLocation, Expression, Loc};

use crate::ast::{for_each_expr_child, for_each_statement, for_each_statement_expression};
use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::{AnalysisContext, ContractKind, FunctionInfo};
use crate::source;

const RULE_ID: &str = "SOL-142";
const RULE_NAME: &str = "asymmetric-scaling-or-decimal-truncation";
const TITLE: &str = "Asymmetric decimal scaling or truncation";
const RECOMMENDATION: &str =
    "Normalize decimals with an explicit zero check (`require(scaled > 0)`), round required \
     exact-output inputs up (`mulDivUp`/`_upscale`), and never truncate an amount before debt, \
     burn or invariant accounting without proving the remainder is harmless.";

pub struct DecimalScalingDetector;

impl Detector for DecimalScalingDetector {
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
            if function.inherited || !is_application_contract(context, function) {
                continue;
            }
            let Some(body) = function.body() else {
                continue;
            };
            let text = function_text(context, function);
            let lower = text.to_ascii_lowercase();
            let compact = compact(&lower);
            let mut seen = HashSet::new();
            let mutating = !function.state_writes.is_empty() || has_sink_call(body);

            // Pattern B: exact-output quotes/transactions must round the
            // required input up, not down.
            if is_exact_output_name(&function.name) && !has_up_scaling(&lower) {
                let mut candidates = Vec::<(Loc, String)>::new();
                for_each_expression(body, &mut |expression| {
                    if let Expression::Assign(_, left, right) = expression {
                        let name = root_name(left).unwrap_or_default().to_ascii_lowercase();
                        if is_input_name(&name) && has_floor_scaling(context, right) {
                            candidates.push((right.loc(), name));
                        }
                    }
                });
                for_each_variable_definition(body, &mut |variable, initializer| {
                    let Some(name) = variable
                        .name
                        .as_ref()
                        .map(|name| name.name.to_ascii_lowercase())
                    else {
                        return;
                    };
                    if is_input_name(&name) && has_floor_scaling(context, initializer) {
                        candidates.push((initializer.loc(), name));
                    }
                });
                for_each_statement(body, &mut |statement| {
                    if let solang_parser::pt::Statement::Return(_, Some(expression)) = statement {
                        if has_floor_scaling(context, expression) {
                            candidates.push((expression.loc(), "return".to_owned()));
                        }
                    }
                });
                if candidates.is_empty() {
                    for_each_expression(body, &mut |expression| {
                        if candidates.is_empty() && has_floor_scaling(context, expression) {
                            candidates.push((expression.loc(), "amountIn".to_owned()));
                        }
                    });
                }
                for (loc, variable) in candidates {
                    let Some((start, _)) = source::loc_span(loc) else {
                        continue;
                    };
                    if !seen.insert(start) {
                        continue;
                    }
                    let high = function
                        .state_writes
                        .iter()
                        .any(|access| is_invariant_name(&access.name))
                        || is_invariant_name(&variable);
                    findings.push(
                        context
                            .finding(
                                RULE_ID,
                                TITLE,
                                Severity::High,
                                format!(
                                    "`{}` computes the required input `{variable}` for an \
                                     exact-output operation with floor scaling. The caller can \
                                     specify a tiny `amountOut` and pay zero or a truncated \
                                     `amountIn`; scale and round the required input up.",
                                    function.display_name
                                ),
                                RECOMMENDATION,
                                loc,
                            )
                            .with_confidence(if high {
                                Confidence::High
                            } else {
                                Confidence::Medium
                            }),
                    );
                }
            }

            // Pattern A: down-scaling an amount before debt/burn/invariant
            // accounting without rejecting a zero result.
            if !mutating {
                continue;
            }
            let mut scaled_locals = Vec::<(String, Loc)>::new();
            for_each_variable_definition(body, &mut |name, initializer| {
                if !is_scale_down_expr(context, initializer) {
                    return;
                }
                let Some(name) = name
                    .name
                    .as_ref()
                    .map(|name| name.name.to_ascii_lowercase())
                else {
                    return;
                };
                if is_accounting_name(&name) {
                    let Some((start, _)) = source::loc_span(initializer.loc()) else {
                        return;
                    };
                    if !seen.insert(start) || has_zero_guard(&compact, &name) {
                        return;
                    }
                    let high = is_invariant_name(&name)
                        || function
                            .state_writes
                            .iter()
                            .any(|access| is_invariant_name(&access.name));
                    findings.push(scaled_finding(
                        context,
                        function,
                        initializer.loc(),
                        &name,
                        high,
                    ));
                } else {
                    scaled_locals.push((name, initializer.loc()));
                }
            });
            for_each_expression(body, &mut |expression| {
                let Expression::Assign(_, left, right) = expression else {
                    return;
                };
                if !is_scale_down_expr(context, right) {
                    return;
                }
                let Some(name) = root_name(left).map(str::to_ascii_lowercase) else {
                    return;
                };
                if is_accounting_name(&name) {
                    let Some((start, _)) = source::loc_span(right.loc()) else {
                        return;
                    };
                    if !seen.insert(start) || has_zero_guard(&compact, &name) {
                        return;
                    }
                    let high = is_invariant_name(&name)
                        || function
                            .state_writes
                            .iter()
                            .any(|access| is_invariant_name(&access.name));
                    findings.push(scaled_finding(context, function, right.loc(), &name, high));
                } else if !name.is_empty() {
                    scaled_locals.push((name, right.loc()));
                }
            });

            for (name, loc) in scaled_locals {
                if has_zero_guard(&compact, &name) || lower.matches(&name).count() < 2 {
                    continue;
                }
                let used_in_accounting = function
                    .state_writes
                    .iter()
                    .any(|access| is_accounting_name(&access.name))
                    || [
                        "debt",
                        "collateral",
                        "reserve",
                        "invariant",
                        "_burn",
                        "transfer",
                    ]
                    .iter()
                    .any(|needle| lower.contains(needle));
                if !used_in_accounting {
                    continue;
                }
                let Some((start, _)) = source::loc_span(loc) else {
                    continue;
                };
                if !seen.insert(start) {
                    continue;
                }
                let high = function
                    .state_writes
                    .iter()
                    .any(|access| is_invariant_name(&access.name))
                    || is_invariant_name(&name);
                findings.push(scaled_finding(context, function, loc, &name, high));
            }
        }

        findings
    }
}

fn scaled_finding(
    context: &AnalysisContext,
    function: &FunctionInfo,
    loc: Loc,
    variable: &str,
    high: bool,
) -> Finding {
    context
        .finding(
            RULE_ID,
            TITLE,
            Severity::High,
            format!(
                "`{}` down-scales `{variable}` without rejecting a zero result. When the amount \
                 is smaller than the decimal/scaling factor, truncation produces zero while the \
                 debt, burn or reserve update continues; a dust amount can move state for free.",
                function.display_name
            ),
            RECOMMENDATION,
            loc,
        )
        .with_confidence(if high {
            Confidence::High
        } else {
            Confidence::Medium
        })
}

fn is_application_contract(context: &AnalysisContext, function: &FunctionInfo) -> bool {
    function
        .contract_index
        .and_then(|index| context.contracts.get(index))
        .is_some_and(|contract| contract.kind == ContractKind::Contract)
}

fn is_exact_output_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    if name.contains("buyexactin") {
        return false;
    }
    name.contains("givenout")
        || name.contains("exactout")
        || name.contains("exactoutput")
        || name.contains("buyexact")
        || name.contains("swapout")
}

fn is_input_name(name: &str) -> bool {
    [
        "amountin",
        "amount_in",
        "inamount",
        "required",
        "cost",
        "payment",
        "debt",
        "assetsin",
        "sharesin",
    ]
    .iter()
    .any(|needle| name.contains(needle))
}

fn is_accounting_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    [
        "debt",
        "collateral",
        "reserve",
        "total",
        "balance",
        "supply",
        "share",
        "amount",
        "value",
        "invariant",
        "liquidity",
        "deposit",
        "withdraw",
    ]
    .iter()
    .any(|needle| name.contains(needle))
}

fn is_invariant_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    [
        "reserve",
        "invariant",
        "total",
        "liquidity",
        "pool",
        "balance",
        "supply",
    ]
    .iter()
    .any(|needle| name.contains(needle))
}

fn has_up_scaling(lower: &str) -> bool {
    lower.contains("upscale")
        || lower.contains("muldivup")
        || lower.contains("divwadup")
        || lower.contains("rdivup")
        || lower.contains("ceil")
        || lower.contains("rounding.up")
        || lower.contains("rounding.ceil")
}

fn has_floor_scaling(context: &AnalysisContext, expression: &Expression) -> bool {
    match expression {
        Expression::Divide(_, numerator, denominator) => {
            let denominator_text = expression_text(context, denominator)
                .unwrap_or_default()
                .trim()
                .to_owned();
            if denominator_text == "1" || denominator_text == "1e0" {
                return false;
            }
            let numerator_text = expression_text(context, numerator).unwrap_or_default();
            let lower = numerator_text.to_ascii_lowercase();
            let ceil_like = lower.contains('+') && (lower.contains("- 1") || lower.contains("-1"));
            !ceil_like
        }
        Expression::FunctionCall(_, callee, args) => {
            let Some(name) = called_name(callee) else {
                return false;
            };
            let name = name.to_ascii_lowercase();
            if matches!(
                name.as_str(),
                "_downscale"
                    | "downscale"
                    | "todecimals"
                    | "normalize"
                    | "_normalize"
                    | "convertdecimals"
                    | "muldivdown"
                    | "divwad"
                    | "rdivdown"
            ) {
                return true;
            }
            if name == "muldiv" && args.len() == 4 {
                return rounding_mode(context, &args[3]) == Some(Rounding::Down);
            }
            false
        }
        Expression::Parenthesis(_, inner) => has_floor_scaling(context, inner),
        _ => false,
    }
}

fn is_scale_down_expr(context: &AnalysisContext, expression: &Expression) -> bool {
    match expression {
        Expression::Divide(_, numerator, denominator) => {
            let Some(numerator) = expression_text(context, numerator) else {
                return false;
            };
            let Some(denominator) = expression_text(context, denominator) else {
                return false;
            };
            let numerator = numerator.to_ascii_lowercase();
            let denominator = denominator.to_ascii_lowercase();
            let amount_like = [
                "amount",
                "asset",
                "value",
                "balance",
                "share",
                "debt",
                "collateral",
                "deposit",
                "withdraw",
            ]
            .iter()
            .any(|needle| numerator.contains(needle));
            let scale_like = denominator.contains("10 **")
                || denominator.contains("10**")
                || denominator.contains("1e12")
                || denominator.contains("1e6")
                || denominator.contains("1e8")
                || denominator.contains("scalingfactor")
                || denominator.contains("scalefactor")
                || denominator.contains("scale")
                || denominator.contains("decimals");
            amount_like && scale_like
        }
        Expression::FunctionCall(_, callee, args) => {
            let Some(name) = called_name(callee) else {
                return false;
            };
            if !matches!(
                name.to_ascii_lowercase().as_str(),
                "_downscale"
                    | "downscale"
                    | "todecimals"
                    | "normalize"
                    | "_normalize"
                    | "convertdecimals"
            ) {
                return false;
            }
            args.first().is_some_and(|argument| {
                expression_text(context, argument).is_some_and(|text| {
                    let text = text.to_ascii_lowercase();
                    ["amount", "asset", "value", "balance", "share", "debt"]
                        .iter()
                        .any(|needle| text.contains(needle))
                })
            })
        }
        Expression::Parenthesis(_, inner) => is_scale_down_expr(context, inner),
        _ => false,
    }
}

fn has_zero_guard(compact: &str, variable: &str) -> bool {
    let variable = variable.to_ascii_lowercase();
    compact.contains(&format!("require({variable}>0"))
        || compact.contains(&format!("require({variable}!=0"))
        || compact.contains(&format!("require({variable}>=1"))
        || compact.contains(&format!("if({variable}==0"))
        || (compact.contains(&format!("{variable}==0")) && compact.contains("revert"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rounding {
    Up,
    Down,
}

fn rounding_mode(context: &AnalysisContext, expression: &Expression) -> Option<Rounding> {
    let Expression::MemberAccess(_, base, member) = expression else {
        return None;
    };
    let base_text = expression_text(context, base)?.to_ascii_lowercase();
    if !base_text.contains("rounding") {
        return None;
    }
    match member.name.to_ascii_lowercase().as_str() {
        "ceil" | "up" => Some(Rounding::Up),
        "floor" | "down" => Some(Rounding::Down),
        _ => None,
    }
}

fn compact(text: &str) -> String {
    text.split_whitespace().collect::<String>()
}

fn function_text(context: &AnalysisContext, function: &FunctionInfo) -> String {
    source::loc_span(function.loc)
        .and_then(|(start, end)| context.source.get(start..end))
        .unwrap_or_default()
        .to_owned()
}

fn expression_text(context: &AnalysisContext, expression: &Expression) -> Option<String> {
    let (start, end) = source::loc_span(expression.loc())?;
    context.source.get(start..end).map(str::to_owned)
}

fn called_name(expression: &Expression) -> Option<&str> {
    match expression {
        Expression::MemberAccess(_, _, member) => Some(member.name.as_str()),
        Expression::Variable(identifier) => Some(identifier.name.as_str()),
        Expression::Parenthesis(_, inner) => called_name(inner),
        _ => None,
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
        _ => None,
    }
}

fn for_each_expression(body: &solang_parser::pt::Statement, visit: &mut impl FnMut(&Expression)) {
    for_each_statement(body, &mut |statement| {
        for_each_statement_expression(statement, &mut |expression| {
            visit_expression_tree(expression, visit);
        });
    });
}

fn for_each_variable_definition(
    body: &solang_parser::pt::Statement,
    visit: &mut impl FnMut(&solang_parser::pt::VariableDeclaration, &Expression),
) {
    for_each_statement(body, &mut |statement| {
        if let solang_parser::pt::Statement::VariableDefinition(_, variable, Some(initializer)) =
            statement
        {
            visit(variable, initializer);
        }
    });
}

fn has_sink_call(body: &solang_parser::pt::Statement) -> bool {
    let mut found = false;
    for_each_expression(body, &mut |expression| {
        if let Expression::FunctionCall(_, callee, _) = expression {
            if called_name(callee).is_some_and(|name| {
                matches!(
                    name.to_ascii_lowercase().as_str(),
                    "transfer"
                        | "safetransfer"
                        | "transferfrom"
                        | "safetransferfrom"
                        | "_burn"
                        | "burn"
                        | "_mint"
                        | "mint"
                )
            }) {
                found = true;
            }
        }
    });
    found
}

fn visit_expression_tree(expression: &Expression, visit: &mut impl FnMut(&Expression)) {
    visit(expression);
    for_each_expr_child(expression, &mut |child| visit_expression_tree(child, visit));
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::DecimalScalingDetector;
    use crate::detector::{Confidence, Detector};
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("source must parse");
        AnalysisContext::new(
            PathBuf::from("scaling.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_downscaled_debt_without_zero_guard() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Lending {
                mapping(address => uint256) public debt;
                uint256 public decimals;
                function borrow(uint256 amount) external {
                    uint256 scaled = amount / (10 ** (18 - decimals));
                    debt[msg.sender] = scaled;
                }
            }
        "#;
        let findings = DecimalScalingDetector.check(&context(source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule_id, "SOL-142");
    }

    #[test]
    fn flags_floor_scaled_exact_output_input() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Router {
                uint256 public reserve;
                function swapExactOut(uint256 amountOut, uint256 scale)
                    external returns (uint256)
                {
                    uint256 amountIn = amountOut / scale;
                    reserve += amountIn;
                    return amountIn;
                }
            }
        "#;
        let findings = DecimalScalingDetector.check(&context(source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].confidence, Confidence::High);
    }

    #[test]
    fn accepts_zero_guard_and_upward_scaling() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Lending {
                mapping(address => uint256) public debt;
                uint256 public decimals;
                function borrow(uint256 amount) external {
                    uint256 scaled = amount / (10 ** (18 - decimals));
                    require(scaled > 0, "dust");
                    debt[msg.sender] = scaled;
                }
                function swapExactOut(uint256 amountOut, uint256 scale)
                    external pure returns (uint256 amountIn)
                {
                    amountIn = (amountOut + scale - 1) / scale;
                }
            }
        "#;
        let findings = DecimalScalingDetector.check(&context(source));
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn skips_library_contracts() {
        let source = r#"
            pragma solidity ^0.8.20;
            library Scaler {
                function scale(uint256 amount, uint256 decimals) external pure returns (uint256) {
                    return amount / (10 ** (18 - decimals));
                }
            }
        "#;
        assert!(DecimalScalingDetector.check(&context(source)).is_empty());
    }
}
