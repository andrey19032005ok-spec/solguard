//! SOL-143: dust fee bypass and zero-truncated reward/index updates.

use std::collections::HashSet;

use solang_parser::pt::{CodeLocation, Expression, Loc};

use crate::ast::{for_each_expr_child, for_each_statement, for_each_statement_expression};
use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::{AnalysisContext, ContractKind, FunctionInfo};
use crate::source;

const RULE_ID: &str = "SOL-143";
const RULE_NAME: &str = "unchecked-zero-truncation-in-fee-or-index";
const TITLE: &str = "Zero truncation in fee or reward index";
const RECOMMENDATION: &str =
    "Reject dust amounts (`require(amount >= minAmount)` or `fee > 0`), round protocol fees up, \
     and guard accumulator updates (`require(increment > 0)` or carry the remainder) before \
     advancing timestamps or consuming rewards.";

pub struct ZeroTruncationDetector;

impl Detector for ZeroTruncationDetector {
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
            if function.inherited || !is_application_contract(context, function) {
                continue;
            }
            let Some(body) = function.body() else {
                continue;
            };
            let text = function_text(context, function);
            let lower = text.to_ascii_lowercase();
            let compact_body = compact(&lower);
            let mut seen = HashSet::new();

            // Pattern 1: a floor-computed fee followed by `amount - fee`.
            if function.is_exposed() && !function.is_view_or_pure() {
                for_each_expression(body, &mut |expression| {
                    let Expression::Assign(_, left, right) = expression else {
                        return;
                    };
                    let Some(name) = root_name(left).map(str::to_ascii_lowercase) else {
                        return;
                    };
                    check_fee_candidate(
                        context,
                        function,
                        &compact_body,
                        &name,
                        right,
                        &mut seen,
                        &mut findings,
                    );
                });
                for_each_variable_definition(body, &mut |variable, initializer| {
                    let Some(name) = variable
                        .name
                        .as_ref()
                        .map(|name| name.name.to_ascii_lowercase())
                    else {
                        return;
                    };
                    check_fee_candidate(
                        context,
                        function,
                        &compact_body,
                        &name,
                        initializer,
                        &mut seen,
                        &mut findings,
                    );
                });
            }

            // Pattern 2: a reward/index increment truncates to zero while the
            // timestamp is still advanced.
            if function.is_view_or_pure() || !has_timestamp_write(&lower, function) {
                continue;
            }
            let mut local_increments = Vec::<(String, Loc)>::new();
            for_each_expression(body, &mut |expression| {
                let Expression::Assign(_, left, right) = expression else {
                    return;
                };
                if !is_index_increment_expr(context, right) {
                    return;
                }
                let Some(name) = root_name(left).map(str::to_ascii_lowercase) else {
                    return;
                };
                if !is_index_name(&name) {
                    local_increments.push((name, right.loc()));
                }
            });
            for_each_variable_definition(body, &mut |variable, initializer| {
                if !is_index_increment_expr(context, initializer) {
                    return;
                }
                let Some(name) = variable
                    .name
                    .as_ref()
                    .map(|name| name.name.to_ascii_lowercase())
                else {
                    return;
                };
                if !is_index_name(&name) {
                    local_increments.push((name, initializer.loc()));
                }
            });
            for_each_expression(body, &mut |expression| {
                let (left, right) = match expression {
                    Expression::AssignAdd(_, left, right) => (left, right),
                    Expression::Assign(_, left, right) => {
                        let Expression::Add(_, _, added) = right.as_ref() else {
                            return;
                        };
                        (left, added)
                    }
                    _ => return,
                };
                let Some(index_name) = root_name(left).map(str::to_ascii_lowercase) else {
                    return;
                };
                if !is_index_name(&index_name) {
                    return;
                }
                let Some(right_text) = expression_text(context, right) else {
                    return;
                };
                let increment_name = root_name(right).map(str::to_ascii_lowercase);
                let direct = is_index_increment_text(&right_text.to_ascii_lowercase());
                let local = increment_name
                    .as_ref()
                    .is_some_and(|name| local_increments.iter().any(|(local, _)| local == name));
                if !direct && !local {
                    return;
                }
                let guard_name = increment_name
                    .filter(|name| local_increments.iter().any(|(local, _)| local == name))
                    .unwrap_or_else(|| index_name.clone());
                if has_index_guard(&compact_body, &guard_name) {
                    return;
                }
                let Some((start, _)) = source::loc_span(right.loc()) else {
                    return;
                };
                if !seen.insert(start) {
                    return;
                }
                findings.push(
                    context
                        .finding(
                            RULE_ID,
                            TITLE,
                            Severity::Medium,
                            format!(
                                "`{}` updates `{index_name}` with a truncated reward/supply \
                                 division and then advances the reward timestamp. When the \
                                 increment rounds to zero, the reward is consumed while no index \
                                 growth is recorded.",
                                function.display_name
                            ),
                            RECOMMENDATION,
                            right.loc(),
                        )
                        .with_confidence(Confidence::Medium),
                );
            });
        }

        findings
    }
}

fn check_fee_candidate(
    context: &AnalysisContext,
    function: &FunctionInfo,
    compact_body: &str,
    name: &str,
    right: &Expression,
    seen: &mut HashSet<usize>,
    findings: &mut Vec<Finding>,
) {
    if !is_fee_name(name) || !is_floor_fee(context, right) {
        return;
    }
    let Some(rhs_text) = expression_text(context, right) else {
        return;
    };
    let rhs = compact(&rhs_text.to_ascii_lowercase());
    if !rhs.contains("amount") {
        return;
    }
    if !transfers_amount_minus_fee(compact_body, name) {
        return;
    }
    if has_fee_guard(compact_body, name) {
        return;
    }
    let Some((start, _)) = source::loc_span(right.loc()) else {
        return;
    };
    if !seen.insert(start) {
        return;
    }
    findings.push(
        context
            .finding(
                RULE_ID,
                TITLE,
                Severity::Medium,
                format!(
                    "`{}` computes `{name}` with floor division and pays out `amount - {name}` \
                     without a minimum-amount or non-zero-fee guard. Splitting a withdrawal into \
                     dust transactions makes the fee round to zero and bypasses protocol revenue.",
                    function.display_name
                ),
                RECOMMENDATION,
                right.loc(),
            )
            .with_confidence(Confidence::Medium),
    );
}

fn is_application_contract(context: &AnalysisContext, function: &FunctionInfo) -> bool {
    function
        .contract_index
        .and_then(|index| context.contracts.get(index))
        .is_some_and(|contract| contract.kind == ContractKind::Contract)
}

fn is_fee_name(name: &str) -> bool {
    name.contains("fee") || name.contains("commission")
}

fn is_floor_fee(context: &AnalysisContext, expression: &Expression) -> bool {
    match expression {
        Expression::Divide(_, numerator, denominator) => {
            let numerator = expression_text(context, numerator).unwrap_or_default();
            let denominator = expression_text(context, denominator).unwrap_or_default();
            let lower = format!("{numerator}/{denominator}").to_ascii_lowercase();
            lower.contains("amount")
                && (lower.contains("10000")
                    || lower.contains("1e4")
                    || lower.contains("1e18")
                    || lower.contains("100000")
                    || lower.contains("feebps")
                    || lower.contains("feerate"))
        }
        Expression::FunctionCall(_, callee, args) => {
            let Some(name) = called_name(callee) else {
                return false;
            };
            if !name.eq_ignore_ascii_case("mulDiv") || args.len() < 3 {
                return false;
            }
            let text = expression_text(context, expression).unwrap_or_default();
            let lower = text.to_ascii_lowercase();
            lower.contains("amount")
                && (lower.contains("10000")
                    || lower.contains("1e4")
                    || lower.contains("1e18")
                    || lower.contains("feebps")
                    || lower.contains("feerate"))
        }
        Expression::Parenthesis(_, inner) => is_floor_fee(context, inner),
        _ => false,
    }
}

fn transfers_amount_minus_fee(compact: &str, fee_name: &str) -> bool {
    let has_transfer = compact.contains("transfer")
        || compact.contains("safetransfer")
        || compact.contains("send");
    let fee_name = fee_name.to_ascii_lowercase();
    has_transfer
        && (compact.contains(&format!("amount-{fee_name}"))
            || compact.contains(&format!("amount - {fee_name}"))
            || compact.contains(&format!("amount-{fee_name}")))
}

fn has_fee_guard(compact: &str, fee_name: &str) -> bool {
    compact.contains("minamount")
        || compact.contains("min_amount")
        || compact.contains("amount>=")
        || compact.contains(&format!("{fee_name}>0"))
        || compact.contains(&format!("{fee_name}!=0"))
        || compact.contains("muldivup")
        || compact.contains("ceil")
        || compact.contains("rounding.up")
        || compact.contains("rounding.ceil")
}

fn is_index_name(name: &str) -> bool {
    name.contains("index")
        || name.contains("acc")
        || name.contains("rewardper")
        || name.contains("rate")
        || name.contains("pricepershare")
}

fn is_index_increment_expr(context: &AnalysisContext, expression: &Expression) -> bool {
    expression_text(context, expression)
        .is_some_and(|text| is_index_increment_text(&text.to_ascii_lowercase()))
}

fn is_index_increment_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let reward_like = ["reward", "emission", "profit", "yield"]
        .iter()
        .any(|needle| lower.contains(needle));
    let supply_like = [
        "totalsupply",
        "totalshares",
        "totalstaked",
        "supply",
        "staked",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    lower.contains('/') && reward_like && supply_like
}

fn has_timestamp_write(lower: &str, function: &FunctionInfo) -> bool {
    let timestamp_name = [
        "lastupdatetimestamp",
        "lastupdate",
        "updatedat",
        "lastrewardtime",
        "lasttime",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    let timestamp_write = function.state_writes.iter().any(|access| {
        let name = access.name.to_ascii_lowercase();
        ["lastupdate", "updatedat", "lasttime", "timestamp"]
            .iter()
            .any(|needle| name.contains(needle))
    });
    (timestamp_name || timestamp_write) && lower.contains("block.timestamp")
}

fn has_index_guard(compact: &str, variable: &str) -> bool {
    let variable = variable.to_ascii_lowercase();
    compact.contains(&format!("require({variable}>0"))
        || compact.contains(&format!("require({variable}!=0"))
        || compact.contains(&format!("if({variable}==0"))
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

fn visit_expression_tree(expression: &Expression, visit: &mut impl FnMut(&Expression)) {
    visit(expression);
    for_each_expr_child(expression, &mut |child| visit_expression_tree(child, visit));
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::ZeroTruncationDetector;
    use crate::detector::{Confidence, Detector};
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("source must parse");
        AnalysisContext::new(
            PathBuf::from("truncation.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_dust_fee_bypass() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 { function transfer(address, uint256) external returns (bool); }
            contract FeeVault {
                IERC20 public token;
                uint256 public feeBps = 30;
                function withdraw(uint256 amount) external {
                    uint256 fee = amount * feeBps / 10000;
                    token.transfer(msg.sender, amount - fee);
                }
            }
        "#;
        let findings = ZeroTruncationDetector.check(&context(source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].confidence, Confidence::Medium);
        assert!(findings[0].description.contains("fee"));
    }

    #[test]
    fn accepts_minimum_amount_guard() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 { function transfer(address, uint256) external returns (bool); }
            contract FeeVault {
                IERC20 public token;
                uint256 public feeBps = 30;
                uint256 public minAmount = 1000;
                function withdraw(uint256 amount) external {
                    require(amount >= minAmount, "dust");
                    uint256 fee = amount * feeBps / 10000;
                    token.transfer(msg.sender, amount - fee);
                }
            }
        "#;
        assert!(ZeroTruncationDetector.check(&context(source)).is_empty());
    }

    #[test]
    fn flags_zero_truncated_index_update() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Staking {
                uint256 public index;
                uint256 public totalSupply;
                uint256 public lastUpdateTimestamp;
                function update(uint256 reward) external {
                    index += (reward * 1e18) / totalSupply;
                    lastUpdateTimestamp = block.timestamp;
                }
            }
        "#;
        let findings = ZeroTruncationDetector.check(&context(source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].description.contains("index"));
    }

    #[test]
    fn accepts_guarded_index_increment() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Staking {
                uint256 public index;
                uint256 public totalSupply;
                uint256 public lastUpdateTimestamp;
                function update(uint256 reward) external {
                    uint256 increment = (reward * 1e18) / totalSupply;
                    require(increment > 0, "dust");
                    index += increment;
                    lastUpdateTimestamp = block.timestamp;
                }
            }
        "#;
        let findings = ZeroTruncationDetector.check(&context(source));
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn skips_library_contracts() {
        let source = r#"
            pragma solidity ^0.8.20;
            library FeeMath {
                function withdraw(uint256 amount) external pure returns (uint256) {
                    return amount - amount * 30 / 10000;
                }
            }
        "#;
        assert!(ZeroTruncationDetector.check(&context(source)).is_empty());
    }
}
