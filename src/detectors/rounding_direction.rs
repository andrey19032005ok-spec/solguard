//! SOL-141: protocol-favouring rounding direction in share/asset math.
//!
//! Outputs (assets or newly minted shares) must round down; required inputs
//! (assets paid or shares burned) must round up. Math libraries are skipped.

use std::collections::HashSet;

use solang_parser::pt::{CodeLocation, Expression, Loc};

use crate::ast::{for_each_expr_child, for_each_statement, for_each_statement_expression};
use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::{AnalysisContext, ContractKind, FunctionInfo};
use crate::source;

const RULE_ID: &str = "SOL-141";
const RULE_NAME: &str = "wrong-rounding-direction";
const TITLE: &str = "Wrong rounding direction in share or asset math";
const RECOMMENDATION: &str =
    "Round protocol-favouring values up when the user must pay assets or burn shares \
     (`withdraw`, `mint`, exact-output swaps, debt repayment) and down when the protocol pays \
     assets or mints shares (`deposit`, `redeem`, exact-input swaps). Use `mulDivUp`/\
     `mulDivDown` or an explicit `Math.Rounding` mode instead of bare division.";

pub struct WrongRoundingDirectionDetector;

impl Detector for WrongRoundingDirectionDetector {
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
            let side = function_side(function);
            if side == Side::Neutral {
                continue;
            }
            let text = function_text(context, function);
            let lower = text.to_ascii_lowercase();
            let sensitive = sensitive_spans(body);
            let mut seen = HashSet::new();

            for_each_expression(body, &mut |expression| {
                let Some((direction, helper)) = explicit_rounding(context, expression) else {
                    return;
                };
                if !is_within(context, expression.loc(), &sensitive) {
                    return;
                }
                if covered_by_sol132(function, direction) {
                    return;
                }
                let wrong = match side {
                    Side::Output => direction == RoundingDirection::Up,
                    Side::Input => direction == RoundingDirection::Down,
                    Side::Neutral => false,
                };
                if !wrong {
                    return;
                }
                let Some((start, _)) = source::loc_span(expression.loc()) else {
                    return;
                };
                if !seen.insert(start) {
                    return;
                }
                let description = match side {
                    Side::Output => format!(
                        "`{}` rounds a value paid to the user up via `{helper}`. Assets or newly \
                         minted shares must round down; upward rounding lets the caller take more \
                         than their share.",
                        function.display_name
                    ),
                    Side::Input => format!(
                        "`{}` rounds a required payment or burned-share amount down via \
                         `{helper}`. Required inputs must round up; floor rounding lets the caller \
                         pay or burn less than the protocol is owed.",
                        function.display_name
                    ),
                    Side::Neutral => String::new(),
                };
                findings.push(
                    context
                        .finding(
                            RULE_ID,
                            TITLE,
                            Severity::High,
                            description,
                            RECOMMENDATION,
                            expression.loc(),
                        )
                        .with_confidence(Confidence::High),
                );
            });

            if side != Side::Input
                || covered_by_sol132_for_naive(function)
                || has_rounding_up(&lower)
            {
                continue;
            }
            let mut divisions = Vec::new();
            for_each_expression(body, &mut |expression| {
                if let Expression::Divide(loc, _, _) = expression {
                    divisions.push(*loc);
                }
            });
            for loc in divisions {
                if !is_within(context, loc, &sensitive) {
                    continue;
                }
                let Some((start, _)) = source::loc_span(loc) else {
                    continue;
                };
                if !seen.insert(start) {
                    continue;
                }
                findings.push(
                    context
                        .finding(
                            RULE_ID,
                            TITLE,
                            Severity::High,
                            format!(
                                "`{}` computes a required input or burned-share amount with plain \
                                 integer division. EVM division floors; use `mulDivUp`/ceil or \
                                 `+ (denominator - 1)` and check the remainder.",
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Output,
    Input,
    Neutral,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RoundingDirection {
    Up,
    Down,
}

fn is_application_contract(context: &AnalysisContext, function: &FunctionInfo) -> bool {
    function
        .contract_index
        .and_then(|index| context.contracts.get(index))
        .is_some_and(|contract| contract.kind == ContractKind::Contract)
}

fn function_side(function: &FunctionInfo) -> Side {
    let name = function.name.to_ascii_lowercase();
    if name.contains("buyexactin") {
        return Side::Output;
    }
    if name.contains("givenout")
        || name.contains("exactout")
        || name.contains("exactoutput")
        || name.contains("buyexact")
        || matches!(
            name.as_str(),
            "repay" | "borrow" | "liquidate" | "previewmint" | "withdraw" | "previewwithdraw"
        )
    {
        return Side::Input;
    }
    if name == "mint" {
        let first_param = function
            .params
            .first()
            .and_then(|parameter| parameter.name.as_deref())
            .unwrap_or_default()
            .to_ascii_lowercase();
        return if function.params.len() >= 2 || first_param.contains("share") {
            Side::Input
        } else {
            Side::Output
        };
    }
    if matches!(
        name.as_str(),
        "deposit"
            | "previewdeposit"
            | "redeem"
            | "previewredeem"
            | "burn"
            | "previewburn"
            | "addliquidity"
            | "removeliquidity"
    ) || name.starts_with("convertto")
        || name.contains("exactin")
        || name.contains("givenin")
        || name.contains("sellexact")
    {
        return Side::Output;
    }
    Side::Neutral
}

fn explicit_rounding(
    context: &AnalysisContext,
    expression: &Expression,
) -> Option<(RoundingDirection, String)> {
    let Expression::FunctionCall(_, callee, args) = expression else {
        return None;
    };
    let name = called_name(callee)?.to_ascii_lowercase();
    if matches!(
        name.as_str(),
        "muldivup" | "fullmuldivup" | "divwadup" | "rdivup" | "muldivroundingup" | "muldivceil"
    ) {
        return Some((RoundingDirection::Up, name));
    }
    if matches!(
        name.as_str(),
        "muldivdown" | "fullmuldivdown" | "divwad" | "rdivdown" | "muldivroundingdown"
    ) {
        return Some((RoundingDirection::Down, name));
    }
    if name == "muldiv" && args.len() == 4 {
        if let Some(direction) = rounding_mode(context, &args[3]) {
            return Some((direction, name));
        }
    }
    None
}

fn rounding_mode(context: &AnalysisContext, expression: &Expression) -> Option<RoundingDirection> {
    let Expression::MemberAccess(_, base, member) = expression else {
        return None;
    };
    let base_text = expression_text(context, base)?.to_ascii_lowercase();
    if !base_text.contains("rounding") {
        return None;
    }
    match member.name.to_ascii_lowercase().as_str() {
        "ceil" | "up" => Some(RoundingDirection::Up),
        "floor" | "down" => Some(RoundingDirection::Down),
        _ => None,
    }
}

fn covered_by_sol132(function: &FunctionInfo, direction: RoundingDirection) -> bool {
    let name = function.name.to_ascii_lowercase();
    (matches!(name.as_str(), "withdraw" | "previewwithdraw")
        && direction == RoundingDirection::Down)
        || (matches!(name.as_str(), "redeem" | "previewredeem")
            && direction == RoundingDirection::Up)
}

fn covered_by_sol132_for_naive(function: &FunctionInfo) -> bool {
    matches!(
        function.name.to_ascii_lowercase().as_str(),
        "withdraw" | "previewwithdraw"
    )
}

fn has_rounding_up(lower: &str) -> bool {
    lower.contains("muldivup")
        || lower.contains("divwadup")
        || lower.contains("rdivup")
        || lower.contains("ceil")
        || lower.contains("rounding.up")
        || lower.contains("rounding.ceil")
}

fn sensitive_spans(body: &solang_parser::pt::Statement) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    for_each_statement(body, &mut |statement| {
        if let solang_parser::pt::Statement::Return(_, Some(expression)) = statement {
            if let Some((start, end)) = source::loc_span(expression.loc()) {
                spans.push((start, end));
            }
        }
        if let solang_parser::pt::Statement::VariableDefinition(_, variable, Some(initializer)) =
            statement
        {
            if variable
                .name
                .as_ref()
                .is_some_and(|name| is_accounting_name(&name.name))
            {
                if let Some((start, end)) = source::loc_span(initializer.loc()) {
                    spans.push((start, end));
                }
            }
        }
        for_each_statement_expression(statement, &mut |expression| {
            collect_sensitive_spans(expression, &mut spans);
        });
    });
    spans
}

fn collect_sensitive_spans(expression: &Expression, spans: &mut Vec<(usize, usize)>) {
    match expression {
        Expression::FunctionCall(_, callee, args) => {
            if called_name(callee).is_some_and(is_sink_name) {
                for argument in args {
                    if let Some((start, end)) = source::loc_span(argument.loc()) {
                        spans.push((start, end));
                    }
                }
            }
        }
        Expression::Assign(_, left, right) if root_name(left).is_some_and(is_accounting_name) => {
            if let Some((start, end)) = source::loc_span(right.loc()) {
                spans.push((start, end));
            }
        }
        Expression::AssignAdd(_, left, right)
        | Expression::AssignSubtract(_, left, right)
        | Expression::AssignMultiply(_, left, right)
        | Expression::AssignDivide(_, left, right)
            if root_name(left).is_some_and(is_accounting_name) =>
        {
            if let Some((start, end)) = source::loc_span(right.loc()) {
                spans.push((start, end));
            }
        }
        _ => {}
    }
    for_each_expr_child(expression, &mut |child| {
        collect_sensitive_spans(child, spans)
    });
}

fn is_sink_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "_mint"
            | "mint"
            | "_burn"
            | "burn"
            | "transfer"
            | "safetransfer"
            | "transferfrom"
            | "safetransferfrom"
    )
}

fn is_accounting_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ["share", "asset", "amount", "debt", "required", "collateral"]
        .iter()
        .any(|needle| name.contains(needle))
}

fn is_within(_context: &AnalysisContext, loc: Loc, spans: &[(usize, usize)]) -> bool {
    let Some((start, end)) = source::loc_span(loc) else {
        return false;
    };
    spans
        .iter()
        .any(|(span_start, span_end)| start >= *span_start && end <= *span_end)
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

fn visit_expression_tree(expression: &Expression, visit: &mut impl FnMut(&Expression)) {
    visit(expression);
    for_each_expr_child(expression, &mut |child| visit_expression_tree(child, visit));
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::WrongRoundingDirectionDetector;
    use crate::detector::{Confidence, Detector, Severity};
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("source must parse");
        AnalysisContext::new(
            PathBuf::from("rounding.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_upward_output_rounding() {
        let source = r#"
            pragma solidity ^0.8.20;
            library Math {
                function mulDivUp(uint256 a, uint256 b, uint256 c) internal pure returns (uint256) {
                    return (a * b + c - 1) / c;
                }
            }
            contract Vault {
                uint256 supply;
                uint256 assets;
                function totalSupply() public view returns (uint256) { return supply; }
                function totalAssets() public view returns (uint256) { return assets; }
                function deposit(uint256 amount, address) external returns (uint256 shares) {
                    shares = Math.mulDivUp(amount, totalSupply(), totalAssets());
                }
            }
        "#;
        let findings = WrongRoundingDirectionDetector.check(&context(source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].confidence, Confidence::High);
        assert!(findings[0].description.contains("deposit"));
    }

    #[test]
    fn flags_downward_required_input_rounding() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Vault {
                uint256 supply;
                uint256 assets;
                function totalSupply() public view returns (uint256) { return supply; }
                function totalAssets() public view returns (uint256) { return assets; }
                function mint(uint256 shares, address receiver) external returns (uint256 requiredAssets) {
                    requiredAssets = shares * totalAssets() / totalSupply();
                    _mint(receiver, shares);
                }
                function _mint(address, uint256) internal {}
            }
        "#;
        let findings = WrongRoundingDirectionDetector.check(&context(source));
        assert!(findings
            .iter()
            .any(|finding| finding.confidence == Confidence::Medium));
    }

    #[test]
    fn accepts_protocol_favouring_rounding() {
        let source = r#"
            pragma solidity ^0.8.20;
            library Math {
                function mulDivDown(uint256 a, uint256 b, uint256 c) internal pure returns (uint256) {
                    return a * b / c;
                }
                function mulDivUp(uint256 a, uint256 b, uint256 c) internal pure returns (uint256) {
                    return (a * b + c - 1) / c;
                }
            }
            contract Vault {
                uint256 supply;
                uint256 assets;
                function totalSupply() public view returns (uint256) { return supply; }
                function totalAssets() public view returns (uint256) { return assets; }
                function deposit(uint256 amount, address) external returns (uint256 shares) {
                    shares = Math.mulDivDown(amount, totalSupply(), totalAssets());
                }
                function withdraw(uint256 amount, address, address) external returns (uint256 shares) {
                    shares = Math.mulDivUp(amount, totalSupply(), totalAssets());
                }
            }
        "#;
        assert!(WrongRoundingDirectionDetector
            .check(&context(source))
            .is_empty());
    }

    #[test]
    fn accepts_math_rounding_ceil_on_inputs_and_floor_on_outputs() {
        let source = r#"
            pragma solidity ^0.8.20;
            library Math {
                enum Rounding { Floor, Ceil, Up, Down }
                function mulDiv(uint256 a, uint256 b, uint256 c, Rounding)
                    internal pure returns (uint256)
                {
                    return a * b / c;
                }
            }
            contract Vault {
                uint256 public totalSupply;
                uint256 public totalAssets;
                function withdraw(uint256 assets) external view returns (uint256 shares) {
                    shares = Math.mulDiv(assets, totalSupply, totalAssets, Math.Rounding.Ceil);
                }
                function mint(uint256 shares) external view returns (uint256 assets) {
                    assets = Math.mulDiv(shares, totalAssets, totalSupply, Math.Rounding.Ceil);
                }
                function deposit(uint256 assets) external view returns (uint256 shares) {
                    shares = Math.mulDiv(assets, totalSupply, totalAssets, Math.Rounding.Floor);
                }
                function redeem(uint256 shares) external view returns (uint256 assets) {
                    assets = Math.mulDiv(shares, totalAssets, totalSupply, Math.Rounding.Floor);
                }
            }
        "#;
        assert!(WrongRoundingDirectionDetector
            .check(&context(source))
            .is_empty());
    }

    #[test]
    fn skips_library_contracts() {
        let source = r#"
            pragma solidity ^0.8.20;
            library Math {
                function deposit(uint256 amount) external pure returns (uint256) {
                    return amount * 2 + 1;
                }
            }
        "#;
        assert!(WrongRoundingDirectionDetector
            .check(&context(source))
            .is_empty());
    }
}
