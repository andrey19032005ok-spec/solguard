//! SOL-150: AST/Yul detection of dirty upper bits written into narrow types.
//!
//! Replaces the old regex heuristic `ASSEMBLY_NARROW_TYPE`. The pass follows
//! Yul local values and only reports a narrowing assignment when the value
//! demonstrably comes from `calldataload`/`mload` without a sufficient
//! `and`/`shr`/`signextend`/`byte` mask.

use std::collections::HashMap;

use solang_parser::pt::{Loc, Statement, YulBlock, YulExpression, YulStatement, YulSwitchOptions};

use crate::ast::for_each_statement;
use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::{render_type, AnalysisContext};

const RULE_ID: &str = "SOL-150";
const RULE_NAME: &str = "assembly-narrow-type-dirty-bits";
const TITLE: &str = "Assembly narrowing without upper-bit mask";
const RECOMMENDATION: &str =
    "Mask or shift loaded values to the destination width before assigning them to \
     `uint8`/`uint16`/`uint32`/`intN`/`bool`/`address` (`and(x, 0xff...)`, `shr`, `signextend`, \
     or `byte`). Do not rely on implicit Solidity narrowing of an unmasked `calldataload`/`mload`.";

pub struct YulNarrowTypeDetector;

impl Detector for YulNarrowTypeDetector {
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
        let solidity_widths = solidity_widths(context);
        for function in &context.functions {
            if function.inherited {
                continue;
            }
            let Some(body) = function.body() else {
                continue;
            };
            let mut widths = HashMap::new();
            let mut loads = HashMap::new();
            for parameter in &function.params {
                if let (Some(name), Some(width)) =
                    (&parameter.name, narrow_width(&parameter.type_name))
                {
                    widths.insert(name.clone(), width);
                }
            }
            let mut reported = false;
            for_each_statement(body, &mut |statement| {
                if reported {
                    return;
                }
                let Statement::Assembly { block, .. } = statement else {
                    return;
                };
                walk_block(
                    block,
                    &solidity_widths,
                    &mut widths,
                    &mut loads,
                    &mut |loc, target, source| {
                        if reported {
                            return;
                        }
                        reported = true;
                        findings.push(
                            context
                                .finding(
                                    RULE_ID,
                                    TITLE,
                                    Severity::Medium,
                                    format!(
                                        "`{}` writes an unmasked `{source}` load into the narrow \
                                         variable `{target}`. The upper bits stay dirty and later \
                                         Solidity narrowing can truncate or corrupt the value.",
                                        function.display_name
                                    ),
                                    RECOMMENDATION,
                                    loc,
                                )
                                .with_confidence(Confidence::High),
                        );
                    },
                );
            });
        }
        findings
    }
}

fn solidity_widths(context: &AnalysisContext) -> HashMap<String, u16> {
    let mut widths = HashMap::new();
    for variable in &context.state_variables {
        if let Some(width) = narrow_width(&variable.type_name) {
            widths.insert(variable.name.clone(), width);
        }
    }
    for function in &context.functions {
        for parameter in &function.params {
            if let (Some(name), Some(width)) = (&parameter.name, narrow_width(&parameter.type_name))
            {
                widths.insert(name.clone(), width);
            }
        }
        let Some(body) = function.body() else {
            continue;
        };
        for_each_statement(body, &mut |statement| {
            let Statement::VariableDefinition(_, declaration, _) = statement else {
                return;
            };
            let type_name = render_type(&declaration.ty);
            let Some(width) = narrow_width(&type_name) else {
                return;
            };
            if let Some(name) = &declaration.name {
                widths.insert(name.name.clone(), width);
            }
        });
    }
    widths
}

fn narrow_width(type_name: &str) -> Option<u16> {
    let lower = type_name.trim().to_ascii_lowercase();
    match lower.as_str() {
        "bool" => return Some(1),
        "address" | "address payable" => return Some(160),
        _ => {}
    }
    if let Some(bits) = lower
        .strip_prefix('u')
        .and_then(|rest| rest.strip_prefix("int"))
    {
        let bits = bits.parse::<u16>().ok()?;
        return (bits < 256).then_some(bits);
    }
    if let Some(bits) = lower.strip_prefix("int") {
        let bits = bits.parse::<u16>().ok()?;
        return (bits < 256).then_some(bits);
    }
    if let Some(bytes) = lower.strip_prefix("bytes") {
        let bytes = bytes.parse::<u16>().ok()?;
        return (bytes < 32 && bytes > 0).then_some(bytes * 8);
    }
    None
}

#[derive(Debug, Clone, Copy, Default)]
struct YulValue {
    width: Option<u16>,
    from_load: bool,
}

fn walk_block(
    block: &YulBlock,
    solidity_widths: &HashMap<String, u16>,
    widths: &mut HashMap<String, u16>,
    loads: &mut HashMap<String, bool>,
    report: &mut impl FnMut(Loc, &str, &str),
) {
    for statement in &block.statements {
        walk_statement(statement, solidity_widths, widths, loads, report);
    }
}

fn walk_statement(
    statement: &YulStatement,
    solidity_widths: &HashMap<String, u16>,
    widths: &mut HashMap<String, u16>,
    loads: &mut HashMap<String, bool>,
    report: &mut impl FnMut(Loc, &str, &str),
) {
    match statement {
        YulStatement::Assign(_, targets, value) => {
            let assigned = yul_value(value, widths, loads, solidity_widths);
            for target in targets {
                let YulExpression::Variable(identifier) = target else {
                    continue;
                };
                let name = identifier.name.as_str();
                if let Some(target_width) = solidity_widths.get(name).copied() {
                    if assigned.from_load
                        && assigned.width.map_or(true, |width| width > target_width)
                    {
                        report(identifier.loc, name, load_name(value));
                    }
                }
                if let Some(width) = assigned.width {
                    widths.insert(name.to_owned(), width);
                } else {
                    widths.remove(name);
                }
                loads.insert(name.to_owned(), assigned.from_load);
            }
        }
        YulStatement::VariableDeclaration(_, names, Some(value)) => {
            let assigned = yul_value(value, widths, loads, solidity_widths);
            for name in names {
                if let Some(width) = assigned.width {
                    widths.insert(name.id.name.clone(), width);
                } else {
                    widths.remove(&name.id.name);
                }
                loads.insert(name.id.name.clone(), assigned.from_load);
            }
        }
        YulStatement::VariableDeclaration(_, _, None) => {}
        YulStatement::If(_, condition, block) => {
            walk_expression(condition, solidity_widths, widths, loads, report);
            let mut branch_widths = widths.clone();
            let mut branch_loads = loads.clone();
            walk_block(
                block,
                solidity_widths,
                &mut branch_widths,
                &mut branch_loads,
                report,
            );
        }
        YulStatement::For(yul_for) => {
            let mut loop_widths = widths.clone();
            let mut loop_loads = loads.clone();
            walk_block(
                &yul_for.init_block,
                solidity_widths,
                &mut loop_widths,
                &mut loop_loads,
                report,
            );
            walk_expression(
                &yul_for.condition,
                solidity_widths,
                &mut loop_widths,
                &mut loop_loads,
                report,
            );
            walk_block(
                &yul_for.post_block,
                solidity_widths,
                &mut loop_widths,
                &mut loop_loads,
                report,
            );
            walk_block(
                &yul_for.execution_block,
                solidity_widths,
                &mut loop_widths,
                &mut loop_loads,
                report,
            );
        }
        YulStatement::Switch(yul_switch) => {
            walk_expression(
                &yul_switch.condition,
                solidity_widths,
                widths,
                loads,
                report,
            );
            for case in &yul_switch.cases {
                match case {
                    YulSwitchOptions::Case(_, value, block) => {
                        walk_expression(value, solidity_widths, widths, loads, report);
                        let mut case_widths = widths.clone();
                        let mut case_loads = loads.clone();
                        walk_block(
                            block,
                            solidity_widths,
                            &mut case_widths,
                            &mut case_loads,
                            report,
                        );
                    }
                    YulSwitchOptions::Default(_, block) => {
                        let mut case_widths = widths.clone();
                        let mut case_loads = loads.clone();
                        walk_block(
                            block,
                            solidity_widths,
                            &mut case_widths,
                            &mut case_loads,
                            report,
                        );
                    }
                }
            }
            if let Some(YulSwitchOptions::Default(_, block)) = &yul_switch.default {
                let mut case_widths = widths.clone();
                let mut case_loads = loads.clone();
                walk_block(
                    block,
                    solidity_widths,
                    &mut case_widths,
                    &mut case_loads,
                    report,
                );
            }
        }
        YulStatement::Block(block) => walk_block(block, solidity_widths, widths, loads, report),
        YulStatement::FunctionDefinition(function) => {
            let mut function_widths = widths.clone();
            let mut function_loads = loads.clone();
            for parameter in &function.params {
                function_widths.remove(&parameter.id.name);
                function_loads.remove(&parameter.id.name);
            }
            walk_block(
                &function.body,
                solidity_widths,
                &mut function_widths,
                &mut function_loads,
                report,
            );
        }
        YulStatement::FunctionCall(call) => walk_call(call, solidity_widths, widths, loads, report),
        YulStatement::Leave(_)
        | YulStatement::Break(_)
        | YulStatement::Continue(_)
        | YulStatement::Error(_) => {}
    }
}

fn walk_expression(
    expression: &YulExpression,
    solidity_widths: &HashMap<String, u16>,
    widths: &mut HashMap<String, u16>,
    loads: &mut HashMap<String, bool>,
    report: &mut impl FnMut(Loc, &str, &str),
) {
    if let YulExpression::FunctionCall(call) = expression {
        walk_call(call, solidity_widths, widths, loads, report);
    }
}

fn walk_call(
    call: &solang_parser::pt::YulFunctionCall,
    solidity_widths: &HashMap<String, u16>,
    widths: &mut HashMap<String, u16>,
    loads: &mut HashMap<String, bool>,
    report: &mut impl FnMut(Loc, &str, &str),
) {
    for argument in &call.arguments {
        walk_expression(argument, solidity_widths, widths, loads, report);
    }
}

fn yul_value(
    expression: &YulExpression,
    widths: &HashMap<String, u16>,
    loads: &HashMap<String, bool>,
    solidity_widths: &HashMap<String, u16>,
) -> YulValue {
    match expression {
        YulExpression::BoolLiteral(_, value, _) => YulValue {
            width: Some(u16::from(*value)),
            from_load: false,
        },
        YulExpression::NumberLiteral(_, value, exponent, _) => {
            let _ = exponent;
            YulValue {
                width: literal_width(value),
                from_load: false,
            }
        }
        YulExpression::HexNumberLiteral(_, value, _) => YulValue {
            width: literal_width(value),
            from_load: false,
        },
        YulExpression::Variable(identifier) => YulValue {
            width: widths
                .get(&identifier.name)
                .copied()
                .or_else(|| solidity_widths.get(&identifier.name).copied()),
            from_load: loads.get(&identifier.name).copied().unwrap_or(false),
        },
        YulExpression::FunctionCall(call) => call_value(call, widths, loads, solidity_widths),
        YulExpression::SuffixAccess(..)
        | YulExpression::HexStringLiteral(..)
        | YulExpression::StringLiteral(..) => YulValue::default(),
    }
}

fn call_value(
    call: &solang_parser::pt::YulFunctionCall,
    widths: &HashMap<String, u16>,
    loads: &HashMap<String, bool>,
    solidity_widths: &HashMap<String, u16>,
) -> YulValue {
    let name = call.id.name.as_str();
    match name {
        "calldataload" | "mload" => YulValue {
            width: None,
            from_load: true,
        },
        "and" => {
            let left = call
                .arguments
                .first()
                .map(|value| yul_value(value, widths, loads, solidity_widths))
                .unwrap_or_default();
            let right = call
                .arguments
                .get(1)
                .map(|value| yul_value(value, widths, loads, solidity_widths))
                .unwrap_or_default();
            let width = match call.arguments.get(1).and_then(literal_width_value) {
                Some(mask) => Some(mask),
                None => match (left.width, right.width) {
                    (Some(left), Some(right)) => Some(left.min(right)),
                    _ => None,
                },
            };
            YulValue {
                width,
                from_load: left.from_load || right.from_load,
            }
        }
        "shr" => {
            let shift = call.arguments.first().and_then(literal_u16).unwrap_or(256);
            let inner = call
                .arguments
                .get(1)
                .map(|value| yul_value(value, widths, loads, solidity_widths))
                .unwrap_or_default();
            let width = 256u16.saturating_sub(shift);
            YulValue {
                width: Some(inner.width.map_or(width, |inner| inner.min(width))),
                from_load: inner.from_load,
            }
        }
        "signextend" => {
            let bytes = call
                .arguments
                .first()
                .and_then(literal_u16)
                .map_or(32, |value| value.saturating_add(1));
            let inner = call
                .arguments
                .get(1)
                .map(|value| yul_value(value, widths, loads, solidity_widths))
                .unwrap_or_default();
            YulValue {
                width: Some(bytes.saturating_mul(8)),
                from_load: inner.from_load,
            }
        }
        "byte" => {
            let inner = call
                .arguments
                .get(1)
                .map(|value| yul_value(value, widths, loads, solidity_widths))
                .unwrap_or_default();
            YulValue {
                width: Some(8),
                from_load: inner.from_load,
            }
        }
        "call" | "staticcall" | "delegatecall" => YulValue {
            width: Some(1),
            from_load: false,
        },
        "iszero" | "lt" | "gt" | "eq" | "slt" | "sgt" => YulValue {
            width: Some(1),
            from_load: call
                .arguments
                .iter()
                .any(|argument| yul_value(argument, widths, loads, solidity_widths).from_load),
        },
        "or" | "xor" => {
            let left = call
                .arguments
                .first()
                .map(|value| yul_value(value, widths, loads, solidity_widths))
                .unwrap_or_default();
            let right = call
                .arguments
                .get(1)
                .map(|value| yul_value(value, widths, loads, solidity_widths))
                .unwrap_or_default();
            YulValue {
                width: match (left.width, right.width) {
                    (Some(left), Some(right)) => Some(left.max(right)),
                    _ => None,
                },
                from_load: left.from_load || right.from_load,
            }
        }
        "add" | "sub" | "mul" | "div" | "mod" | "exp" | "not" | "shl" => YulValue {
            width: None,
            from_load: call
                .arguments
                .iter()
                .any(|argument| yul_value(argument, widths, loads, solidity_widths).from_load),
        },
        _ => YulValue::default(),
    }
}

fn literal_width_value(expression: &YulExpression) -> Option<u16> {
    match expression {
        YulExpression::NumberLiteral(_, value, _, _)
        | YulExpression::HexNumberLiteral(_, value, _) => literal_width(value),
        _ => None,
    }
}

fn literal_u16(expression: &YulExpression) -> Option<u16> {
    let YulExpression::NumberLiteral(_, value, _, _) = expression else {
        return None;
    };
    value.parse::<u16>().ok()
}

fn literal_width(value: &str) -> Option<u16> {
    let value = value.trim();
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        let digits = hex.trim_start_matches('0');
        if digits.is_empty() {
            return Some(0);
        }
        let bits = digits.len().saturating_mul(4);
        let leading = digits
            .chars()
            .next()
            .and_then(|character| character.to_digit(16))
            .map_or(0, |digit| 32 - digit.leading_zeros());
        return (bits.saturating_sub(4) + leading as usize).try_into().ok();
    }
    let decimal = value.replace('_', "");
    let parsed = decimal.parse::<u128>().ok()?;
    (128 - parsed.leading_zeros()).try_into().ok()
}

fn load_name(expression: &YulExpression) -> &'static str {
    if let YulExpression::FunctionCall(call) = expression {
        if call.id.name == "calldataload" {
            return "calldataload";
        }
        if call.id.name == "mload" {
            return "mload";
        }
    }
    "calldata/memory"
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::YulNarrowTypeDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = solang_parser::parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("assembly.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_unmasked_load_into_narrow_variable() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Assembly {
                uint16 public value;
                function f() external {
                    assembly {
                        value := calldataload(4)
                    }
                }
            }
        "#;
        let findings = YulNarrowTypeDetector.check(&context(source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule_id, "SOL-150");
        assert!(findings[0].description.contains("value"));
    }

    #[test]
    fn flags_unmasked_load_through_yul_local() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Assembly {
                uint8 public value;
                function f() external {
                    assembly {
                        let word := calldataload(4)
                        let low := word
                        value := low
                    }
                }
            }
        "#;
        assert_eq!(YulNarrowTypeDetector.check(&context(source)).len(), 1);
    }

    #[test]
    fn accepts_sufficient_masks_and_v4_style_state_unpacking() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Assembly {
                uint160 internal sqrtPriceX96;
                int24 internal tick;
                uint24 internal protocolFee;
                bool internal success;
                uint16 public maskedValue;
                function safe(uint256 data) external {
                    assembly {
                        sqrtPriceX96 := and(data, 0xffffffffffffffffffffffffffffffffffffffff)
                        tick := signextend(2, shr(160, data))
                        protocolFee := and(shr(184, data), 0xFFFFFF)
                        success := call(gas(), address(), 0, 0, 0, 0, 0)
                    }
                }
                function masked() external {
                    assembly {
                        maskedValue := and(calldataload(4), 0xffff)
                    }
                }
            }
        "#;
        assert!(YulNarrowTypeDetector.check(&context(source)).is_empty());
    }
}
