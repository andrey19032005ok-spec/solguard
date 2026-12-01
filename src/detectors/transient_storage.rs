//! SOL-131: transient storage written in a public function without a final clear.
//!
//! EIP-1153 transient storage lives for the whole transaction. A public method
//! that writes a slot and leaves it set can leak state into a later call in the
//! same transaction, especially through a multicall/batch entry point.

use std::collections::{HashMap, HashSet};

use solang_parser::pt::{Loc, Statement, YulBlock, YulExpression, YulStatement};

use crate::ast::for_each_statement;
use crate::detector::{Detector, Finding, Severity};
use crate::sema::AnalysisContext;
use crate::source;

const RULE_ID: &str = "SOL-131";
const RULE_NAME: &str = "transient-storage-not-cleared";
const TITLE: &str = "Transient storage not cleared";
const RECOMMENDATION: &str =
    "Clear every transient slot before returning (`tstore(slot, 0)`), preferably in a single \
     assembly block at the end of the function or in a `finally`-style path. Do not rely on \
     callers or a multicall wrapper to reset transient state.";

pub struct TransientStorageNotClearedDetector;

impl Detector for TransientStorageNotClearedDetector {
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

        for (index, function) in context.functions.iter().enumerate() {
            if function.inherited || !function.is_exposed() || function.is_view_or_pure() {
                continue;
            }
            let mut writes = Vec::new();
            let mut visited = HashSet::new();
            collect_function_writes(context, index, &context.source, &mut writes, &mut visited);
            if writes.is_empty() {
                continue;
            }
            writes.sort_by_key(|write| write.start);

            let mut last_by_slot = HashMap::<String, &TransientWrite>::new();
            for write in &writes {
                last_by_slot.insert(write.slot.clone(), write);
            }
            let mut slots = last_by_slot.keys().cloned().collect::<Vec<_>>();
            slots.sort();
            for slot in slots {
                let write = last_by_slot[&slot];
                if write.zero {
                    continue;
                }
                findings.push(context.finding(
                    RULE_ID,
                    TITLE,
                    Severity::High,
                    format!(
                        "`{}` writes transient slot `{}` with `tstore` and never clears it. The \
                         slot survives until the end of the transaction, so a later call in a \
                         multicall/batch can observe or overwrite stale transient state.",
                        function.display_name, slot
                    ),
                    RECOMMENDATION,
                    write.loc,
                ));
            }
        }

        findings
    }
}

#[derive(Debug, Clone)]
struct TransientWrite {
    slot: String,
    loc: Loc,
    start: usize,
    zero: bool,
}

fn collect_yul_block(block: &YulBlock, source_text: &str, writes: &mut Vec<TransientWrite>) {
    for statement in &block.statements {
        collect_yul_statement(statement, source_text, writes);
    }
}

fn collect_function_writes(
    context: &AnalysisContext,
    index: usize,
    source_text: &str,
    writes: &mut Vec<TransientWrite>,
    visited: &mut HashSet<usize>,
) {
    if !visited.insert(index) {
        return;
    }
    let Some(function) = context.function(index) else {
        return;
    };
    if !function.inherited {
        if let Some(body) = function.body() {
            for_each_statement(body, &mut |statement| {
                if let Statement::Assembly { block, .. } = statement {
                    collect_yul_block(block, source_text, writes);
                }
            });
        }
    }
    for callee in context.call_graph.callees(index) {
        collect_function_writes(context, *callee, source_text, writes, visited);
    }
}

fn collect_yul_statement(
    statement: &YulStatement,
    source_text: &str,
    writes: &mut Vec<TransientWrite>,
) {
    match statement {
        YulStatement::Assign(_, _, value) => collect_yul_expression(value, source_text, writes),
        YulStatement::VariableDeclaration(_, _, Some(value)) => {
            collect_yul_expression(value, source_text, writes)
        }
        YulStatement::If(_, condition, block) => {
            collect_yul_expression(condition, source_text, writes);
            collect_yul_block(block, source_text, writes);
        }
        YulStatement::For(yul_for) => {
            collect_yul_block(&yul_for.init_block, source_text, writes);
            collect_yul_expression(&yul_for.condition, source_text, writes);
            collect_yul_block(&yul_for.post_block, source_text, writes);
            collect_yul_block(&yul_for.execution_block, source_text, writes);
        }
        YulStatement::Switch(yul_switch) => {
            collect_yul_expression(&yul_switch.condition, source_text, writes);
            for case in &yul_switch.cases {
                match case {
                    solang_parser::pt::YulSwitchOptions::Case(_, value, block) => {
                        collect_yul_expression(value, source_text, writes);
                        collect_yul_block(block, source_text, writes);
                    }
                    solang_parser::pt::YulSwitchOptions::Default(_, block) => {
                        collect_yul_block(block, source_text, writes)
                    }
                }
            }
            if let Some(solang_parser::pt::YulSwitchOptions::Default(_, block)) =
                &yul_switch.default
            {
                collect_yul_block(block, source_text, writes);
            }
        }
        YulStatement::Block(block) => collect_yul_block(block, source_text, writes),
        YulStatement::FunctionDefinition(function) => {
            collect_yul_block(&function.body, source_text, writes)
        }
        YulStatement::FunctionCall(call) => collect_yul_call(call, source_text, writes),
        YulStatement::VariableDeclaration(_, _, None)
        | YulStatement::Leave(_)
        | YulStatement::Break(_)
        | YulStatement::Continue(_)
        | YulStatement::Error(_) => {}
    }
}

fn collect_yul_expression(
    expression: &YulExpression,
    source_text: &str,
    writes: &mut Vec<TransientWrite>,
) {
    match expression {
        YulExpression::FunctionCall(call) => collect_yul_call(call, source_text, writes),
        YulExpression::SuffixAccess(_, base, _) => {
            collect_yul_expression(base, source_text, writes)
        }
        _ => {}
    }
}

fn collect_yul_call(
    call: &solang_parser::pt::YulFunctionCall,
    source_text: &str,
    writes: &mut Vec<TransientWrite>,
) {
    if call.id.name == "tstore" {
        if let (Some(slot), Some(value)) = (call.arguments.first(), call.arguments.get(1)) {
            let slot = yul_text(source_text, slot).unwrap_or_else(|| "<unknown>".to_owned());
            let value = yul_text(source_text, value).unwrap_or_default();
            writes.push(TransientWrite {
                slot: slot.split_whitespace().collect::<String>(),
                loc: call.loc,
                start: source::loc_span(call.loc)
                    .map(|(start, _)| start)
                    .unwrap_or(0),
                zero: is_zero_yul_text(&value),
            });
        }
    }
    for argument in &call.arguments {
        collect_yul_expression(argument, source_text, writes);
    }
}

fn yul_text(source_text: &str, expression: &YulExpression) -> Option<String> {
    let loc = match expression {
        YulExpression::BoolLiteral(loc, _, _)
        | YulExpression::NumberLiteral(loc, _, _, _)
        | YulExpression::HexNumberLiteral(loc, _, _)
        | YulExpression::SuffixAccess(loc, _, _) => *loc,
        YulExpression::HexStringLiteral(literal, _) => literal.loc,
        YulExpression::StringLiteral(literal, _) => literal.loc,
        YulExpression::Variable(identifier) => identifier.loc,
        YulExpression::FunctionCall(call) => call.loc,
    };
    let (start, end) = source::loc_span(loc)?;
    source_text
        .get(start..end)
        .map(|text| text.trim().to_owned())
}

fn is_zero_yul_text(value: &str) -> bool {
    let value = value.trim();
    value == "0"
        || value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))
            .is_some_and(|hex| !hex.is_empty() && hex.chars().all(|character| character == '0'))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use solang_parser::parse;

    use super::TransientStorageNotClearedDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("source must parse");
        AnalysisContext::new(
            PathBuf::from("transient.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_uncleared_slot_and_accepts_reset() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Batch {
                function set() external {
                    assembly { tstore(0, 1) }
                }
                function setAndClear() external {
                    assembly {
                        tstore(0, 1)
                        tstore(0, 0)
                    }
                }
            }
        "#;
        let findings = TransientStorageNotClearedDetector.check(&context(source));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SOL-131");
        assert_eq!(findings[0].severity, crate::detector::Severity::High);
    }

    #[test]
    fn ignores_internal_and_cleared_writes() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Batch {
                function _internalSet() internal {
                    assembly { tstore(0, 1) }
                }
                function publicClear() external {
                    assembly {
                        tstore(1, 1)
                        tstore(1, 0)
                    }
                }
            }
        "#;
        assert!(TransientStorageNotClearedDetector
            .check(&context(source))
            .is_empty());
    }

    #[test]
    fn follows_internal_tstore_helpers_from_public_entrypoints() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Batch {
                function publicViaHelper() external {
                    _set();
                }
                function _set() internal {
                    assembly { tstore(2, 1) }
                }
            }
        "#;
        assert_eq!(
            TransientStorageNotClearedDetector
                .check(&context(source))
                .len(),
            1
        );
    }
}
