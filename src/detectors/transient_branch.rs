//! SOL-151: transient-storage writes that can bypass their clear on an exit path.
//!
//! SOL-131 reports slots whose final write is non-zero. This pass adds the
//! control-flow case: a non-zero `tstore(slot, ...)` is followed by a `return`
//! before `tstore(slot, 0)`, or the only clear is inside a conditional branch.

use solang_parser::pt::{Loc, Statement, YulBlock, YulExpression, YulStatement, YulSwitchOptions};

use crate::ast::for_each_statement;
use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::AnalysisContext;
use crate::source;

const RULE_ID: &str = "SOL-151";
const RULE_NAME: &str = "transient-clear-bypassed-on-exit";
const TITLE: &str = "Transient storage clear bypassed on an exit path";
const RECOMMENDATION: &str =
    "Clear every transient slot on every exit path, not only in one branch: put \
     `tstore(slot, 0)` before each `return`/`leave` (or in a common epilogue) and test multicall \
     and callback paths.";

pub struct TransientBranchClearDetector;

impl Detector for TransientBranchClearDetector {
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
            let mut writes = Vec::new();
            collect_statement_writes(body, 0, &context.source, &mut writes);
            if writes.is_empty() {
                continue;
            }
            writes.sort_by_key(|write| write.start);
            let mut returns = Vec::new();
            for_each_statement(body, &mut |statement| {
                if let Statement::Return(loc, _) = statement {
                    if let Some((start, _)) = source::loc_span(*loc) {
                        returns.push(start);
                    }
                }
            });
            returns.sort_unstable();

            for write in &writes {
                if write.zero {
                    continue;
                }
                let next_clear = writes.iter().find(|candidate| {
                    candidate.slot == write.slot && candidate.zero && candidate.start > write.start
                });
                let exit_before_clear = returns.iter().any(|start| {
                    *start > write.start && next_clear.map_or(true, |clear| *start < clear.start)
                });
                let conditional_clear = next_clear.is_some_and(|clear| {
                    clear.conditional && returns.iter().any(|start| *start > clear.start)
                });
                if !exit_before_clear && !conditional_clear {
                    continue;
                }
                findings.push(
                    context
                        .finding(
                            RULE_ID,
                            TITLE,
                            Severity::High,
                            format!(
                                "`{}` writes transient slot `{}` and can return before the slot is \
                                 cleared. The next call in the same transaction (multicall, callback \
                                 or batch) observes stale transient state and may bypass a lock or \
                                 replay a one-shot flag.",
                                function.display_name, write.slot
                            ),
                            RECOMMENDATION,
                            write.loc,
                        )
                        .with_confidence(Confidence::High),
                );
                break;
            }
        }
        findings
    }
}

#[derive(Debug, Clone)]
struct TransientWrite {
    slot: String,
    zero: bool,
    conditional: bool,
    loc: Loc,
    start: usize,
}

fn collect_statement_writes(
    statement: &Statement,
    depth: usize,
    source_text: &str,
    writes: &mut Vec<TransientWrite>,
) {
    match statement {
        Statement::Block { statements, .. } => {
            for statement in statements {
                collect_statement_writes(statement, depth, source_text, writes);
            }
        }
        Statement::If(_, _, then_branch, else_branch) => {
            collect_statement_writes(then_branch, depth + 1, source_text, writes);
            if let Some(else_branch) = else_branch {
                collect_statement_writes(else_branch, depth + 1, source_text, writes);
            }
        }
        Statement::While(_, _, body) | Statement::DoWhile(_, body, _) => {
            collect_statement_writes(body, depth + 1, source_text, writes);
        }
        Statement::For(_, init, _, _, body) => {
            if let Some(init) = init {
                collect_statement_writes(init, depth, source_text, writes);
            }
            if let Some(body) = body {
                collect_statement_writes(body, depth + 1, source_text, writes);
            }
        }
        Statement::Try(_, _, returns, catches) => {
            if let Some((_, body)) = returns {
                collect_statement_writes(body, depth + 1, source_text, writes);
            }
            for catch in catches {
                match catch {
                    solang_parser::pt::CatchClause::Simple(_, _, body)
                    | solang_parser::pt::CatchClause::Named(_, _, _, body) => {
                        collect_statement_writes(body, depth + 1, source_text, writes);
                    }
                }
            }
        }
        Statement::Assembly { block, .. } => {
            collect_yul_block(block, depth, source_text, writes);
        }
        _ => {}
    }
}

fn collect_yul_block(
    block: &YulBlock,
    depth: usize,
    source_text: &str,
    writes: &mut Vec<TransientWrite>,
) {
    for statement in &block.statements {
        collect_yul_statement(statement, depth, source_text, writes);
    }
}

fn collect_yul_statement(
    statement: &YulStatement,
    depth: usize,
    source_text: &str,
    writes: &mut Vec<TransientWrite>,
) {
    match statement {
        YulStatement::Assign(_, _, value)
        | YulStatement::VariableDeclaration(_, _, Some(value)) => {
            collect_yul_expression(value, depth, source_text, writes)
        }
        YulStatement::VariableDeclaration(_, _, None) => {}
        YulStatement::If(_, condition, block) => {
            collect_yul_expression(condition, depth, source_text, writes);
            collect_yul_block(block, depth + 1, source_text, writes);
        }
        YulStatement::For(yul_for) => {
            collect_yul_block(&yul_for.init_block, depth + 1, source_text, writes);
            collect_yul_expression(&yul_for.condition, depth + 1, source_text, writes);
            collect_yul_block(&yul_for.post_block, depth + 1, source_text, writes);
            collect_yul_block(&yul_for.execution_block, depth + 1, source_text, writes);
        }
        YulStatement::Switch(yul_switch) => {
            collect_yul_expression(&yul_switch.condition, depth, source_text, writes);
            for case in &yul_switch.cases {
                match case {
                    YulSwitchOptions::Case(_, value, block) => {
                        collect_yul_expression(value, depth + 1, source_text, writes);
                        collect_yul_block(block, depth + 1, source_text, writes);
                    }
                    YulSwitchOptions::Default(_, block) => {
                        collect_yul_block(block, depth + 1, source_text, writes)
                    }
                }
            }
            if let Some(YulSwitchOptions::Default(_, block)) = &yul_switch.default {
                collect_yul_block(block, depth + 1, source_text, writes);
            }
        }
        YulStatement::Block(block) => collect_yul_block(block, depth, source_text, writes),
        YulStatement::FunctionDefinition(function) => {
            collect_yul_block(&function.body, depth + 1, source_text, writes)
        }
        YulStatement::FunctionCall(call) => collect_yul_call(call, depth, source_text, writes),
        YulStatement::Leave(_)
        | YulStatement::Break(_)
        | YulStatement::Continue(_)
        | YulStatement::Error(_) => {}
    }
}

fn collect_yul_expression(
    expression: &YulExpression,
    depth: usize,
    source_text: &str,
    writes: &mut Vec<TransientWrite>,
) {
    if let YulExpression::FunctionCall(call) = expression {
        collect_yul_call(call, depth, source_text, writes);
    }
}

fn collect_yul_call(
    call: &solang_parser::pt::YulFunctionCall,
    depth: usize,
    source_text: &str,
    writes: &mut Vec<TransientWrite>,
) {
    if call.id.name == "tstore" {
        if let (Some(slot), Some(value)) = (call.arguments.first(), call.arguments.get(1)) {
            let slot = yul_text(source_text, slot).unwrap_or_else(|| "<unknown>".to_owned());
            let value = yul_text(source_text, value).unwrap_or_default();
            writes.push(TransientWrite {
                slot: slot.split_whitespace().collect::<String>(),
                zero: is_zero_yul_text(&value),
                conditional: depth > 0,
                loc: call.loc,
                start: source::loc_span(call.loc)
                    .map(|(start, _)| start)
                    .unwrap_or(0),
            });
        }
    }
    for argument in &call.arguments {
        collect_yul_expression(argument, depth, source_text, writes);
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

    use super::TransientBranchClearDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = solang_parser::parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("transient.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_return_before_clear() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Lock {
                function run(bool early) external {
                    assembly { tstore(0, 1) }
                    if (early) return;
                    assembly { tstore(0, 0) }
                }
            }
        "#;
        let findings = TransientBranchClearDetector.check(&context(source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule_id, "SOL-151");
    }

    #[test]
    fn flags_conditional_clear_before_later_return() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Lock {
                function run(bool clear) external {
                    assembly { tstore(0, 1) }
                    if (clear) {
                        assembly { tstore(0, 0) }
                    }
                    return;
                }
            }
        "#;
        assert_eq!(
            TransientBranchClearDetector.check(&context(source)).len(),
            1
        );
    }

    #[test]
    fn accepts_unconditional_clear_after_external_call() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Lock {
                function run() external {
                    assembly { tstore(0, 1) }
                    (bool ok,) = msg.sender.call("");
                    require(ok, "call");
                    assembly { tstore(0, 0) }
                }
            }
        "#;
        assert!(TransientBranchClearDetector
            .check(&context(source))
            .is_empty());
    }

    #[test]
    fn ignores_internal_helpers_and_view_functions() {
        let source = r#"
            pragma solidity ^0.8.20;
            library Lock {
                function unlock() internal {
                    assembly { tstore(0, 1) }
                }
                function read() external view returns (uint256 value) {
                    assembly { value := tload(0) }
                }
            }
        "#;
        assert!(TransientBranchClearDetector
            .check(&context(source))
            .is_empty());
    }
}
