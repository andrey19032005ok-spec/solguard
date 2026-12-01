//! Detects authorization logic that trusts `tx.origin`.
//!
//! The check is AST-based and runs over the semantic model's function table.
//! A `tx.origin` occurrence is reported when it sits in an authorization-shaped
//! context:
//!
//! * the condition of `require` / `assert`;
//! * the condition of `if`, `while`, `for`, or `do ... while`;
//! * either side of an `==` / `!=` comparison.
//!
//! Plain assignments or returns of `tx.origin` are intentionally ignored.

use std::collections::BTreeSet;

use solang_parser::pt::{CatchClause, Expression, Loc, Statement};

use crate::ast::for_each_expr_child;
use crate::detector::{Detector, Finding, Severity};
use crate::sema::AnalysisContext;

const RULE_ID: &str = "SOL-115";
const RULE_NAME: &str = "tx-origin-authorization";
const TITLE: &str = "Authorization based on tx.origin";
const RECOMMENDATION: &str =
    "Use `msg.sender` for authorization, or an explicit role check such as OpenZeppelin \
     `AccessControl`. `tx.origin` must never be used as an authentication primitive.";

pub struct TxOriginDetector;

impl Detector for TxOriginDetector {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn name(&self) -> &'static str {
        RULE_NAME
    }

    fn severity(&self) -> Severity {
        Severity::Critical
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

            let mut walker = TxOriginWalker {
                context,
                function: &function.display_name,
                findings: &mut findings,
                seen: BTreeSet::new(),
            };
            walker.statement(body);
        }

        findings
    }
}

#[derive(Clone, Copy)]
enum Usage {
    Require,
    If,
    Loop,
    Comparison,
}

impl Usage {
    fn phrase(self) -> &'static str {
        match self {
            Self::Require => "a `require`/`assert` authorization guard",
            Self::If => "an `if` condition",
            Self::Loop => "a loop condition",
            Self::Comparison => "an equality comparison",
        }
    }
}

struct TxOriginWalker<'a, 'findings> {
    context: &'a AnalysisContext,
    function: &'a str,
    findings: &'findings mut Vec<Finding>,
    seen: BTreeSet<usize>,
}

impl TxOriginWalker<'_, '_> {
    fn statement(&mut self, statement: &Statement) {
        match statement {
            Statement::Block { statements, .. } => {
                for statement in statements {
                    self.statement(statement);
                }
            }

            Statement::If(_, condition, then_branch, else_branch) => {
                self.guard(condition, Usage::If);
                self.statement(then_branch);
                if let Some(else_branch) = else_branch {
                    self.statement(else_branch);
                }
            }

            Statement::While(_, condition, body) => {
                self.guard(condition, Usage::Loop);
                self.statement(body);
            }

            Statement::DoWhile(_, body, condition) => {
                self.statement(body);
                self.guard(condition, Usage::Loop);
            }

            Statement::For(_, init, condition, next, body) => {
                if let Some(init) = init {
                    self.statement(init);
                }
                if let Some(condition) = condition {
                    self.guard(condition, Usage::Loop);
                }
                if let Some(next) = next {
                    self.expression(next);
                }
                if let Some(body) = body {
                    self.statement(body);
                }
            }

            Statement::Expression(_, expression) => {
                if let Some(args) = require_or_assert_args(expression) {
                    if let Some(condition) = args.first() {
                        self.guard(condition, Usage::Require);
                    }
                } else {
                    self.expression(expression);
                }
            }

            Statement::VariableDefinition(_, _, Some(initializer)) => {
                self.expression(initializer);
            }

            Statement::Return(_, Some(expression)) => self.expression(expression),

            Statement::Revert(_, _, args) => {
                for arg in args {
                    self.expression(arg);
                }
            }

            Statement::RevertNamedArgs(_, _, args) => {
                for arg in args {
                    self.expression(&arg.expr);
                }
            }

            Statement::Emit(_, expression) => self.expression(expression),

            Statement::Try(_, expression, returns, catches) => {
                self.expression(expression);
                if let Some((_, body)) = returns {
                    self.statement(body);
                }
                for catch in catches {
                    match catch {
                        CatchClause::Simple(_, _, body) | CatchClause::Named(_, _, _, body) => {
                            self.statement(body)
                        }
                    }
                }
            }

            Statement::Args(_, args) => {
                for arg in args {
                    self.expression(&arg.expr);
                }
            }

            // `tx.origin` cannot occur in these statements. Assembly `origin()`
            // is Yul, not `tx.origin`, and is outside this detector's scope.
            Statement::Assembly { .. }
            | Statement::VariableDefinition(_, _, None)
            | Statement::Return(_, None)
            | Statement::Continue(_)
            | Statement::Break(_)
            | Statement::Error(_) => {}
        }
    }

    /// Reports every `tx.origin` occurrence inside an authorization condition.
    fn guard(&mut self, expression: &Expression, usage: Usage) {
        self.report_all(expression, usage);
    }

    /// Walks an expression looking only for `==` / `!=` comparisons.
    fn expression(&mut self, expression: &Expression) {
        match expression {
            Expression::Equal(_, left, right) | Expression::NotEqual(_, left, right) => {
                if is_sender_origin_comparison(expression) {
                    return;
                }
                self.report_all(left, Usage::Comparison);
                self.report_all(right, Usage::Comparison);
            }
            _ => for_each_expr_child(expression, &mut |child| self.expression(child)),
        }
    }

    /// Reports each `tx.origin` below `expression`, de-duplicating by byte
    /// offset so nested guards/comparisons still produce one finding per use.
    fn report_all(&mut self, expression: &Expression, usage: Usage) {
        // `msg.sender == tx.origin` is an EIP-7702 assumption (SOL-134), not
        // phishing-based owner authorization (SOL-115).
        if is_sender_origin_comparison(expression) {
            return;
        }

        if let Some(loc) = tx_origin_loc(expression) {
            self.report(loc, usage);
            return;
        }

        for_each_expr_child(expression, &mut |child| self.report_all(child, usage));
    }

    fn report(&mut self, loc: Loc, usage: Usage) {
        let Some((start, _)) = crate::source::loc_span(loc) else {
            return;
        };
        if !self.seen.insert(start) {
            return;
        }

        let description = format!(
            "`tx.origin` is used in {} inside `{}`. `tx.origin` is the EOA that started \
             the transaction, not the immediate caller: a malicious contract invoked by \
             that EOA can pass this check while `msg.sender` is the attacker contract. \
             This enables phishing-based authorization bypass.",
            usage.phrase(),
            self.function
        );

        self.findings.push(self.context.finding(
            RULE_ID,
            TITLE,
            Severity::Critical,
            description,
            RECOMMENDATION,
            loc,
        ));
    }
}

fn tx_origin_loc(expression: &Expression) -> Option<Loc> {
    match expression {
        Expression::MemberAccess(loc, base, member)
            if member.name == "origin" && is_tx_identifier(base) =>
        {
            Some(*loc)
        }
        _ => None,
    }
}

/// True for `msg.sender == tx.origin` (and the mirrored order). SOL-134 owns
/// this EIP-7702 pattern; SOL-115 must not duplicate it.
fn is_sender_origin_comparison(expression: &Expression) -> bool {
    match expression {
        Expression::Equal(_, left, right) => {
            (is_msg_sender(left) && tx_origin_loc(right).is_some())
                || (tx_origin_loc(left).is_some() && is_msg_sender(right))
        }
        Expression::Parenthesis(_, inner) => is_sender_origin_comparison(inner),
        _ => false,
    }
}

fn is_msg_sender(expression: &Expression) -> bool {
    match expression {
        Expression::MemberAccess(_, base, member) if member.name == "sender" => {
            matches!(base.as_ref(), Expression::Variable(identifier) if identifier.name == "msg")
        }
        Expression::Parenthesis(_, inner) => is_msg_sender(inner),
        _ => false,
    }
}

fn is_tx_identifier(expression: &Expression) -> bool {
    match expression {
        Expression::Variable(identifier) => identifier.name == "tx",
        Expression::Parenthesis(_, inner) => is_tx_identifier(inner),
        _ => false,
    }
}

fn require_or_assert_args(expression: &Expression) -> Option<&[Expression]> {
    match expression {
        Expression::Parenthesis(_, inner) => require_or_assert_args(inner),
        Expression::FunctionCall(_, callee, args) => match callee.as_ref() {
            Expression::Variable(identifier)
                if matches!(identifier.name.as_str(), "require" | "assert") =>
            {
                Some(args)
            }
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::TxOriginDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    #[test]
    fn detects_guards_and_comparisons_but_not_plain_reads() {
        let source = r#"
            pragma solidity ^0.8.20;

            contract Vault {
                address public owner;

                function guarded() external view {
                    require(tx.origin == owner, "not owner");
                }

                function comparison() external view returns (bool) {
                    return tx.origin != owner;
                }

                function branch() external view {
                    if (tx.origin == owner) {
                        return;
                    }
                }

                function harmless() external view returns (address) {
                    return tx.origin;
                }

                function eip7702() external view {
                    require(msg.sender == tx.origin, "eoa");
                }
            }
        "#;

        let (unit, comments) = parse(source, 0).expect("test source must parse");
        let context =
            AnalysisContext::new(PathBuf::from("test.sol"), source.to_owned(), unit, comments);
        let findings = TxOriginDetector.check(&context);

        assert_eq!(findings.len(), 3);
        assert!(findings
            .iter()
            .all(|finding| finding.severity == crate::detector::Severity::Critical));
        assert!(findings.iter().all(|finding| finding.rule_id == "SOL-115"));
        assert!(findings
            .iter()
            .all(|finding| finding.line > 0 && finding.column > 0));
        assert!(findings.iter().all(|finding| finding.file == "test.sol"));
    }
}
