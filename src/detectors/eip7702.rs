//! SOL-134: EIP-7702 breaks the "EOA has no code" and "msg.sender ==
//! tx.origin means a plain wallet" assumptions.

use std::collections::BTreeSet;

use solang_parser::pt::{
    Expression, FunctionTy, Loc, Statement, YulBlock, YulExpression, YulStatement,
};

use crate::ast::for_each_statement;
use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::{AnalysisContext, ExternalCallKind, FunctionInfo};

const RULE_ID: &str = "SOL-134";
const RULE_NAME: &str = "eip7702-broken-eoa-assumption";
const TITLE: &str = "EIP-7702 breaks an EOA-only assumption";
const RECOMMENDATION: &str =
    "Do not use `msg.sender == tx.origin` or `msg.sender.code.length == 0` as an \
     authorization or anti-contract primitive. After EIP-7702 an EOA can delegate code, \
     batch calls and re-enter atomically. Use explicit roles/signatures and validate the \
     actual caller contract where required.";

pub struct Eip7702BrokenEoaAssumptionDetector;

impl Detector for Eip7702BrokenEoaAssumptionDetector {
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
            if function.inherited || function.kind == FunctionTy::Constructor {
                continue;
            }
            let Some(body) = function.body() else {
                continue;
            };

            let mut walker = Walker {
                context,
                function,
                findings: &mut findings,
                seen: BTreeSet::new(),
            };
            walker.statement(body);
        }

        findings
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pair {
    Equal,
    NotEqual,
}

impl Pair {
    fn flip(self) -> Self {
        match self {
            Self::Equal => Self::NotEqual,
            Self::NotEqual => Self::Equal,
        }
    }
}

struct Walker<'a, 'findings> {
    context: &'a AnalysisContext,
    function: &'a FunctionInfo,
    findings: &'findings mut Vec<Finding>,
    seen: BTreeSet<usize>,
}

impl Walker<'_, '_> {
    fn statement(&mut self, statement: &Statement) {
        match statement {
            Statement::Block { statements, .. } => {
                for statement in statements {
                    self.statement(statement);
                }
            }

            Statement::Expression(_, expression) => {
                if let Some(args) = require_or_assert_args(expression) {
                    if let Some(condition) = args.first() {
                        self.require_condition(condition);
                    }
                }
            }

            Statement::If(_, condition, then_branch, else_branch) => {
                if branch_reverts(then_branch) {
                    self.if_condition(condition, Pair::NotEqual);
                }
                if let Some(else_branch) = else_branch {
                    if branch_reverts(else_branch) {
                        self.if_condition(condition, Pair::Equal);
                    }
                }
                self.statement(then_branch);
                if let Some(else_branch) = else_branch {
                    self.statement(else_branch);
                }
            }

            Statement::While(_, _, body) | Statement::DoWhile(_, body, _) => {
                self.statement(body);
            }

            Statement::For(_, init, _, _, body) => {
                if let Some(init) = init {
                    self.statement(init);
                }
                if let Some(body) = body {
                    self.statement(body);
                }
            }

            Statement::Try(_, _, returns, catches) => {
                if let Some((_, body)) = returns {
                    self.statement(body);
                }
                for catch in catches {
                    match catch {
                        solang_parser::pt::CatchClause::Simple(_, _, body)
                        | solang_parser::pt::CatchClause::Named(_, _, _, body) => {
                            self.statement(body)
                        }
                    }
                }
            }

            Statement::Assembly { block, .. } => self.yul_block(block),
            _ => {}
        }
    }

    fn require_condition(&mut self, condition: &Expression) {
        if sender_origin_pair(condition) == Some(Pair::Equal) {
            if let Some(loc) = sender_origin_loc(condition) {
                self.report(
                    loc,
                    Confidence::High,
                    "`require`/`assert` compares `msg.sender` with `tx.origin` and requires \
                     them to be equal. After EIP-7702 an EOA can delegate code, so the check \
                     no longer proves that the caller is a plain wallet without code or \
                     batching/reentrancy capability.",
                );
            }
            return;
        }

        if let Some(loc) = sender_code_length_zero(condition) {
            if self.code_length_exception() {
                return;
            }
            self.report(
                loc,
                Confidence::Medium,
                "`require`/`assert` requires `msg.sender.code.length == 0`. EIP-7702 lets an \
                 EOA delegate code, so code length no longer proves that the caller is a \
                 simple externally owned account.",
            );
        }
    }

    fn if_condition(&mut self, condition: &Expression, expected: Pair) {
        if sender_origin_pair(condition) == Some(expected) {
            if let Some(loc) = sender_origin_loc(condition) {
                self.report(
                    loc,
                    Confidence::High,
                    "An `if` guard reverts based on `msg.sender`/`tx.origin` equality. After \
                     EIP-7702 an EOA can delegate code, so this does not prove that the caller \
                     is a plain wallet without batching or reentrancy capability.",
                );
            }
            return;
        }

        if expected == Pair::NotEqual {
            if let Some(loc) = sender_code_length_nonzero(condition) {
                if self.code_length_exception() {
                    return;
                }
                self.report(
                    loc,
                    Confidence::Medium,
                    "An `if` guard reverts when `msg.sender.code.length != 0`, treating code \
                     length as an EOA check. EIP-7702 lets an EOA delegate code, so the guard \
                     no longer isolates simple wallets.",
                );
            }
        }
    }

    fn code_length_exception(&self) -> bool {
        if self
            .function
            .external_calls
            .iter()
            .any(|call| call.kind == ExternalCallKind::LowLevel && call.target_is_caller)
        {
            return true;
        }

        let Some((start, end)) = crate::source::loc_span(self.function.loc) else {
            return false;
        };
        let Some(source) = self.context.source.get(start..end) else {
            return false;
        };
        let source = source.to_ascii_lowercase();
        source.contains("signaturechecker")
            || source.contains("isvalidsignature")
            || source.contains("erc1271")
    }

    fn yul_block(&mut self, block: &YulBlock) {
        for statement in &block.statements {
            self.yul_statement(statement);
        }
    }

    fn yul_statement(&mut self, statement: &YulStatement) {
        match statement {
            YulStatement::If(_, condition, block) => {
                if yul_block_reverts(block) {
                    if yul_enforces_sender_origin(condition) {
                        self.report(
                            condition.loc(),
                            Confidence::High,
                            "Inline assembly compares `caller()` with `origin()` and reverts \
                             when they differ. After EIP-7702 an EOA can delegate code, so this \
                             no longer proves that the caller is a plain wallet.",
                        );
                    } else if yul_has_extcodesize_zero(condition) && !self.code_length_exception() {
                        self.report(
                            condition.loc(),
                            Confidence::Medium,
                            "Inline assembly uses `iszero(extcodesize(caller()))` as an \
                             EOA check. EIP-7702 lets an EOA delegate code, so code size no \
                             longer distinguishes a simple wallet.",
                        );
                    }
                }
                self.yul_block(block);
            }
            YulStatement::Block(block) => self.yul_block(block),
            YulStatement::For(for_statement) => {
                self.yul_block(&for_statement.init_block);
                self.yul_block(&for_statement.post_block);
                self.yul_block(&for_statement.execution_block);
            }
            YulStatement::Switch(switch) => {
                for case in switch.cases.iter().chain(switch.default.iter()) {
                    match case {
                        solang_parser::pt::YulSwitchOptions::Case(_, _, block)
                        | solang_parser::pt::YulSwitchOptions::Default(_, block) => {
                            self.yul_block(block)
                        }
                    }
                }
            }
            YulStatement::FunctionDefinition(function) => self.yul_block(&function.body),
            _ => {}
        }
    }

    fn report(&mut self, loc: Loc, confidence: Confidence, description: &str) {
        let Some((start, _)) = crate::source::loc_span(loc) else {
            return;
        };
        if !self.seen.insert(start) {
            return;
        }

        self.findings.push(
            self.context
                .finding(
                    RULE_ID,
                    TITLE,
                    Severity::High,
                    description,
                    RECOMMENDATION,
                    loc,
                )
                .with_confidence(confidence),
        );
    }
}

/// Returns the effective equality operator of a `msg.sender`/`tx.origin`
/// comparison, including one level of `!` negation.
fn sender_origin_pair(expression: &Expression) -> Option<Pair> {
    match expression {
        Expression::Equal(_, left, right) if is_sender_origin_pair(left, right) => {
            Some(Pair::Equal)
        }
        Expression::NotEqual(_, left, right) if is_sender_origin_pair(left, right) => {
            Some(Pair::NotEqual)
        }
        Expression::Not(_, inner) => sender_origin_pair(inner).map(Pair::flip),
        Expression::Parenthesis(_, inner) => sender_origin_pair(inner),
        Expression::And(_, left, right) | Expression::Or(_, left, right) => {
            sender_origin_pair(left).or_else(|| sender_origin_pair(right))
        }
        _ => None,
    }
}

fn sender_origin_loc(expression: &Expression) -> Option<Loc> {
    match expression {
        Expression::Equal(loc, left, right) | Expression::NotEqual(loc, left, right)
            if is_sender_origin_pair(left, right) =>
        {
            Some(*loc)
        }
        Expression::Not(_, inner) | Expression::Parenthesis(_, inner) => sender_origin_loc(inner),
        Expression::And(_, left, right) | Expression::Or(_, left, right) => {
            sender_origin_loc(left).or_else(|| sender_origin_loc(right))
        }
        _ => None,
    }
}

fn is_sender_origin_pair(left: &Expression, right: &Expression) -> bool {
    (is_msg_sender(left) && is_tx_origin(right)) || (is_tx_origin(left) && is_msg_sender(right))
}

fn is_msg_sender(expression: &Expression) -> bool {
    match expression {
        Expression::MemberAccess(_, base, member) if member.name == "sender" => {
            is_msg_identifier(base)
        }
        Expression::Parenthesis(_, inner) => is_msg_sender(inner),
        _ => false,
    }
}

fn is_msg_identifier(expression: &Expression) -> bool {
    match expression {
        Expression::Variable(identifier) => identifier.name == "msg",
        Expression::Parenthesis(_, inner) => is_msg_identifier(inner),
        _ => false,
    }
}

fn is_tx_origin(expression: &Expression) -> bool {
    match expression {
        Expression::MemberAccess(_, base, member) if member.name == "origin" => {
            is_tx_identifier(base)
        }
        Expression::Parenthesis(_, inner) => is_tx_origin(inner),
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

fn sender_code_length_zero(expression: &Expression) -> Option<Loc> {
    match expression {
        Expression::Equal(loc, left, right)
            if (is_sender_code_length(left) && is_zero(right))
                || (is_sender_code_length(right) && is_zero(left)) =>
        {
            Some(*loc)
        }
        Expression::Parenthesis(_, inner) => sender_code_length_zero(inner),
        Expression::And(_, left, right) | Expression::Or(_, left, right) => {
            sender_code_length_zero(left).or_else(|| sender_code_length_zero(right))
        }
        _ => None,
    }
}

fn sender_code_length_nonzero(expression: &Expression) -> Option<Loc> {
    match expression {
        Expression::NotEqual(loc, left, right)
            if (is_sender_code_length(left) && is_zero(right))
                || (is_sender_code_length(right) && is_zero(left)) =>
        {
            Some(*loc)
        }
        Expression::Parenthesis(_, inner) => sender_code_length_nonzero(inner),
        Expression::And(_, left, right) | Expression::Or(_, left, right) => {
            sender_code_length_nonzero(left).or_else(|| sender_code_length_nonzero(right))
        }
        _ => None,
    }
}

fn is_sender_code_length(expression: &Expression) -> bool {
    match expression {
        Expression::MemberAccess(_, base, member) if member.name == "length" => {
            is_code_member(base)
        }
        Expression::Parenthesis(_, inner) => is_sender_code_length(inner),
        _ => false,
    }
}

fn is_code_member(expression: &Expression) -> bool {
    match expression {
        Expression::MemberAccess(_, base, member) if member.name == "code" => {
            is_sender_address(base)
        }
        Expression::Parenthesis(_, inner) => is_code_member(inner),
        _ => false,
    }
}

fn is_sender_address(expression: &Expression) -> bool {
    match expression {
        Expression::MemberAccess(_, base, member) if member.name == "sender" => {
            is_msg_identifier(base)
        }
        Expression::FunctionCall(_, callee, args) if args.len() == 1 => match callee.as_ref() {
            Expression::Type(_, ty) => {
                matches!(
                    ty,
                    solang_parser::pt::Type::Address | solang_parser::pt::Type::AddressPayable
                ) && is_msg_sender(&args[0])
            }
            Expression::Variable(identifier) if identifier.name == "address" => {
                is_msg_sender(&args[0])
            }
            _ => false,
        },
        Expression::Parenthesis(_, inner) => is_sender_address(inner),
        _ => false,
    }
}

fn is_zero(expression: &Expression) -> bool {
    match expression {
        Expression::NumberLiteral(_, value, _, _) => value.trim() == "0",
        Expression::HexNumberLiteral(_, value, _) => {
            let value = value.trim().to_ascii_lowercase();
            value == "0x0" || value == "0x00"
        }
        Expression::Parenthesis(_, inner) => is_zero(inner),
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

fn branch_reverts(statement: &Statement) -> bool {
    let mut reverts = false;
    for_each_statement(statement, &mut |statement| {
        if matches!(
            statement,
            Statement::Revert(..) | Statement::RevertNamedArgs(..)
        ) {
            reverts = true;
        }
    });
    reverts
}

fn yul_block_reverts(block: &YulBlock) -> bool {
    block.statements.iter().any(|statement| match statement {
        YulStatement::FunctionCall(call) => call.id.name == "revert",
        YulStatement::Block(block) => yul_block_reverts(block),
        YulStatement::If(_, _, block) => yul_block_reverts(block),
        YulStatement::For(for_statement) => {
            yul_block_reverts(&for_statement.init_block)
                || yul_block_reverts(&for_statement.post_block)
                || yul_block_reverts(&for_statement.execution_block)
        }
        YulStatement::Switch(switch) => {
            switch
                .cases
                .iter()
                .chain(switch.default.iter())
                .any(|case| match case {
                    solang_parser::pt::YulSwitchOptions::Case(_, _, block)
                    | solang_parser::pt::YulSwitchOptions::Default(_, block) => {
                        yul_block_reverts(block)
                    }
                })
        }
        YulStatement::FunctionDefinition(function) => yul_block_reverts(&function.body),
        _ => false,
    })
}

/// `if iszero(eq(caller(), origin())) { revert }` enforces equality; a bare
/// `eq(...)` in the same position enforces inequality and is not the bug.
fn yul_enforces_sender_origin(expression: &YulExpression) -> bool {
    let mut negations = 0;
    let mut current = expression;
    while let YulExpression::FunctionCall(call) = current {
        if call.id.name != "iszero" || call.arguments.len() != 1 {
            break;
        }
        negations += 1;
        current = &call.arguments[0];
    }

    negations % 2 == 1 && yul_eq_caller_origin(current)
}

fn yul_eq_caller_origin(expression: &YulExpression) -> bool {
    let YulExpression::FunctionCall(call) = expression else {
        return false;
    };
    if call.id.name != "eq" || call.arguments.len() != 2 {
        return false;
    }
    let [left, right] = &call.arguments[..] else {
        return false;
    };
    (yul_is_builtin(left, "caller") && yul_is_builtin(right, "origin"))
        || (yul_is_builtin(left, "origin") && yul_is_builtin(right, "caller"))
}

fn yul_has_extcodesize_zero(expression: &YulExpression) -> bool {
    match expression {
        YulExpression::FunctionCall(call) => {
            if call.id.name == "iszero"
                && call.arguments.len() == 1
                && yul_extcodesize_caller(&call.arguments[0])
            {
                return true;
            }
            if call.id.name == "eq" && call.arguments.len() == 2 {
                let [left, right] = &call.arguments[..] else {
                    return false;
                };
                if (yul_extcodesize_caller(left) && yul_is_zero(right))
                    || (yul_extcodesize_caller(right) && yul_is_zero(left))
                {
                    return true;
                }
            }
            call.arguments.iter().any(yul_has_extcodesize_zero)
        }
        _ => false,
    }
}

fn yul_extcodesize_caller(expression: &YulExpression) -> bool {
    let YulExpression::FunctionCall(call) = expression else {
        return false;
    };
    call.id.name == "extcodesize"
        && call.arguments.len() == 1
        && yul_is_builtin(&call.arguments[0], "caller")
}

fn yul_is_builtin(expression: &YulExpression, name: &str) -> bool {
    matches!(
        expression,
        YulExpression::FunctionCall(call) if call.id.name == name && call.arguments.is_empty()
    )
}

fn yul_is_zero(expression: &YulExpression) -> bool {
    match expression {
        YulExpression::NumberLiteral(_, value, _, _) => value.trim() == "0",
        YulExpression::HexNumberLiteral(_, value, _) => {
            let value = value.trim().to_ascii_lowercase();
            value == "0x0" || value == "0x00"
        }
        _ => false,
    }
}

trait YulLoc {
    fn loc(&self) -> Loc;
}

impl YulLoc for YulExpression {
    fn loc(&self) -> Loc {
        match self {
            YulExpression::BoolLiteral(loc, _, _)
            | YulExpression::NumberLiteral(loc, _, _, _)
            | YulExpression::HexNumberLiteral(loc, _, _)
            | YulExpression::SuffixAccess(loc, _, _) => *loc,
            YulExpression::HexStringLiteral(literal, _) => literal.loc,
            YulExpression::StringLiteral(literal, _) => literal.loc,
            YulExpression::Variable(identifier) => identifier.loc,
            YulExpression::FunctionCall(call) => call.loc,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::Eip7702BrokenEoaAssumptionDetector;
    use crate::detector::{Confidence, Detector, Severity};
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("eip7702.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_sender_origin_and_code_length_assumptions() {
        let source = r#"
            pragma solidity ^0.8.20;

            contract Eip7702 {
                address public owner;

                function senderOrigin() external view {
                    require(msg.sender == tx.origin, "eoa only");
                }

                function codeLength() external view {
                    require(msg.sender.code.length == 0, "eoa only");
                }

                function yulOrigin() external view {
                    assembly {
                        if iszero(eq(caller(), origin())) { revert(0, 0) }
                    }
                }

                function yulCode() external view {
                    assembly {
                        if iszero(extcodesize(caller())) { revert(0, 0) }
                    }
                }
            }
        "#;

        let findings = Eip7702BrokenEoaAssumptionDetector.check(&context(source));
        assert_eq!(findings.len(), 4, "{findings:?}");
        assert!(findings.iter().all(|finding| finding.rule_id == "SOL-134"));
        assert!(findings
            .iter()
            .all(|finding| finding.severity == Severity::High));
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.confidence == Confidence::High)
                .count(),
            2
        );
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.confidence == Confidence::Medium)
                .count(),
            2
        );
    }

    #[test]
    fn leaves_owner_checks_and_target_code_checks_alone() {
        let source = r#"
            pragma solidity ^0.8.20;

            contract Eip7702 {
                address public owner;

                function ownerCheck() external view {
                    require(tx.origin == owner, "owner");
                }

                function targetCheck(address token) external view {
                    require(token.code.length == 0, "no code");
                }

                function contractOnly() external view {
                    require(msg.sender.code.length > 0, "contract only");
                }

                function notEqual() external view {
                    require(msg.sender != tx.origin, "no delegated wallets");
                }
            }
        "#;

        assert!(Eip7702BrokenEoaAssumptionDetector
            .check(&context(source))
            .is_empty());
    }

    #[test]
    fn flags_casted_sender_code_length() {
        let source = r#"
            pragma solidity ^0.8.20;

            contract Eip7702 {
                function casted() external view {
                    require(address(msg.sender).code.length == 0, "eoa only");
                }
            }
        "#;

        let findings = Eip7702BrokenEoaAssumptionDetector.check(&context(source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule_id, "SOL-134");
        assert_eq!(findings[0].confidence, Confidence::Medium);
    }

    #[test]
    fn signature_checker_and_low_level_sender_calls_are_exempt() {
        let source = r#"
            pragma solidity ^0.8.20;

            contract Eip7702 {
                function signatureCheck(address signer, bytes32 digest, bytes memory signature)
                    external
                    view
                    returns (bool)
                {
                    require(SignatureChecker.isValidSignatureNow(signer, digest, signature));
                    return true;
                }

                function senderCall() external {
                    require(msg.sender.code.length == 0, "eoa only");
                    (bool ok, ) = msg.sender.call("");
                    require(ok, "call");
                }
            }
        "#;

        assert!(Eip7702BrokenEoaAssumptionDetector
            .check(&context(source))
            .is_empty());
    }
}
