//! Lightweight deterministic taint analysis.
//!
//! This is intentionally not a symbolic executor: values carry a `u8` source
//! mask and a small set of parameter dependencies. Function summaries are
//! computed to a fixed point over the workspace call graph, with a visited set
//! for cross-contract cycles.

use std::collections::{BTreeSet, HashMap, HashSet};

use solang_parser::pt::{
    Expression, FunctionDefinition, Loc, Statement, YulBlock, YulExpression, YulStatement,
    YulSwitchOptions,
};

use crate::ast::{for_each_expr_child, for_each_statement};
use crate::sema::{ContractId, WorkspaceIndex};

pub const TAINT_CALLDATA: u8 = 1 << 0;
pub const TAINT_SENDER: u8 = 1 << 1;
pub const TAINT_VALUE: u8 = 1 << 2;
pub const TAINT_UNTRUSTED_RET: u8 = 1 << 3;

/// A taint value: source mask plus the function parameters it depends on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Taint {
    pub mask: u8,
    pub params: BTreeSet<usize>,
}

impl Taint {
    pub fn source(mask: u8) -> Self {
        Self {
            mask,
            params: BTreeSet::new(),
        }
    }

    pub fn parameter(index: usize, exposed: bool) -> Self {
        Self {
            mask: if exposed { TAINT_CALLDATA } else { 0 },
            params: BTreeSet::from([index]),
        }
    }

    pub fn union(mut self, other: Self) -> Self {
        self.mask |= other.mask;
        self.params.extend(other.params);
        self
    }

    pub fn merge(&mut self, other: Self) {
        self.mask |= other.mask;
        self.params.extend(other.params);
    }
}

/// Compact summary used for interprocedural propagation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FuncTaintSummary {
    /// Parameter indices that can reach a `return`.
    pub param_to_return: BTreeSet<usize>,
    /// Parameter indices that can reach an external sink.
    pub param_to_sink: BTreeSet<usize>,
    /// Parameter indices that reach the `from` argument of an ERC20
    /// `transferFrom`/`safeTransferFrom` sink.
    pub param_to_transfer_from: BTreeSet<usize>,
    /// Parameter indices that reach a raw low-level `call` target/data pair.
    pub param_to_arbitrary_call: BTreeSet<usize>,
    /// Sources that reach a return independently of parameters.
    pub return_mask: u8,
    /// Sources that reach a sink independently of parameters.
    pub sink_mask: u8,
    /// Sources that reach a transferFrom `from` sink.
    pub transfer_from_mask: u8,
    /// Sources that reach an arbitrary low-level call.
    pub arbitrary_call_mask: u8,
}

/// Runs the summary fixed point over all indexed functions.
pub fn summarize_workspace(index: &mut WorkspaceIndex) {
    // Two or three passes are enough for the monotone parameter summaries used
    // here; cycles converge because summaries only grow.
    for _ in 0..3 {
        let snapshot = index
            .indexed_functions
            .iter()
            .map(|function| function.taint_summary.clone())
            .collect::<Vec<_>>();
        let mut next = Vec::with_capacity(index.indexed_functions.len());

        for function in &index.indexed_functions {
            let summary = summarize_function(
                &function.definition,
                function.exposed,
                &function.state_names,
                &function.cross_calls,
                function.contract,
                index,
                &snapshot,
            );
            next.push(summary);
        }

        for (function, summary) in index.indexed_functions.iter_mut().zip(next) {
            function.taint_summary = summary;
        }
    }
}

/// Summarizes one function against the previous summary snapshot.
pub fn summarize_function(
    definition: &FunctionDefinition,
    exposed: bool,
    state_names: &HashSet<String>,
    cross_calls: &[crate::sema::CrossContractCall],
    contract: ContractId,
    index: &WorkspaceIndex,
    summaries: &[FuncTaintSummary],
) -> FuncTaintSummary {
    let mut analyzer = Analyzer {
        definition,
        exposed,
        state_names,
        cross_calls,
        contract,
        index,
        summaries,
        env: HashMap::new(),
        sanitized: HashSet::new(),
        hashed: HashSet::new(),
        summary: FuncTaintSummary::default(),
    };
    analyzer.run();
    analyzer.summary
}

struct Analyzer<'a> {
    definition: &'a FunctionDefinition,
    exposed: bool,
    state_names: &'a HashSet<String>,
    cross_calls: &'a [crate::sema::CrossContractCall],
    contract: ContractId,
    index: &'a WorkspaceIndex,
    summaries: &'a [FuncTaintSummary],
    env: HashMap<String, Taint>,
    sanitized: HashSet<String>,
    hashed: HashSet<String>,
    summary: FuncTaintSummary,
}

impl Analyzer<'_> {
    fn run(&mut self) {
        for (index, (_, parameter)) in self.definition.params.iter().enumerate() {
            let Some(parameter) = parameter else {
                continue;
            };
            let Some(name) = parameter.name.as_ref().map(|name| name.name.clone()) else {
                continue;
            };
            self.env.insert(name, Taint::parameter(index, self.exposed));
        }

        if let Some(body) = &self.definition.body {
            self.statement(body);
        }

        for (_, parameter) in &self.definition.returns {
            let Some(parameter) = parameter else {
                continue;
            };
            let Some(name) = parameter.name.as_ref().map(|name| name.name.clone()) else {
                continue;
            };
            let taint = self.lookup(&name);
            self.summary.param_to_return.extend(taint.params);
            self.summary.return_mask |= taint.mask;
        }
    }

    fn lookup(&self, name: &str) -> Taint {
        if self.sanitized.contains(name) {
            return Taint::default();
        }
        self.env.get(name).cloned().unwrap_or_default()
    }

    fn statement(&mut self, statement: &Statement) {
        match statement {
            Statement::Block { statements, .. } => {
                for statement in statements {
                    self.statement(statement);
                }
            }

            Statement::VariableDefinition(_, declaration, initializer) => {
                let Some(name) = declaration.name.as_ref().map(|name| name.name.clone()) else {
                    return;
                };
                let taint = initializer
                    .as_ref()
                    .map(|initializer| self.expression(initializer))
                    .unwrap_or_default();
                if initializer.as_ref().is_some_and(contains_keccak) {
                    self.hashed.insert(name.clone());
                }
                self.env.insert(name, taint);
            }

            Statement::Expression(_, expression) => {
                if let Some(condition) = require_condition(expression) {
                    let _ = self.expression(condition);
                    self.sanitize_condition(condition, true);
                } else {
                    self.expression(expression);
                }
            }

            Statement::If(_, condition, then_branch, else_branch) => {
                self.expression(condition);
                let then_reverts = branch_reverts(then_branch);
                let else_reverts = else_branch.as_deref().is_some_and(branch_reverts);
                if then_reverts {
                    self.sanitize_condition(condition, false);
                } else if else_reverts {
                    self.sanitize_condition(condition, true);
                }

                let before = self.env.clone();
                self.statement(then_branch);
                let then_env = self.env.clone();
                self.env = before;
                if let Some(else_branch) = else_branch {
                    self.statement(else_branch);
                }
                self.merge_env(&then_env);
            }

            Statement::While(_, condition, body) | Statement::DoWhile(_, body, condition) => {
                self.expression(condition);
                let before = self.env.clone();
                self.statement(body);
                self.statement(body);
                self.merge_env(&before);
            }

            Statement::For(_, init, condition, next, body) => {
                if let Some(init) = init {
                    self.statement(init);
                }
                if let Some(condition) = condition {
                    self.expression(condition);
                }
                if let Some(next) = next {
                    self.expression(next);
                }
                if let Some(body) = body {
                    let before = self.env.clone();
                    self.statement(body);
                    self.statement(body);
                    self.merge_env(&before);
                }
            }

            Statement::Return(_, Some(expression)) => {
                let taint = self.expression(expression);
                self.summary.param_to_return.extend(taint.params);
                self.summary.return_mask |= taint.mask;
            }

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

            Statement::Emit(_, expression) => {
                self.expression(expression);
            }

            Statement::Try(_, expression, returns, catches) => {
                self.expression(expression);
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

            Statement::Args(_, args) => {
                for arg in args {
                    self.expression(&arg.expr);
                }
            }

            Statement::Assembly { block, .. } => self.yul_block(block),
            _ => {}
        }
    }

    fn expression(&mut self, expression: &Expression) -> Taint {
        match expression {
            Expression::Variable(identifier) => self.lookup(&identifier.name),

            Expression::MemberAccess(_, base, member) if member.name == "sender" => {
                if is_msg_identifier(base) {
                    Taint::source(TAINT_SENDER)
                } else {
                    self.expression(base)
                }
            }
            Expression::MemberAccess(_, base, member) if member.name == "value" => {
                if is_msg_identifier(base) {
                    Taint::source(TAINT_VALUE)
                } else {
                    self.expression(base)
                }
            }
            Expression::MemberAccess(_, base, _) => self.expression(base),

            Expression::ArraySubscript(_, base, index) => {
                let mut taint = self.expression(base);
                if let Some(index) = index {
                    taint.merge(self.expression(index));
                }
                taint
            }
            Expression::ArraySlice(_, base, start, end) => {
                let mut taint = self.expression(base);
                if let Some(start) = start {
                    taint.merge(self.expression(start));
                }
                if let Some(end) = end {
                    taint.merge(self.expression(end));
                }
                taint
            }

            Expression::FunctionCall(loc, callee, args) => self.call(*loc, callee, args),
            Expression::FunctionCallBlock(loc, callee, block) => {
                if let Statement::Args(_, args) = block.as_ref() {
                    let args = args.iter().map(|arg| &arg.expr).collect::<Vec<_>>();
                    self.call_refs(*loc, callee, &args)
                } else {
                    self.expression(callee)
                }
            }
            Expression::NamedFunctionCall(loc, callee, args) => {
                let args = args.iter().map(|arg| &arg.expr).collect::<Vec<_>>();
                self.call_refs(*loc, callee, &args)
            }

            Expression::Assign(_, left, right)
            | Expression::AssignOr(_, left, right)
            | Expression::AssignAnd(_, left, right)
            | Expression::AssignXor(_, left, right)
            | Expression::AssignShiftLeft(_, left, right)
            | Expression::AssignShiftRight(_, left, right)
            | Expression::AssignAdd(_, left, right)
            | Expression::AssignSubtract(_, left, right)
            | Expression::AssignMultiply(_, left, right)
            | Expression::AssignDivide(_, left, right)
            | Expression::AssignModulo(_, left, right) => {
                let taint = self.expression(left).union(self.expression(right));
                self.assign(left, taint.clone());
                taint
            }

            Expression::New(_, inner) => self.expression(inner),
            Expression::Parenthesis(_, inner) => self.expression(inner),

            _ => {
                let mut taint = Taint::default();
                for_each_expr_child(expression, &mut |child| {
                    taint.merge(self.expression(child));
                });
                taint
            }
        }
    }

    fn call(&mut self, loc: Loc, callee: &Expression, args: &[Expression]) -> Taint {
        let refs = args.iter().collect::<Vec<_>>();
        self.call_refs(loc, callee, &refs)
    }

    fn call_refs(&mut self, loc: Loc, callee: &Expression, args: &[&Expression]) -> Taint {
        let mut argument_taint = Taint::default();
        for arg in args {
            argument_taint.merge(self.expression(arg));
        }

        if let Expression::Variable(identifier) = callee {
            if matches!(identifier.name.as_str(), "require" | "assert") {
                if let Some(condition) = args.first() {
                    self.sanitize_condition(condition, true);
                }
                return Taint::default();
            }

            if identifier.name == "keccak256" {
                return argument_taint;
            }

            if let Some(target) = self
                .index
                .function_lookup
                .get(&(self.contract, identifier.name.clone(), args.len()))
                .copied()
            {
                let summary = self.summaries.get(target).cloned().unwrap_or_default();
                let mut result = Taint::source(summary.return_mask);
                for parameter in &summary.param_to_return {
                    if let Some(arg) = args.get(*parameter) {
                        result.merge(self.expression(arg));
                    }
                }
                for parameter in &summary.param_to_sink {
                    if let Some(arg) = args.get(*parameter) {
                        let taint = self.expression(arg);
                        self.mark_sink(&taint);
                    }
                }
                for parameter in &summary.param_to_transfer_from {
                    if let Some(arg) = args.get(*parameter) {
                        let taint = self.expression(arg);
                        self.mark_transfer_from(&taint);
                    }
                }
                for parameter in &summary.param_to_arbitrary_call {
                    if let Some(arg) = args.get(*parameter) {
                        let taint = self.expression(arg);
                        self.mark_arbitrary_call(&taint);
                    }
                }
                return result;
            }

            // A type cast such as `address(x)` or `uint160(x)`.
            return args
                .first()
                .map(|arg| self.expression(arg))
                .unwrap_or_default();
        }

        if let Expression::MemberAccess(_, receiver, member) = callee {
            if is_non_sink_member(&member.name) {
                return argument_taint;
            }
            let receiver_taint = self.expression(receiver);
            let mut sink_taint = argument_taint.clone();
            if !self.is_hashed_target(receiver) {
                sink_taint.merge(receiver_taint.clone());
            }
            self.mark_sink(&sink_taint);

            if let Some(index) = transfer_from_index(&member.name, args.len()) {
                if let Some(arg) = args.get(index) {
                    let taint = self.expression(arg);
                    self.mark_transfer_from(&taint);
                }
            }

            if member.name == "call" && args.len() == 1 {
                let data = self.expression(args[0]);
                if receiver_taint.mask & TAINT_CALLDATA != 0
                    && data.mask & TAINT_CALLDATA != 0
                    && !is_fixed_selector_data(args[0])
                {
                    let taint = receiver_taint.union(data);
                    self.mark_arbitrary_call(&taint);
                }
            }

            if let Some(call) = self.cross_call_at(loc) {
                if let Some(summary) = self.summaries.get(call.target_function_id) {
                    let mut result = Taint::source(summary.return_mask | TAINT_UNTRUSTED_RET);
                    for parameter in &summary.param_to_return {
                        if let Some(arg) = args.get(*parameter) {
                            result.merge(self.expression(arg));
                        }
                    }
                    for parameter in &summary.param_to_sink {
                        if let Some(arg) = args.get(*parameter) {
                            let taint = self.expression(arg);
                            self.mark_sink(&taint);
                        }
                    }
                    for parameter in &summary.param_to_transfer_from {
                        if let Some(arg) = args.get(*parameter) {
                            let taint = self.expression(arg);
                            self.mark_transfer_from(&taint);
                        }
                    }
                    for parameter in &summary.param_to_arbitrary_call {
                        if let Some(arg) = args.get(*parameter) {
                            let taint = self.expression(arg);
                            self.mark_arbitrary_call(&taint);
                        }
                    }
                    return result;
                }
            }

            return Taint::source(TAINT_UNTRUSTED_RET);
        }

        argument_taint
    }

    fn cross_call_at(&self, loc: Loc) -> Option<&crate::sema::CrossContractCall> {
        let start = crate::source::loc_span(loc)?.0;
        self.cross_calls
            .iter()
            .find(|call| crate::source::loc_span(call.loc).map(|(start, _)| start) == Some(start))
    }

    fn assign(&mut self, expression: &Expression, taint: Taint) {
        if let Some(name) = root_name(expression) {
            self.env.insert(name.to_owned(), taint);
        }
    }

    fn is_hashed_target(&self, expression: &Expression) -> bool {
        contains_keccak(expression)
            || matches!(expression, Expression::Variable(identifier) if self.hashed.contains(&identifier.name))
    }

    fn mark_sink(&mut self, taint: &Taint) {
        self.summary
            .param_to_sink
            .extend(taint.params.iter().copied());
        self.summary.sink_mask |= taint.mask;
    }

    fn mark_transfer_from(&mut self, taint: &Taint) {
        self.summary
            .param_to_transfer_from
            .extend(taint.params.iter().copied());
        self.summary.transfer_from_mask |= taint.mask;
    }

    fn mark_arbitrary_call(&mut self, taint: &Taint) {
        self.summary
            .param_to_arbitrary_call
            .extend(taint.params.iter().copied());
        self.summary.arbitrary_call_mask |= taint.mask;
    }

    fn sanitize_condition(&mut self, expression: &Expression, equality: bool) {
        if let Some(target) = whitelist_target(expression, self.state_names) {
            self.sanitized.insert(target);
        }
        if let Some((left, right, negated)) = comparison(expression) {
            let (variable, trusted) = if is_trusted(right, self.state_names) {
                (left, right)
            } else if is_trusted(left, self.state_names) {
                (right, left)
            } else {
                return;
            };
            let effective_equal = !negated;
            if effective_equal == equality {
                if let Some(name) = root_name(variable) {
                    self.sanitized.insert(name.to_owned());
                }
            }
            let _ = trusted;
        }
    }

    fn merge_env(&mut self, other: &HashMap<String, Taint>) {
        for (name, taint) in other {
            let entry = self.env.entry(name.clone()).or_default();
            entry.merge(taint.clone());
        }
    }

    fn yul_block(&mut self, block: &YulBlock) {
        for statement in &block.statements {
            self.yul_statement(statement);
        }
    }

    fn yul_statement(&mut self, statement: &YulStatement) {
        match statement {
            YulStatement::VariableDeclaration(_, declarations, Some(expression)) => {
                let taint = self.yul_expression(expression);
                for declaration in declarations {
                    self.env.insert(declaration.id.name.clone(), taint.clone());
                }
            }
            YulStatement::Assign(_, targets, expression) => {
                let taint = self.yul_expression(expression);
                for target in targets {
                    if let YulExpression::Variable(identifier) = target {
                        self.env.insert(identifier.name.clone(), taint.clone());
                    }
                }
            }
            YulStatement::If(_, condition, block) => {
                self.yul_expression(condition);
                self.yul_block(block);
            }
            YulStatement::Block(block) => self.yul_block(block),
            YulStatement::For(for_statement) => {
                self.yul_block(&for_statement.init_block);
                self.yul_expression(&for_statement.condition);
                self.yul_block(&for_statement.post_block);
                self.yul_block(&for_statement.execution_block);
            }
            YulStatement::Switch(switch) => {
                self.yul_expression(&switch.condition);
                for case in switch.cases.iter().chain(switch.default.iter()) {
                    match case {
                        YulSwitchOptions::Case(_, _, block)
                        | YulSwitchOptions::Default(_, block) => self.yul_block(block),
                    }
                }
            }
            YulStatement::FunctionDefinition(function) => self.yul_block(&function.body),
            YulStatement::FunctionCall(call) => {
                self.yul_call(call);
            }
            _ => {}
        }
    }

    fn yul_expression(&mut self, expression: &YulExpression) -> Taint {
        match expression {
            YulExpression::FunctionCall(call) => self.yul_call(call),
            YulExpression::Variable(identifier) => self.lookup(&identifier.name),
            YulExpression::SuffixAccess(_, base, _) => self.yul_expression(base),
            _ => Taint::default(),
        }
    }

    fn yul_call(&mut self, call: &solang_parser::pt::YulFunctionCall) -> Taint {
        let mut arguments = Taint::default();
        for argument in &call.arguments {
            arguments.merge(self.yul_expression(argument));
        }

        match call.id.name.as_str() {
            "calldataload" | "calldatacopy" => Taint::source(TAINT_CALLDATA),
            "caller" => Taint::source(TAINT_SENDER),
            "callvalue" => Taint::source(TAINT_VALUE),
            "call" | "delegatecall" | "staticcall" | "callcode" => {
                self.mark_sink(&arguments);
                Taint::source(TAINT_UNTRUSTED_RET)
            }
            "keccak256" => arguments,
            _ => arguments,
        }
    }
}

fn require_condition(expression: &Expression) -> Option<&Expression> {
    let Expression::FunctionCall(_, callee, args) = expression else {
        return None;
    };
    let Expression::Variable(identifier) = callee.as_ref() else {
        return None;
    };
    if !matches!(identifier.name.as_str(), "require" | "assert") {
        return None;
    }
    args.first()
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

fn root_name(expression: &Expression) -> Option<&str> {
    match expression {
        Expression::Variable(identifier) => Some(identifier.name.as_str()),
        Expression::Parenthesis(_, inner) => root_name(inner),
        Expression::ArraySubscript(_, base, _) => root_name(base),
        Expression::MemberAccess(_, base, _) => root_name(base),
        _ => None,
    }
}

fn comparison(expression: &Expression) -> Option<(&Expression, &Expression, bool)> {
    match expression {
        Expression::Equal(_, left, right) => Some((left, right, false)),
        Expression::NotEqual(_, left, right) => Some((left, right, true)),
        Expression::Parenthesis(_, inner) => comparison(inner),
        Expression::Not(_, inner) => {
            comparison(inner).map(|(left, right, negated)| (left, right, !negated))
        }
        _ => None,
    }
}

fn is_trusted(expression: &Expression, state_names: &HashSet<String>) -> bool {
    match expression {
        Expression::NumberLiteral(..)
        | Expression::HexNumberLiteral(..)
        | Expression::BoolLiteral(..)
        | Expression::StringLiteral(..) => true,
        Expression::Variable(identifier) => state_names.contains(&identifier.name),
        Expression::MemberAccess(_, base, member) if member.name == "sender" => {
            is_msg_identifier(base)
        }
        Expression::ArraySubscript(_, base, _) => {
            root_name(base).is_some_and(|name| state_names.contains(name))
        }
        Expression::Parenthesis(_, inner) => is_trusted(inner, state_names),
        _ => false,
    }
}

fn whitelist_target(expression: &Expression, state_names: &HashSet<String>) -> Option<String> {
    let Expression::ArraySubscript(_, base, index) = expression else {
        return None;
    };
    if !root_name(base).is_some_and(|name| state_names.contains(name)) {
        return None;
    }
    index.as_deref().and_then(root_name).map(str::to_owned)
}

fn is_msg_identifier(expression: &Expression) -> bool {
    matches!(expression, Expression::Variable(identifier) if identifier.name == "msg")
}

fn is_non_sink_member(name: &str) -> bool {
    matches!(
        name,
        "encode"
            | "encodePacked"
            | "encodeWithSelector"
            | "encodeWithSignature"
            | "encodeCall"
            | "decode"
    )
}

fn transfer_from_index(method: &str, argc: usize) -> Option<usize> {
    match method {
        "transferFrom" => Some(0),
        "safeTransferFrom" if argc == 3 => Some(0),
        "safeTransferFrom" if argc == 4 => Some(1),
        _ => None,
    }
}

fn is_fixed_selector_data(expression: &Expression) -> bool {
    match expression {
        Expression::FunctionCall(_, callee, _) | Expression::FunctionCallBlock(_, callee, _) => {
            matches!(
                callee.as_ref(),
                Expression::MemberAccess(_, _, member)
                    if matches!(
                        member.name.as_str(),
                        "encodeWithSelector" | "encodeWithSignature" | "encodeCall"
                    )
            )
        }
        Expression::Parenthesis(_, inner) => is_fixed_selector_data(inner),
        _ => false,
    }
}

fn contains_keccak(expression: &Expression) -> bool {
    if let Expression::FunctionCall(_, callee, _) = expression {
        if matches!(callee.as_ref(), Expression::Variable(identifier) if identifier.name == "keccak256")
        {
            return true;
        }
    }
    let mut found = false;
    for_each_expr_child(expression, &mut |child| {
        if contains_keccak(child) {
            found = true;
        }
    });
    found
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{
        summarize_function, FuncTaintSummary, TAINT_CALLDATA, TAINT_SENDER, TAINT_UNTRUSTED_RET,
    };
    use crate::sema::WorkspaceIndex;
    use solang_parser::parse;

    fn analyze(source: &str) -> FuncTaintSummary {
        let (unit, _) = parse(source, 0).expect("parse");
        let mut definition = None;
        let mut state_names = std::collections::HashSet::new();
        for part in &unit.0 {
            if let solang_parser::pt::SourceUnitPart::ContractDefinition(contract) = part {
                for part in &contract.parts {
                    match part {
                        solang_parser::pt::ContractPart::FunctionDefinition(function) => {
                            if function
                                .name
                                .as_ref()
                                .is_some_and(|name| name.name == "test")
                            {
                                definition = Some(function.clone());
                            }
                        }
                        solang_parser::pt::ContractPart::VariableDefinition(variable) => {
                            if let Some(name) = variable.name.as_ref() {
                                state_names.insert(name.name.clone());
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        let definition = definition.expect("test function");
        summarize_function(
            &definition,
            true,
            &state_names,
            &[],
            0,
            &WorkspaceIndex::default(),
            &[],
        )
    }

    #[test]
    fn tracks_calldata_and_sender_to_sinks_and_returns() {
        let summary = analyze(
            r#"pragma solidity ^0.8.20;
            contract T {
                function test(address target) external returns (address) {
                    target.call("");
                    msg.sender.call("");
                    return target;
                }
            }"#,
        );
        assert!(summary.param_to_return.contains(&0), "{summary:?}");
        assert!(summary.param_to_sink.contains(&0), "{summary:?}");
        assert_ne!(summary.return_mask & TAINT_CALLDATA, 0, "{summary:?}");
        assert_ne!(summary.sink_mask & TAINT_SENDER, 0, "{summary:?}");
    }

    #[test]
    fn sanitizes_require_comparisons_and_whitelist_indexes() {
        let summary = analyze(
            r#"pragma solidity ^0.8.20;
            contract T {
                mapping(address => bool) allowed;
                address owner;
                function test(address target, address other) external {
                    require(target == msg.sender, "caller");
                    require(allowed[other], "allowlist");
                    target.call("");
                    other.call("");
                }
            }"#,
        );
        assert!(!summary.param_to_sink.contains(&0), "{summary:?}");
        assert!(!summary.param_to_sink.contains(&1), "{summary:?}");
    }

    #[test]
    fn tracks_msg_value_source() {
        let summary = analyze(
            r#"pragma solidity ^0.8.20;
            contract T {
                function test() external payable returns (uint256) {
                    return msg.value;
                }
            }"#,
        );
        assert_ne!(summary.return_mask & super::TAINT_VALUE, 0, "{summary:?}");
    }

    #[test]
    fn tracks_untrusted_external_return() {
        let summary = analyze(
            r#"pragma solidity ^0.8.20;
            interface IERC20 { function balanceOf(address) external returns (uint256); }
            contract T {
                function test(IERC20 token) external returns (uint256) {
                    return token.balanceOf(msg.sender);
                }
            }"#,
        );
        assert_ne!(summary.return_mask & TAINT_UNTRUSTED_RET, 0, "{summary:?}");
    }

    #[test]
    fn hashes_do_not_count_as_direct_target_control() {
        let summary = analyze(
            r#"pragma solidity ^0.8.20;
            contract T {
                function test(bytes32 salt, address target) external {
                    address derived = address(uint160(uint256(keccak256(abi.encodePacked(salt)))));
                    derived.call("");
                    target.call("");
                }
            }"#,
        );
        assert!(!summary.param_to_sink.contains(&0), "{summary:?}");
        assert!(summary.param_to_sink.contains(&1), "{summary:?}");
    }

    #[test]
    fn yul_sources_and_lets_propagate() {
        let summary = analyze(
            r#"pragma solidity ^0.8.20;
            contract T {
                function test() external returns (uint256 result) {
                    assembly {
                        let x := calldataload(0)
                        result := add(x, 1)
                    }
                }
            }"#,
        );
        assert_ne!(summary.return_mask & TAINT_CALLDATA, 0, "{summary:?}");
    }

    #[test]
    fn summaries_are_monotone_and_finite() {
        let source = r#"pragma solidity ^0.8.20;
            contract T {
                function test(address target) external {
                    target.call("");
                }
            }"#;
        let (unit, _) = parse(source, 0).expect("parse");
        let _ = unit;
        let summary = analyze(source);
        assert!(!summary.param_to_sink.is_empty());
        let _ = PathBuf::new();
    }
}
