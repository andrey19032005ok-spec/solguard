//! Small, exhaustive AST traversal helpers shared by the detectors.
//!
//! These helpers deliberately walk every child node: no regular expressions
//! and no "best effort" skipping. The compiler enforces exhaustiveness over
//! the `solang-parser` expression and statement enums.

use solang_parser::pt::{CatchClause, Expression, Statement};

/// Calls `visit` for a statement and every statement nested below it.
pub fn for_each_statement<F>(statement: &Statement, visit: &mut F)
where
    F: FnMut(&Statement),
{
    visit(statement);

    match statement {
        Statement::Block { statements, .. } => {
            for statement in statements {
                for_each_statement(statement, visit);
            }
        }
        Statement::If(_, _, then_branch, else_branch) => {
            for_each_statement(then_branch, visit);
            if let Some(else_branch) = else_branch {
                for_each_statement(else_branch, visit);
            }
        }
        Statement::While(_, _, body) => for_each_statement(body, visit),
        Statement::DoWhile(_, body, _) => for_each_statement(body, visit),
        Statement::For(_, init, _, _, body) => {
            if let Some(init) = init {
                for_each_statement(init, visit);
            }
            if let Some(body) = body {
                for_each_statement(body, visit);
            }
        }
        Statement::Try(_, _, returns, catches) => {
            if let Some((_, body)) = returns {
                for_each_statement(body, visit);
            }
            for catch in catches {
                match catch {
                    CatchClause::Simple(_, _, body) | CatchClause::Named(_, _, _, body) => {
                        for_each_statement(body, visit);
                    }
                }
            }
        }
        _ => {}
    }
}

/// Calls `visit` for every expression that is directly owned by `statement`.
/// Nested statements are handled by [`for_each_statement`].
pub fn for_each_statement_expression<F>(statement: &Statement, visit: &mut F)
where
    F: FnMut(&Expression),
{
    match statement {
        Statement::If(_, condition, _, _) => visit(condition),
        Statement::While(_, condition, _) => visit(condition),
        Statement::DoWhile(_, _, condition) => visit(condition),
        Statement::For(_, _, condition, next, _) => {
            if let Some(condition) = condition {
                visit(condition);
            }
            if let Some(next) = next {
                visit(next);
            }
        }
        Statement::Expression(_, expression) => visit(expression),
        Statement::VariableDefinition(_, _, Some(initializer)) => visit(initializer),
        Statement::Return(_, Some(expression)) => visit(expression),
        Statement::Revert(_, _, args) => {
            for arg in args {
                visit(arg);
            }
        }
        Statement::RevertNamedArgs(_, _, args) => {
            for arg in args {
                visit(&arg.expr);
            }
        }
        Statement::Emit(_, expression) => visit(expression),
        Statement::Try(_, expression, _, _) => visit(expression),
        Statement::Args(_, args) => {
            for arg in args {
                visit(&arg.expr);
            }
        }
        _ => {}
    }
}

/// Calls `visit` once for every direct child expression of `expression`.
pub fn for_each_expr_child<F>(expression: &Expression, visit: &mut F)
where
    F: FnMut(&Expression),
{
    use Expression::*;

    match expression {
        // Unary operators.
        PostIncrement(_, inner)
        | PostDecrement(_, inner)
        | New(_, inner)
        | Parenthesis(_, inner)
        | Not(_, inner)
        | BitwiseNot(_, inner)
        | Delete(_, inner)
        | PreIncrement(_, inner)
        | PreDecrement(_, inner)
        | UnaryPlus(_, inner)
        | Negate(_, inner) => visit(inner),

        // Binary operators, including comparisons and assignments.
        Power(_, left, right)
        | Multiply(_, left, right)
        | Divide(_, left, right)
        | Modulo(_, left, right)
        | Add(_, left, right)
        | Subtract(_, left, right)
        | ShiftLeft(_, left, right)
        | ShiftRight(_, left, right)
        | BitwiseAnd(_, left, right)
        | BitwiseXor(_, left, right)
        | BitwiseOr(_, left, right)
        | Less(_, left, right)
        | More(_, left, right)
        | LessEqual(_, left, right)
        | MoreEqual(_, left, right)
        | Equal(_, left, right)
        | NotEqual(_, left, right)
        | And(_, left, right)
        | Or(_, left, right)
        | Assign(_, left, right)
        | AssignOr(_, left, right)
        | AssignAnd(_, left, right)
        | AssignXor(_, left, right)
        | AssignShiftLeft(_, left, right)
        | AssignShiftRight(_, left, right)
        | AssignAdd(_, left, right)
        | AssignSubtract(_, left, right)
        | AssignMultiply(_, left, right)
        | AssignDivide(_, left, right)
        | AssignModulo(_, left, right) => {
            visit(left);
            visit(right);
        }

        ConditionalOperator(_, condition, then_expr, else_expr) => {
            visit(condition);
            visit(then_expr);
            visit(else_expr);
        }

        ArraySubscript(_, array, index) => {
            visit(array);
            if let Some(index) = index {
                visit(index);
            }
        }

        ArraySlice(_, array, start, end) => {
            visit(array);
            if let Some(start) = start {
                visit(start);
            }
            if let Some(end) = end {
                visit(end);
            }
        }

        MemberAccess(_, base, _) => visit(base),

        FunctionCall(_, callee, args) => {
            visit(callee);
            for arg in args {
                visit(arg);
            }
        }

        FunctionCallBlock(_, callee, block) => {
            visit(callee);
            if let Statement::Args(_, args) = block.as_ref() {
                for arg in args {
                    visit(&arg.expr);
                }
            }
        }

        NamedFunctionCall(_, callee, args) => {
            visit(callee);
            for arg in args {
                visit(&arg.expr);
            }
        }

        List(_, parameters) => {
            for (_, parameter) in parameters {
                if let Some(parameter) = parameter {
                    visit(&parameter.ty);
                }
            }
        }

        ArrayLiteral(_, elements) => {
            for element in elements {
                visit(element);
            }
        }

        // Leaf expressions: no child expressions.
        BoolLiteral(..)
        | NumberLiteral(..)
        | RationalNumberLiteral(..)
        | HexNumberLiteral(..)
        | StringLiteral(..)
        | Type(..)
        | HexLiteral(..)
        | AddressLiteral(..)
        | Variable(..) => {}
    }
}
