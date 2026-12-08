//! Shared helpers for token-aware detectors.

use std::path::Path;

use solang_parser::helpers::CodeLocation;
use solang_parser::pt::{Expression, Statement, Type};

use crate::ast::{for_each_expr_child, for_each_statement, for_each_statement_expression};
use crate::sema::{AnalysisContext, ContractKind, FunctionInfo};
use crate::source;

pub fn is_mock_or_test_path(path: &Path) -> bool {
    let path = path
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('\\', "/");
    path.contains("/mock")
        || path.contains("/mocks/")
        || path.contains("/test/")
        || path.contains("/tests/")
        || path.ends_with("mock.sol")
        || path.ends_with("mocks.sol")
}

pub fn is_application_contract(context: &AnalysisContext, function: &FunctionInfo) -> bool {
    if is_mock_or_test_path(&context.path) {
        return false;
    }
    let Some(index) = function.contract_index else {
        return false;
    };
    let Some(contract) = context.contracts.get(index) else {
        return false;
    };
    !matches!(
        contract.kind,
        ContractKind::Interface | ContractKind::Library
    )
}

pub fn is_token_type(type_name: &str) -> bool {
    let lower = type_name.to_ascii_lowercase();
    lower.contains("erc20")
        || lower.contains("token")
        || lower.contains("weth")
        || lower.contains("usdc")
        || lower.contains("usdt")
        || lower.contains("dai")
        || lower.contains("stablecoin")
}

pub fn token_names(context: &AnalysisContext, function: &FunctionInfo) -> Vec<String> {
    let mut names = function
        .params
        .iter()
        .filter(|parameter| is_token_type(&parameter.type_name))
        .filter_map(|parameter| parameter.name.clone())
        .collect::<Vec<_>>();
    for variable in &context.state_variables {
        if variable.is_constant || variable.is_immutable || !is_token_type(&variable.type_name) {
            continue;
        }
        if !names.iter().any(|name| name == &variable.name) {
            names.push(variable.name.clone());
        }
    }
    names
}

pub fn is_named_token(expression: &Expression, names: &[String]) -> bool {
    root_name(expression).is_some_and(|name| names.iter().any(|candidate| candidate == name))
}

pub fn is_arbitrary_token_expression(
    context: &AnalysisContext,
    names: &[String],
    expression: &Expression,
) -> bool {
    if is_named_token(expression, names) {
        return true;
    }
    let Some(root) = root_name(expression) else {
        return false;
    };
    context
        .state_variables
        .iter()
        .find(|variable| variable.name == root)
        .is_some_and(|variable| {
            !variable.is_constant && !variable.is_immutable && is_token_type(&variable.type_name)
        })
}

pub fn root_name(expression: &Expression) -> Option<&str> {
    match expression {
        Expression::Variable(identifier) => Some(identifier.name.as_str()),
        Expression::Parenthesis(_, inner) => root_name(inner),
        Expression::ArraySubscript(_, base, _) | Expression::ArraySlice(_, base, _, _) => {
            root_name(base)
        }
        Expression::MemberAccess(_, base, _) => root_name(base),
        Expression::FunctionCall(_, callee, _) => root_name(callee),
        Expression::List(_, parameters) => parameters.iter().find_map(|(_, parameter)| {
            parameter
                .as_ref()
                .and_then(|parameter| root_name(&parameter.ty))
        }),
        _ => None,
    }
}

pub fn unwrap_cast(expression: &Expression) -> &Expression {
    match expression {
        Expression::Parenthesis(_, inner)
        | Expression::UnaryPlus(_, inner)
        | Expression::Negate(_, inner) => unwrap_cast(inner),
        Expression::FunctionCall(_, callee, args) if args.len() == 1 && is_address_cast(callee) => {
            unwrap_cast(&args[0])
        }
        _ => expression,
    }
}

pub fn is_address_cast(expression: &Expression) -> bool {
    match expression {
        Expression::Variable(identifier) => {
            matches!(identifier.name.as_str(), "address" | "payable")
        }
        Expression::Type(_, ty) => {
            matches!(ty, Type::Address | Type::AddressPayable | Type::Payable)
        }
        Expression::Parenthesis(_, inner) => is_address_cast(inner),
        _ => false,
    }
}

pub fn is_address_this(expression: &Expression) -> bool {
    match unwrap_cast(expression) {
        Expression::FunctionCall(_, callee, args) if args.len() == 1 => {
            is_address_cast(callee)
                && matches!(&args[0], Expression::Variable(identifier) if identifier.name == "this")
        }
        Expression::Variable(identifier) => identifier.name == "this",
        _ => false,
    }
}

pub fn is_msg_sender(expression: &Expression) -> bool {
    matches!(
        unwrap_cast(expression),
        Expression::MemberAccess(_, base, member)
            if member.name == "sender"
                && matches!(base.as_ref(), Expression::Variable(identifier) if identifier.name == "msg")
    )
}

pub fn expression_text(
    context: &AnalysisContext,
    expression: &Expression,
) -> Option<(usize, String)> {
    let (start, end) = source::loc_span(expression.loc())?;
    let text = context.source.get(start..end)?.trim().to_owned();
    (!text.is_empty()).then_some((start, text))
}

pub fn function_text(context: &AnalysisContext, function: &FunctionInfo) -> String {
    function
        .body()
        .and_then(|body| source::loc_span(body.loc()))
        .and_then(|(start, end)| context.source.get(start..end))
        .unwrap_or_default()
        .to_owned()
}

pub fn has_balance_delta(body: &Statement) -> bool {
    let mut balance_reads = 0;
    let mut subtracts_balance = false;
    for_each_statement(body, &mut |statement| {
        for_each_statement_expression(statement, &mut |expression| {
            count_balance_reads(expression, &mut balance_reads);
            if let Expression::Subtract(_, left, right) = expression {
                if contains_balance_read(left) || contains_balance_read(right) {
                    subtracts_balance = true;
                }
            }
        });
    });
    balance_reads >= 2 && subtracts_balance
}

fn count_balance_reads(expression: &Expression, count: &mut usize) {
    if is_contract_balance_read(expression) {
        *count += 1;
    }
    for_each_expr_child(expression, &mut |child| count_balance_reads(child, count));
}

fn contains_balance_read(expression: &Expression) -> bool {
    if is_contract_balance_read(expression) {
        return true;
    }
    let mut found = false;
    for_each_expr_child(expression, &mut |child| {
        if contains_balance_read(child) {
            found = true;
        }
    });
    found
}

pub fn is_contract_balance_read(expression: &Expression) -> bool {
    let Expression::FunctionCall(_, callee, args) = expression else {
        return false;
    };
    args.len() == 1
        && matches!(
            callee.as_ref(),
            Expression::MemberAccess(_, _, member) if member.name == "balanceOf"
        )
        && is_address_this(&args[0])
}
