//! SOL-129: arbitrary `from` in ERC20 `transferFrom` / `safeTransferFrom`.
//!
//! A public entry point must not let the caller choose an arbitrary `from`
//! address for an allowance-backed transfer. The caller could spend allowances
//! granted to the contract by other users. `msg.sender` (or an explicitly
//! validated `from == msg.sender`) is safe.

use std::collections::HashSet;

use solang_parser::pt::{Expression, Loc, Statement};

use crate::ast::{for_each_expr_child, for_each_statement, for_each_statement_expression};
use crate::detector::{Detector, Finding, Severity};
use crate::sema::AnalysisContext;

const RULE_ID: &str = "SOL-129";
const RULE_NAME: &str = "arbitrary-from-erc20";
const TITLE: &str = "Arbitrary `from` in ERC20 transferFrom";
const RECOMMENDATION: &str =
    "Use `msg.sender` as the `from` address, or require `from == msg.sender` before calling \
     `transferFrom`/`safeTransferFrom`. Never let an untrusted caller spend another user's \
     allowance to this contract.";

pub struct ArbitraryFromErc20Detector;

impl Detector for ArbitraryFromErc20Detector {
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
            if function.inherited || !function.is_exposed() {
                continue;
            }
            if matches!(
                function.name.to_ascii_lowercase().as_str(),
                "transferfrom" | "safetransferfrom"
            ) {
                continue;
            }
            let Some(body) = function.body() else {
                continue;
            };
            let mut from_names = function
                .params
                .iter()
                .filter_map(|parameter| parameter.name.clone())
                .collect::<HashSet<_>>();
            let params = from_names.clone();
            collect_from_aliases(body, &params, &mut from_names);
            if from_names.is_empty() || validates_from_as_sender(body, &from_names) {
                continue;
            }

            let mut seen = HashSet::new();
            let callback_receivers = flash_loan_receivers(body);
            let before = findings.len();
            for_each_statement(body, &mut |statement| {
                for_each_statement_expression(statement, &mut |expression| {
                    check_call(
                        context,
                        function.display_name.as_str(),
                        expression,
                        &from_names,
                        &callback_receivers,
                        &mut seen,
                        &mut findings,
                    );
                });
            });

            let callback_param_indices = function
                .params
                .iter()
                .enumerate()
                .filter_map(|(index, parameter)| {
                    parameter
                        .name
                        .as_ref()
                        .filter(|name| callback_receivers.contains(*name))
                        .map(|_| index)
                })
                .collect::<HashSet<_>>();
            let uncovered_from = function
                .taint_summary
                .param_to_transfer_from
                .iter()
                .any(|index| !callback_param_indices.contains(index));
            if findings.len() == before
                && uncovered_from
                && !function.taint_summary.param_to_transfer_from.is_empty()
            {
                let params = function
                    .taint_summary
                    .param_to_transfer_from
                    .iter()
                    .filter(|index| !callback_param_indices.contains(index))
                    .filter_map(|index| function.params.get(*index))
                    .filter_map(|parameter| parameter.name.as_deref())
                    .collect::<Vec<_>>();
                let parameter_text = if params.is_empty() {
                    "an unvalidated parameter".to_owned()
                } else {
                    format!("`{}`", params.join("`, `"))
                };
                findings.push(context.finding(
                    RULE_ID,
                    TITLE,
                    Severity::Critical,
                    format!(
                        "`{}` passes {parameter_text} through an internal or cross-contract \
                         call to an ERC20 `transferFrom`/`safeTransferFrom` sink without \
                         validating it against `msg.sender`. Any caller can spend another user's \
                         allowance granted to this contract.",
                        function.display_name
                    ),
                    RECOMMENDATION,
                    function.loc,
                ));
            }
        }

        findings
    }
}

fn check_call(
    context: &AnalysisContext,
    function: &str,
    expression: &Expression,
    from_names: &HashSet<String>,
    callback_receivers: &HashSet<String>,
    seen: &mut HashSet<Loc>,
    findings: &mut Vec<Finding>,
) {
    if let Expression::FunctionCall(loc, callee, args) = expression {
        if let Some((method, base_name)) = called_member(callee) {
            if base_name.is_some_and(|name| name.eq_ignore_ascii_case("super")) {
                return;
            }
            let indices = from_argument_indices(method, base_name, args);
            for index in indices {
                let Some(argument) = args.get(index) else {
                    continue;
                };
                if is_msg_sender(argument) {
                    continue;
                }
                let Some(name) = parameter_name(argument, from_names) else {
                    continue;
                };
                // ERC-3156 pulls repayment from the receiver that was just
                // called back. That is consensual, not an arbitrary third
                // party's allowance.
                if callback_receivers.contains(name) {
                    continue;
                }
                if !seen.insert(*loc) {
                    continue;
                }
                let description = format!(
                    "`{function}` calls `{method}` with `from` taken from a function parameter. \
                     Any caller can pass another user's address and spend allowances that were \
                     granted to this contract, moving funds the caller does not own."
                );
                findings.push(context.finding(
                    RULE_ID,
                    TITLE,
                    Severity::Critical,
                    description,
                    RECOMMENDATION,
                    *loc,
                ));
            }
        }
    }

    for_each_expr_child(expression, &mut |child| {
        check_call(
            context,
            function,
            child,
            from_names,
            callback_receivers,
            seen,
            findings,
        )
    });
}

fn flash_loan_receivers(body: &Statement) -> HashSet<String> {
    let mut receivers = HashSet::new();
    for_each_statement(body, &mut |statement| {
        for_each_statement_expression(statement, &mut |expression| {
            collect_flash_loan_receivers(expression, &mut receivers);
        });
    });
    receivers
}

fn collect_flash_loan_receivers(expression: &Expression, receivers: &mut HashSet<String>) {
    if let Expression::FunctionCall(_, callee, _) = expression {
        if let Some((method, base_name)) = called_member(callee) {
            if method == "onFlashLoan" {
                if let Some(name) = base_name {
                    receivers.insert(name.to_owned());
                }
            }
        }
    }
    for_each_expr_child(expression, &mut |child| {
        collect_flash_loan_receivers(child, receivers);
    });
}

fn called_member(expression: &Expression) -> Option<(&str, Option<&str>)> {
    match expression {
        Expression::MemberAccess(_, base, member) => {
            let base_name = match base.as_ref() {
                Expression::Variable(identifier) => Some(identifier.name.as_str()),
                _ => None,
            };
            Some((member.name.as_str(), base_name))
        }
        Expression::FunctionCallBlock(_, inner, _) => called_member(inner),
        Expression::Parenthesis(_, inner) => called_member(inner),
        _ => None,
    }
}

fn from_argument_indices(method: &str, base_name: Option<&str>, args: &[Expression]) -> Vec<usize> {
    match method {
        "transferFrom" => vec![0],
        "safeTransferFrom" if args.len() == 3 => vec![0],
        "safeTransferFrom" if args.len() == 4 => {
            // `SafeERC20.safeTransferFrom(token, from, to, amount)` is a
            // library call with the token first; ERC721's four-argument form
            // has `from` first.
            if base_name.is_some_and(|name| {
                name.eq_ignore_ascii_case("SafeERC20")
                    || name.eq_ignore_ascii_case("SafeERC20Upgradeable")
            }) {
                vec![1]
            } else {
                vec![0]
            }
        }
        _ => Vec::new(),
    }
}

fn is_parameter(expression: &Expression, from_names: &HashSet<String>) -> bool {
    parameter_name(expression, from_names).is_some()
}

fn parameter_name<'a>(expression: &'a Expression, from_names: &HashSet<String>) -> Option<&'a str> {
    match unwrap_cast(expression) {
        Expression::Variable(identifier) if from_names.contains(&identifier.name) => {
            Some(&identifier.name)
        }
        _ => None,
    }
}

fn is_msg_sender(expression: &Expression) -> bool {
    match unwrap_cast(expression) {
        Expression::MemberAccess(_, base, member) => {
            member.name == "sender"
                && matches!(base.as_ref(), Expression::Variable(identifier) if identifier.name == "msg")
        }
        _ => false,
    }
}

fn unwrap_cast(expression: &Expression) -> &Expression {
    match expression {
        Expression::Parenthesis(_, inner) => unwrap_cast(inner),
        Expression::FunctionCall(_, callee, args) if args.len() == 1 && is_address_cast(callee) => {
            unwrap_cast(&args[0])
        }
        _ => expression,
    }
}

fn is_address_cast(expression: &Expression) -> bool {
    match expression {
        Expression::Variable(identifier) => {
            matches!(identifier.name.as_str(), "address" | "payable")
        }
        Expression::Type(_, ty) => matches!(
            ty,
            solang_parser::pt::Type::Address
                | solang_parser::pt::Type::AddressPayable
                | solang_parser::pt::Type::Payable
        ),
        Expression::Parenthesis(_, inner) => is_address_cast(inner),
        _ => false,
    }
}

fn collect_from_aliases(
    body: &Statement,
    parameters: &HashSet<String>,
    aliases: &mut HashSet<String>,
) {
    for_each_statement(body, &mut |statement| match statement {
        Statement::VariableDefinition(_, declaration, Some(initializer)) => {
            if let (Some(name), Expression::Variable(source)) = (&declaration.name, initializer) {
                if parameters.contains(&source.name) {
                    aliases.insert(name.name.clone());
                }
            }
        }
        Statement::Expression(_, Expression::Assign(_, left, right)) => {
            if let (Expression::Variable(target), Expression::Variable(source)) =
                (left.as_ref(), right.as_ref())
            {
                if parameters.contains(&source.name) {
                    aliases.insert(target.name.clone());
                }
            }
        }
        _ => {}
    });
}

fn validates_from_as_sender(body: &Statement, from_names: &HashSet<String>) -> bool {
    let mut found = false;
    for_each_statement(body, &mut |statement| {
        let condition = match statement {
            Statement::If(_, condition, _, _) => Some(condition),
            Statement::While(_, condition, _) => Some(condition),
            Statement::Expression(_, expression) => require_condition(expression),
            _ => None,
        };
        if let Some(condition) = condition {
            if condition_compares_from_to_sender(condition, from_names) {
                found = true;
            }
        }
    });
    found
}

fn require_condition(expression: &Expression) -> Option<&Expression> {
    match expression {
        Expression::Parenthesis(_, inner) => require_condition(inner),
        Expression::FunctionCall(_, callee, args) => match callee.as_ref() {
            Expression::Variable(identifier)
                if matches!(identifier.name.as_str(), "require" | "assert") =>
            {
                args.first()
            }
            _ => None,
        },
        _ => None,
    }
}

fn condition_compares_from_to_sender(
    expression: &Expression,
    from_names: &HashSet<String>,
) -> bool {
    match expression {
        Expression::Equal(_, left, right) | Expression::NotEqual(_, left, right) => {
            (is_parameter(left, from_names) && is_msg_sender(right))
                || (is_parameter(right, from_names) && is_msg_sender(left))
        }
        Expression::And(_, left, right) | Expression::Or(_, left, right) => {
            condition_compares_from_to_sender(left, from_names)
                || condition_compares_from_to_sender(right, from_names)
        }
        Expression::Not(_, inner) | Expression::Parenthesis(_, inner) => {
            condition_compares_from_to_sender(inner, from_names)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use solang_parser::parse;

    use super::ArbitraryFromErc20Detector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("source must parse");
        AnalysisContext::new(
            PathBuf::from("token.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_parameter_from_and_safe_transfer_from() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function transferFrom(address from, address to, uint256 amount) external returns (bool);
                function safeTransferFrom(address from, address to, uint256 amount) external;
            }
            library SafeERC20 {
                function safeTransferFrom(IERC20 token, address from, address to, uint256 amount) internal {}
            }
            contract Puller {
                IERC20 token;
                function pull(address from, address to, uint256 amount) external {
                    token.transferFrom(from, to, amount);
                }
                function safePull(address from, address to, uint256 amount) external {
                    token.safeTransferFrom(from, to, amount);
                }
                function staticSafePull(address from, address to, uint256 amount) external {
                    SafeERC20.safeTransferFrom(token, from, to, amount);
                }
            }
        "#;
        let findings = ArbitraryFromErc20Detector.check(&context(source));
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|finding| finding.rule_id == "SOL-129"));
    }

    #[test]
    fn accepts_erc3156_repayment_from_the_callback_receiver() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function transferFrom(address from, address to, uint256 amount) external returns (bool);
            }
            interface IERC3156FlashBorrower {
                function onFlashLoan(
                    address initiator, address token, uint256 amount, uint256 fee, bytes calldata data
                ) external returns (bytes32);
            }
            library SafeERC20 {
                function safeTransferFrom(IERC20 token, address from, address to, uint256 amount) internal {}
            }
            contract Lender {
                function flashLoan(
                    IERC3156FlashBorrower receiver, IERC20 token, uint256 amount, bytes calldata data
                ) external {
                    if (receiver.onFlashLoan(msg.sender, address(token), amount, 0, data) != keccak256("ERC3156FlashBorrower.onFlashLoan")) {
                        revert();
                    }
                    SafeERC20.safeTransferFrom(token, address(receiver), address(this), amount);
                }
            }
            contract BadLender {
                function pull(IERC3156FlashBorrower receiver, IERC20 token, uint256 amount) external {
                    SafeERC20.safeTransferFrom(token, address(receiver), address(this), amount);
                }
            }
        "#;
        let findings = ArbitraryFromErc20Detector.check(&context(source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].description.contains("BadLender.pull"));
    }

    #[test]
    fn accepts_msg_sender_and_explicit_validation() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function transferFrom(address from, address to, uint256 amount) external returns (bool);
            }
            contract SafePuller {
                IERC20 token;
                function pullSelf(address to, uint256 amount) external {
                    token.transferFrom(msg.sender, to, amount);
                }
                function pullChecked(address from, address to, uint256 amount) external {
                    require(from == msg.sender, "not sender");
                    token.transferFrom(from, to, amount);
                }
            }
        "#;
        assert!(ArbitraryFromErc20Detector
            .check(&context(source))
            .is_empty());
    }
}
