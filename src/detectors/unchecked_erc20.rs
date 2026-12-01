//! SOL-122: ignored ERC20 `transfer` / `transferFrom` return values.
//!
//! A bare `token.transfer(to, amount)` or `token.transferFrom(from, to, amount)`
//! statement discards the boolean result. Some tokens return `false` instead of
//! reverting, so accounting continues as if the transfer succeeded.
//!
//! Native `payable(to).transfer(amount)` has a single argument and reverts on
//! failure, so it is intentionally excluded.

use solang_parser::helpers::CodeLocation;
use solang_parser::pt::{Expression, Identifier, Loc, Statement};

use crate::ast::for_each_statement;
use crate::detector::{Detector, Finding, Severity};
use crate::sema::AnalysisContext;
use crate::source;

const RULE_ID: &str = "SOL-122";
const RULE_NAME: &str = "unchecked-erc20-return";
const TITLE: &str = "Unchecked ERC20 transfer return value";
const RECOMMENDATION: &str =
    "Check the returned boolean (`require(token.transfer(to, amount))`) or use SafeERC20's \
     `safeTransfer` / `safeTransferFrom`, which revert on failure.";

pub struct UncheckedErc20Detector;

impl Detector for UncheckedErc20Detector {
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
            if function.inherited {
                continue;
            }
            let Some(body) = function.body() else {
                continue;
            };

            for_each_statement(body, &mut |statement| {
                let Statement::Expression(_, expression) = statement else {
                    return;
                };
                let Some((method, loc)) = ignored_erc20_transfer(expression, function, context)
                else {
                    return;
                };

                let description = format!(
                    "`{}` performs a bare `{method}` and discards its boolean return value. \
                     ERC20 implementations are allowed to return `false` instead of reverting; \
                     the contract then continues with stale accounting.",
                    function.display_name
                );
                findings.push(context.finding(
                    RULE_ID,
                    TITLE,
                    Severity::High,
                    description,
                    RECOMMENDATION,
                    loc,
                ));
            });
        }

        findings
    }
}

fn ignored_erc20_transfer<'a>(
    expression: &'a Expression,
    function: &crate::sema::FunctionInfo,
    context: &AnalysisContext,
) -> Option<(&'a str, Loc)> {
    let (callee, args, loc) = match expression {
        Expression::FunctionCall(loc, callee, args) => (callee.as_ref(), args, *loc),
        _ => return None,
    };

    let (base, member) = member_access(callee)?;
    if matches!(base, Expression::Variable(identifier) if identifier.name == "super") {
        return None;
    }
    if matches!(
        function.name.to_ascii_lowercase().as_str(),
        "transferfrom" | "safetransferfrom"
    ) {
        return None;
    }
    let method = member.name.as_str();
    let expected_args = match method {
        "transfer" => 2,
        "transferFrom" => 3,
        _ => return None,
    };

    if args.len() != expected_args {
        return None;
    }
    if method == "transferFrom" && receiver_is_erc721(context, function, base) {
        return None;
    }
    if receiver_is_known_reverting_transfer(context, function, base) {
        return None;
    }

    Some((method, loc))
}

fn member_access(expression: &Expression) -> Option<(&Expression, &Identifier)> {
    match expression {
        Expression::MemberAccess(_, base, member) => Some((base.as_ref(), member)),
        Expression::FunctionCallBlock(_, inner, _) | Expression::Parenthesis(_, inner) => {
            member_access(inner)
        }
        _ => None,
    }
}

fn receiver_is_erc721(
    context: &AnalysisContext,
    function: &crate::sema::FunctionInfo,
    base: &Expression,
) -> bool {
    if let Some(name) = root_identifier(base) {
        if function.params.iter().any(|parameter| {
            parameter.name.as_deref() == Some(name) && is_erc721_type(&parameter.type_name)
        }) {
            return true;
        }
        if context
            .state_variables
            .iter()
            .any(|variable| variable.name == name && is_erc721_type(&variable.type_name))
        {
            return true;
        }
    }
    if let Expression::FunctionCall(_, callee, _) = base {
        if matches!(callee.as_ref(), Expression::Variable(identifier) if identifier.name == "underlying")
            && context.source.to_ascii_lowercase().contains("ierc721")
        {
            return true;
        }
    }
    function
        .body()
        .and_then(|body| source::loc_span(body.loc()))
        .and_then(|(start, end)| context.source.get(start..end))
        .is_some_and(|text| text.contains("IERC721") || text.contains("ERC721"))
}

fn root_identifier(expression: &Expression) -> Option<&str> {
    match expression {
        Expression::Variable(identifier) => Some(identifier.name.as_str()),
        Expression::MemberAccess(_, base, _)
        | Expression::ArraySubscript(_, base, _)
        | Expression::ArraySlice(_, base, _, _)
        | Expression::Parenthesis(_, base) => root_identifier(base),
        _ => None,
    }
}

fn is_erc721_type(type_name: &str) -> bool {
    let type_name = type_name.to_ascii_lowercase();
    type_name.contains("erc721") || type_name.contains("ierc721")
}

/// Library/token wrappers whose transfer function has no meaningful boolean
/// failure mode: Uniswap v4 `CurrencyLibrary.transfer` returns void and
/// reverts, WETH9 returns true, and Uniswap V2 pairs revert on failure.
fn receiver_is_known_reverting_transfer(
    context: &AnalysisContext,
    function: &crate::sema::FunctionInfo,
    base: &Expression,
) -> bool {
    let type_name = receiver_type_name(context, function, base)
        .unwrap_or_default()
        .to_ascii_lowercase();
    type_name.contains("currency")
        || type_name.contains("weth9")
        || type_name.contains("uniswapv2pair")
        || type_name.contains("v2pair")
}

fn receiver_type_name(
    context: &AnalysisContext,
    function: &crate::sema::FunctionInfo,
    base: &Expression,
) -> Option<String> {
    if let Some(name) = root_identifier(base) {
        if let Some(parameter) = function
            .params
            .iter()
            .find(|parameter| parameter.name.as_deref() == Some(name))
        {
            return Some(parameter.type_name.clone());
        }
        if let Some(variable) = context
            .state_variables
            .iter()
            .find(|variable| variable.name == name)
        {
            return Some(variable.type_name.clone());
        }
    }
    if let Expression::FunctionCall(_, callee, _) = base {
        if let Expression::Variable(identifier) = callee.as_ref() {
            return Some(identifier.name.clone());
        }
        if let Expression::MemberAccess(_, owner, member) = callee.as_ref() {
            if let Expression::Variable(identifier) = owner.as_ref() {
                if member.name == "wrap" {
                    return Some(identifier.name.clone());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::UncheckedErc20Detector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("erc20.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_transfer_and_transfer_from_but_not_native_transfer() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function transfer(address to, uint256 amount) external returns (bool);
                function transferFrom(address from, address to, uint256 amount) external returns (bool);
            }
            contract Vault {
                function unsafe(IERC20 token, address to, address from, uint256 amount) external {
                    token.transfer(to, amount);
                    token.transferFrom(from, to, amount);
                }

                function safe(IERC20 token, address to, uint256 amount) external {
                    require(token.transfer(to, amount), "failed");
                    token.transfer{gas: 100000}(to, amount);
                }

                function native(address payable to) external {
                    to.transfer(1 ether);
                }
            }
        "#;

        let findings = UncheckedErc20Detector.check(&context(source));
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|finding| finding.rule_id == "SOL-122"));
        assert!(findings
            .iter()
            .all(|finding| finding.severity == crate::detector::Severity::High));
    }

    #[test]
    fn ignores_erc721_transfer_from_and_super_overrides() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC721 {
                function transferFrom(address from, address to, uint256 tokenId) external;
            }
            contract NFTVault {
                IERC721 public nft;
                function move(address from, address to, uint256 tokenId) external {
                    nft.transferFrom(from, to, tokenId);
                }
            }
            contract BaseToken {
                function transferFrom(address from, address to, uint256 amount) public virtual returns (bool) {
                    return true;
                }
            }
            contract Wrapper is BaseToken {
                function transferFrom(address from, address to, uint256 amount) public override returns (bool) {
                    return super.transferFrom(from, to, amount);
                }
            }
        "#;
        assert!(UncheckedErc20Detector.check(&context(source)).is_empty());
    }
}
