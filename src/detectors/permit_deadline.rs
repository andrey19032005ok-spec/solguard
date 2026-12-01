//! SOL-135: front-runnable `permit` calls and infinite DEX/permit deadlines.

use std::collections::BTreeSet;

use solang_parser::pt::{CodeLocation, Expression, FunctionTy, Loc, NamedArgument, Statement};

use crate::ast::{for_each_expr_child, for_each_statement_expression};
use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::AnalysisContext;

const RULE_ID: &str = "SOL-135";
const RULE_NAME: &str = "unsafe-permit-or-infinite-deadline";
const TITLE: &str = "Unsafe permit flow or infinite deadline";
const RECOMMENDATION: &str =
    "Wrap `permit` in `try/catch` (or tolerate an already-used nonce), verify the resulting \
     allowance before `transferFrom`, and pass a bounded deadline instead of \
     `type(uint256).max`.";

pub struct UnsafePermitOrInfiniteDeadlineDetector;

impl Detector for UnsafePermitOrInfiniteDeadlineDetector {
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

        for function in &context.functions {
            if function.inherited || function.kind == FunctionTy::Constructor {
                continue;
            }
            let Some(body) = function.body() else {
                continue;
            };

            let mut walker = Walker {
                context,
                function_name: function.name.as_str(),
                is_exposed: function.is_exposed(),
                has_signature_params: has_signature_params(function),
                findings: &mut findings,
                seen: BTreeSet::new(),
                permits: Vec::new(),
                transfers: Vec::new(),
                allowances: Vec::new(),
            };
            walker.statement(body, false);
            walker.finish_permit();
        }

        findings
    }
}

fn has_signature_params(function: &crate::sema::FunctionInfo) -> bool {
    function.params.iter().any(|parameter| {
        parameter.name.as_deref().is_some_and(|name| {
            matches!(
                name.to_ascii_lowercase().as_str(),
                "v" | "r" | "s" | "signature" | "sig"
            )
        })
    })
}

struct CallSite {
    start: usize,
    loc: Loc,
}

struct Walker<'a, 'findings> {
    context: &'a AnalysisContext,
    function_name: &'a str,
    is_exposed: bool,
    has_signature_params: bool,
    findings: &'findings mut Vec<Finding>,
    seen: BTreeSet<usize>,
    permits: Vec<CallSite>,
    transfers: Vec<usize>,
    allowances: Vec<usize>,
}

impl Walker<'_, '_> {
    fn statement(&mut self, statement: &Statement, in_try: bool) {
        match statement {
            Statement::Block { statements, .. } => {
                for statement in statements {
                    self.statement(statement, in_try);
                }
            }
            Statement::If(_, condition, then_branch, else_branch) => {
                self.expression(condition, in_try);
                self.statement(then_branch, in_try);
                if let Some(else_branch) = else_branch {
                    self.statement(else_branch, in_try);
                }
            }
            Statement::While(_, condition, body) => {
                self.expression(condition, in_try);
                self.statement(body, in_try);
            }
            Statement::DoWhile(_, body, condition) => {
                self.statement(body, in_try);
                self.expression(condition, in_try);
            }
            Statement::For(_, init, condition, next, body) => {
                if let Some(init) = init {
                    self.statement(init, in_try);
                }
                if let Some(condition) = condition {
                    self.expression(condition, in_try);
                }
                if let Some(next) = next {
                    self.expression(next, in_try);
                }
                if let Some(body) = body {
                    self.statement(body, in_try);
                }
            }
            Statement::Try(_, expression, returns, catches) => {
                // A permit inside try/catch is the recommended pattern.
                self.expression(expression, true);
                if let Some((_, body)) = returns {
                    self.statement(body, true);
                }
                for catch in catches {
                    match catch {
                        solang_parser::pt::CatchClause::Simple(_, _, body)
                        | solang_parser::pt::CatchClause::Named(_, _, _, body) => {
                            self.statement(body, true)
                        }
                    }
                }
            }
            _ => {
                for_each_statement_expression(statement, &mut |expression| {
                    self.expression(expression, in_try)
                });
            }
        }
    }

    fn expression(&mut self, expression: &Expression, in_try: bool) {
        match expression {
            Expression::FunctionCall(loc, callee, args) => {
                let method = called_member(callee).unwrap_or("");
                self.record_call(method, args, *loc, in_try, None);
            }
            Expression::NamedFunctionCall(loc, callee, args) => {
                let method = called_member(callee).unwrap_or("");
                self.record_call(method, &[], *loc, in_try, Some(args));
            }
            _ => {}
        }

        for_each_expr_child(expression, &mut |child| self.expression(child, in_try));
    }

    fn record_call(
        &mut self,
        method: &str,
        args: &[Expression],
        loc: Loc,
        in_try: bool,
        named: Option<&[NamedArgument]>,
    ) {
        let normalized = method.to_ascii_lowercase();
        let Some((start, _)) = crate::source::loc_span(loc) else {
            return;
        };

        if normalized == "permit" && !in_try {
            self.permits.push(CallSite { start, loc });
        }
        if matches!(
            normalized.as_str(),
            "transferfrom" | "safetransferfrom" | "deposit"
        ) {
            self.transfers.push(start);
        }
        if normalized == "allowance" {
            self.allowances.push(start);
        }

        if let Some(named) = named {
            if deadline_context(&normalized)
                && named.iter().any(|argument| {
                    is_deadline_name(&argument.name.name)
                        && is_max_uint(self.context, &argument.expr)
                })
            {
                self.report_deadline(method, loc);
            }
            return;
        }

        if let Some(index) = deadline_argument_index(&normalized) {
            if args
                .get(index)
                .is_some_and(|argument| is_max_uint(self.context, argument))
            {
                self.report_deadline(method, loc);
            }
        }
    }

    fn finish_permit(&mut self) {
        if !self.has_signature_params || !self.is_exposed || self.permits.is_empty() {
            return;
        }

        for permit in &self.permits {
            let transfer_after = self
                .transfers
                .iter()
                .any(|transfer| *transfer > permit.start);
            if !transfer_after {
                continue;
            }
            let allowance_after = self
                .allowances
                .iter()
                .any(|allowance| *allowance > permit.start);
            if allowance_after {
                continue;
            }
            if self.function_name.eq_ignore_ascii_case("permit") {
                continue;
            }

            self.report(
                permit.loc,
                Confidence::Medium,
                "A signature-bearing function calls an external `permit` outside `try/catch` \
                 and then moves tokens in the same transaction. An attacker can front-run the \
                 permit, consume the nonce and make the legitimate transaction revert.",
            );
            break;
        }
    }

    fn report_deadline(&mut self, method: &str, loc: Loc) {
        self.report(
            loc,
            Confidence::High,
            &format!(
                "`{method}` is called with `type(uint256).max` (or the all-`f` hex literal) as \
                 its deadline/expiration. The transaction never expires, so a signed permit or \
                 swap can be executed arbitrarily later."
            ),
        );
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
                    Severity::Medium,
                    description,
                    RECOMMENDATION,
                    loc,
                )
                .with_confidence(confidence),
        );
    }
}

fn called_member(callee: &Expression) -> Option<&str> {
    match callee {
        Expression::MemberAccess(_, _, member) => Some(member.name.as_str()),
        Expression::Parenthesis(_, inner) => called_member(inner),
        _ => None,
    }
}

fn is_deadline_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "deadline" | "expiration" | "expirytime" | "sigdeadline"
    )
}

fn deadline_context(method: &str) -> bool {
    method.contains("swap")
        || method.contains("exactinput")
        || method.contains("permit")
        || method.contains("liquidity")
}

fn deadline_argument_index(method: &str) -> Option<usize> {
    match method {
        "swapexacttokensfortokens"
        | "swapexacttokensforeth"
        | "swapexacttokensfortokenssupportingfeeontransfertokens"
        | "swapexacttokensforethsupportingfeeontransfertokens" => Some(4),
        "swapexactethfortokens" | "swapexactethfortokenssupportingfeeontransfertokens" => Some(3),
        "permit" => Some(3),
        _ => None,
    }
}

fn is_max_uint(context: &AnalysisContext, expression: &Expression) -> bool {
    let Some((start, end)) = crate::source::loc_span(expression.loc()) else {
        return false;
    };
    let Some(raw) = context.source.get(start..end) else {
        return false;
    };
    let text = raw
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect::<String>();
    if text.eq_ignore_ascii_case("type(uint256).max") || text.eq_ignore_ascii_case("type(uint).max")
    {
        return true;
    }

    let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) else {
        return false;
    };
    hex.len() >= 64
        && hex
            .chars()
            .all(|character| character == 'f' || character == 'F')
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::UnsafePermitOrInfiniteDeadlineDetector;
    use crate::detector::{Confidence, Detector, Severity};
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("permit.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_front_runnable_permit_before_transfer() {
        let source = r#"
            pragma solidity ^0.8.20;

            interface IERC20Permit {
                function permit(
                    address owner, address spender, uint256 value, uint256 deadline,
                    uint8 v, bytes32 r, bytes32 s
                ) external;
                function transferFrom(address from, address to, uint256 amount)
                    external returns (bool);
            }

            contract Vault {
                function depositWithPermit(
                    IERC20Permit token, uint256 amount, uint8 v, bytes32 r, bytes32 s
                ) external {
                    token.permit(msg.sender, address(this), amount, block.timestamp, v, r, s);
                    token.transferFrom(msg.sender, address(this), amount);
                }
            }
        "#;

        let findings = UnsafePermitOrInfiniteDeadlineDetector.check(&context(source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule_id, "SOL-135");
        assert_eq!(findings[0].severity, Severity::Medium);
        assert_eq!(findings[0].confidence, Confidence::Medium);
    }

    #[test]
    fn accepts_try_catch_and_allowance_checks() {
        let source = r#"
            pragma solidity ^0.8.20;

            interface IERC20Permit {
                function permit(
                    address owner, address spender, uint256 value, uint256 deadline,
                    uint8 v, bytes32 r, bytes32 s
                ) external;
                function transferFrom(address from, address to, uint256 amount)
                    external returns (bool);
                function allowance(address owner, address spender) external view returns (uint256);
            }

            contract Vault {
                function safePermit(
                    IERC20Permit token, uint256 amount, uint8 v, bytes32 r, bytes32 s
                ) external {
                    try token.permit(msg.sender, address(this), amount, block.timestamp, v, r, s)
                    {} catch {}
                    token.transferFrom(msg.sender, address(this), amount);
                }

                function allowanceChecked(
                    IERC20Permit token, uint256 amount, uint8 v, bytes32 r, bytes32 s
                ) external {
                    token.permit(msg.sender, address(this), amount, block.timestamp, v, r, s);
                    require(token.allowance(msg.sender, address(this)) >= amount, "allowance");
                    token.transferFrom(msg.sender, address(this), amount);
                }

                function permit(
                    IERC20Permit token, uint256 amount, uint8 v, bytes32 r, bytes32 s
                ) external {
                    token.permit(msg.sender, address(this), amount, block.timestamp, v, r, s);
                    token.transferFrom(msg.sender, address(this), amount);
                }
            }
        "#;

        assert!(UnsafePermitOrInfiniteDeadlineDetector
            .check(&context(source))
            .is_empty());
    }

    #[test]
    fn flags_infinite_deadlines() {
        let source = r#"
            pragma solidity ^0.8.20;

            interface IRouter {
                function swapExactTokensForTokens(
                    uint256 amountIn, uint256 amountOutMin, address[] calldata path,
                    address to, uint256 deadline
                ) external returns (uint256[] memory);
                function permit(
                    address owner, address spender, uint256 value, uint256 deadline,
                    uint8 v, bytes32 r, bytes32 s
                ) external;
            }

            contract Trader {
                function swap(IRouter router, address[] calldata path) external {
                    router.swapExactTokensForTokens(
                        1 ether, 0, path, msg.sender, type(uint256).max
                    );
                }

                function permitMax(IRouter router, uint8 v, bytes32 r, bytes32 s) external {
                    router.permit(
                        msg.sender, address(this), 1 ether,
                        0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,
                        v, r, s
                    );
                }
            }
        "#;

        let findings = UnsafePermitOrInfiniteDeadlineDetector.check(&context(source));
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(findings.iter().all(|finding| finding.rule_id == "SOL-135"));
        assert!(findings
            .iter()
            .all(|finding| finding.confidence == Confidence::High));
    }

    #[test]
    fn accepts_bounded_deadlines() {
        let source = r#"
            pragma solidity ^0.8.20;

            interface IRouter {
                function swapExactTokensForTokens(
                    uint256 amountIn, uint256 amountOutMin, address[] calldata path,
                    address to, uint256 deadline
                ) external returns (uint256[] memory);
            }

            contract Trader {
                function swap(IRouter router, address[] calldata path, uint256 deadline) external {
                    router.swapExactTokensForTokens(1 ether, 0, path, msg.sender, deadline);
                }
            }
        "#;

        assert!(UnsafePermitOrInfiniteDeadlineDetector
            .check(&context(source))
            .is_empty());
    }
}
