//! SOL-144: fee-on-transfer / rebasing accounting on inbound token movements.

use solang_parser::pt::{CodeLocation, Expression, Loc};

use crate::ast::{for_each_expr_child, for_each_statement, for_each_statement_expression};
use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::AnalysisContext;

use super::token_utils::{
    expression_text, has_balance_delta, is_address_this, is_arbitrary_token_expression,
    is_contract_balance_read, is_msg_sender, root_name, token_names,
};

const RULE_ID: &str = "SOL-144";
const RULE_NAME: &str = "fee-on-transfer-inbound-credit";
const TITLE: &str = "Inbound fee-on-transfer or rebasing accounting";
const RECOMMENDATION: &str =
    "Measure the actual received amount with `balanceAfter - balanceBefore` (or a stored \
     managed-assets variable) and credit only that delta. For rebasing tokens, never use the \
     live `balanceOf(address(this))` as the sole accounting source; track principal internally.";

pub struct FeeOnTransferInboundDetector;

impl Detector for FeeOnTransferInboundDetector {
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
            if function.inherited
                || function.is_view_or_pure()
                || function.kind == solang_parser::pt::FunctionTy::Constructor
            {
                continue;
            }
            let Some(body) = function.body() else {
                continue;
            };
            let tokens = token_names(context, function);
            if tokens.is_empty() || has_balance_delta(body) {
                continue;
            }

            let mut transfers = Vec::new();
            let mut credits = Vec::new();
            let mut balance_reads = Vec::new();
            for_each_statement(body, &mut |statement| {
                for_each_statement_expression(statement, &mut |expression| {
                    collect_events(
                        context,
                        expression,
                        &tokens,
                        &mut transfers,
                        &mut credits,
                        &mut balance_reads,
                    );
                });
            });

            let mut flagged = false;
            for transfer in &transfers {
                let credit = credits.iter().find(|credit| {
                    credit.start > transfer.start
                        && credit.amount == transfer.amount
                        && !(is_msg_sender(&transfer.from) && is_sol140_credit_name(&credit.name))
                });
                let Some(credit) = credit else {
                    continue;
                };
                findings.push(
                    context
                        .finding(
                            RULE_ID,
                            TITLE,
                            Severity::High,
                            format!(
                                "`{}` moves tokens with `{}` and credits `{}` by the requested \
                                 amount. A fee-on-transfer token delivers less than `{}`, so the \
                                 protocol overstates assets and the shortfall is socialised across \
                                 depositors.",
                                function.display_name,
                                transfer.method,
                                credit.name,
                                transfer.amount
                            ),
                            RECOMMENDATION,
                            transfer.loc,
                        )
                        .with_confidence(Confidence::High),
                );
                flagged = true;
                break;
            }

            if flagged {
                continue;
            }
            let has_inbound_transfer = transfers.iter().any(|transfer| {
                !is_msg_sender(&transfer.from)
                    || transfer.method == "transfer"
                    || transfer.method == "safeTransfer"
            });
            if has_inbound_transfer
                && !balance_reads.is_empty()
                && function
                    .writes_state
                    .iter()
                    .any(|name| is_share_or_asset_state(name))
            {
                findings.push(
                    context
                        .finding(
                            RULE_ID,
                            TITLE,
                            Severity::High,
                            format!(
                                "`{}` transfers an arbitrary token into the contract and derives \
                                 share/asset accounting from the live `balanceOf(address(this))`. \
                                 A rebasing or fee-on-transfer token changes that balance without \
                                 a corresponding deposit, so shares can be minted or redeemed at \
                                 the wrong price.",
                                function.display_name
                            ),
                            RECOMMENDATION,
                            balance_reads[0],
                        )
                        .with_confidence(Confidence::Medium),
                );
            }
        }
        findings
    }
}

struct Transfer {
    start: usize,
    loc: Loc,
    method: String,
    from: Expression,
    amount: String,
}

struct Credit {
    start: usize,
    name: String,
    amount: String,
}

fn collect_events(
    context: &AnalysisContext,
    expression: &Expression,
    tokens: &[String],
    transfers: &mut Vec<Transfer>,
    credits: &mut Vec<Credit>,
    balance_reads: &mut Vec<Loc>,
) {
    match expression {
        Expression::FunctionCall(loc, callee, args) => {
            if let Expression::MemberAccess(_, base, member) = callee.as_ref() {
                let method = member.name.as_str();
                if let Some((token, from, to, amount)) = transfer_parts(base, method, args) {
                    if is_address_this(to) && is_arbitrary_token_expression(context, tokens, token)
                    {
                        if let Some((start, amount)) = expression_text(context, amount) {
                            transfers.push(Transfer {
                                start,
                                loc: *loc,
                                method: method.to_owned(),
                                from: from.clone(),
                                amount: normalize(&amount),
                            });
                        }
                    }
                }
                if matches!(member.name.as_str(), "_mint" | "mint") {
                    if let Some(amount) = args.get(1) {
                        if let Some((start, amount)) = expression_text(context, amount) {
                            credits.push(Credit {
                                start,
                                name: "balances".to_owned(),
                                amount: normalize(&amount),
                            });
                        }
                    }
                }
            }
            if is_contract_balance_read(expression) {
                balance_reads.push(*loc);
            }
        }
        Expression::Assign(_, left, right)
        | Expression::AssignAdd(_, left, right)
        | Expression::AssignSubtract(_, left, right)
        | Expression::AssignMultiply(_, left, right)
        | Expression::AssignDivide(_, left, right) => {
            if let Some(name) = root_name(left) {
                if is_accounting_name(name) {
                    if let Some((start, amount)) = expression_text(context, right) {
                        credits.push(Credit {
                            start,
                            name: name.to_owned(),
                            amount: normalize(&amount),
                        });
                    }
                }
            }
        }
        _ => {}
    }
    if is_contract_balance_read(expression) && !balance_reads.contains(&expression.loc()) {
        balance_reads.push(expression.loc());
    }
    for_each_expr_child(expression, &mut |child| {
        collect_events(context, child, tokens, transfers, credits, balance_reads)
    });
}

fn transfer_parts<'a>(
    base: &'a Expression,
    method: &str,
    args: &'a [Expression],
) -> Option<(
    &'a Expression,
    &'a Expression,
    &'a Expression,
    &'a Expression,
)> {
    match method {
        "transferFrom" if args.len() == 3 => {
            Some((base, args.first()?, args.get(1)?, args.get(2)?))
        }
        "safeTransferFrom" if args.len() == 4 => {
            Some((args.first()?, args.get(1)?, args.get(2)?, args.get(3)?))
        }
        "safeTransferFrom" if args.len() == 3 => {
            Some((base, args.first()?, args.get(1)?, args.get(2)?))
        }
        "transfer" if args.len() == 2 => Some((base, base, args.first()?, args.get(1)?)),
        "safeTransfer" if args.len() == 3 => {
            Some((args.first()?, base, args.get(1)?, args.get(2)?))
        }
        "safeTransfer" if args.len() == 2 => Some((base, base, args.first()?, args.get(1)?)),
        _ => None,
    }
}

fn is_accounting_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "balance",
        "shares",
        "share",
        "deposit",
        "credit",
        "asset",
        "supply",
        "reserve",
        "collateral",
        "liquidity",
        "principal",
        "stake",
        "locked",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn is_sol140_credit_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "balances" | "shares" | "balance" | "deposits" | "credit" | "credits"
    )
}

fn is_share_or_asset_state(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "supply",
        "shares",
        "balance",
        "asset",
        "reserve",
        "liquidity",
        "collateral",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn normalize(value: &str) -> String {
    value.split_whitespace().collect::<String>()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::FeeOnTransferInboundDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = solang_parser::parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("vault.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_inbound_transfer_credited_by_requested_amount() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function transferFrom(address from, address to, uint256 amount) external returns (bool);
            }
            contract Vault {
                IERC20 public token;
                mapping(address => uint256) public shares;
                uint256 public totalAssets;
                function deposit(address from, uint256 amount) external {
                    token.transferFrom(from, address(this), amount);
                    shares[from] += amount;
                    totalAssets += amount;
                }
            }
        "#;
        let findings = FeeOnTransferInboundDetector.check(&context(source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule_id, "SOL-144");
        assert!(
            findings[0].description.contains("shares")
                || findings[0].description.contains("totalAssets")
        );
    }

    #[test]
    fn accepts_balance_delta_or_known_token() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function transferFrom(address from, address to, uint256 amount) external returns (bool);
                function balanceOf(address owner) external view returns (uint256);
            }
            contract Vault {
                IERC20 public token;
                IERC20 public constant USDC = IERC20(address(1));
                mapping(address => uint256) public shares;
                function deposit(uint256 amount) external {
                    uint256 before = token.balanceOf(address(this));
                    token.transferFrom(msg.sender, address(this), amount);
                    uint256 received = token.balanceOf(address(this)) - before;
                    shares[msg.sender] += received;
                }
                function depositKnown(uint256 amount) external {
                    USDC.transferFrom(msg.sender, address(this), amount);
                    shares[msg.sender] += amount;
                }
            }
        "#;
        assert!(FeeOnTransferInboundDetector
            .check(&context(source))
            .is_empty());
    }

    #[test]
    fn accepts_balance_delta_even_with_live_balance_read() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function transferFrom(address from, address to, uint256 amount) external returns (bool);
                function balanceOf(address owner) external view returns (uint256);
            }
            contract Vault {
                IERC20 public token;
                uint256 public totalSupply;
                uint256 public totalAssets;
                function deposit(uint256 amount) external {
                    uint256 before = token.balanceOf(address(this));
                    token.transferFrom(msg.sender, address(this), amount);
                    uint256 assets = token.balanceOf(address(this)) - before;
                    totalSupply += amount * totalSupply / assets;
                    totalAssets += assets;
                }
            }
        "#;
        assert!(FeeOnTransferInboundDetector
            .check(&context(source))
            .is_empty());
    }

    #[test]
    fn ignores_functions_without_token_surface() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Math {
                function add(uint256 a, uint256 b) external pure returns (uint256) {
                    return a + b;
                }
            }
        "#;
        assert!(FeeOnTransferInboundDetector
            .check(&context(source))
            .is_empty());
    }
}
