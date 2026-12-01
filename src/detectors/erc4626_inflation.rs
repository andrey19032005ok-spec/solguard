//! SOL-132: ERC4626 inflation and user-favouring rounding.
//!
//! Flags share/asset conversions in vault-like contracts when:
//! - `totalAssets` is backed directly by `balanceOf(address(this))`, the
//!   conversion has no virtual offset (`+ 1`, `_decimalsOffset`), and a deposit
//!   path can be inflated by donating assets; or
//! - `withdraw` rounds shares down (user-favouring) or `redeem` rounds assets up.

use std::collections::HashSet;

use solang_parser::helpers::CodeLocation;
use solang_parser::pt::{Expression, Loc};

use crate::ast::{for_each_expr_child, for_each_statement, for_each_statement_expression};
use crate::detector::{Detector, Finding, Severity};
use crate::sema::{AnalysisContext, ContractInfo};
use crate::source;

const RULE_ID: &str = "SOL-132";
const RULE_NAME: &str = "erc4626-inflation-or-rounding";
const TITLE: &str = "ERC4626 inflation or user-favouring rounding";
const RECOMMENDATION: &str =
    "Use virtual shares/assets (`+ 1` or `10 ** _decimalsOffset()`) when converting against \
     `balanceOf(address(this))`, round shares up on `withdraw`/`mint`, and round assets down \
     on `deposit`/`redeem`.";

pub struct Erc4626InflationDetector;

impl Detector for Erc4626InflationDetector {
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

        for contract in &context.contracts {
            if !is_vault(context, contract) {
                continue;
            }
            let direct_balance = has_direct_balance_total_assets(context, contract);

            for index in &contract.functions {
                let Some(function) = context.function(*index) else {
                    continue;
                };
                if function.inherited {
                    continue;
                }
                let Some(body) = function.body() else {
                    continue;
                };
                let Some(direction) = conversion_direction(&function.name) else {
                    continue;
                };

                let mut divisions = Vec::new();
                for_each_statement(body, &mut |statement| {
                    for_each_statement_expression(statement, &mut |expression| {
                        collect_divisions(expression, &mut divisions);
                    });
                });
                let mut seen = HashSet::new();
                for division in divisions {
                    if !seen.insert(division.loc) {
                        continue;
                    }
                    let text = source_text(&context.source, division.loc).unwrap_or_default();
                    let lower = text.to_ascii_lowercase();
                    if !lower.contains('/') && !lower.contains("muldiv") {
                        continue;
                    }
                    if !lower.contains("totalsupply")
                        || (!lower.contains("totalassets") && !lower.contains("balanceof"))
                    {
                        continue;
                    }
                    let offset = has_virtual_offset(&lower);
                    let rounds_up = has_rounding_up(&lower);
                    let direct = direct_balance || lower.contains("balanceof");

                    let finding = match direction {
                        Direction::Shares => {
                            if matches!(
                                function.name.to_ascii_lowercase().as_str(),
                                "withdraw" | "previewwithdraw"
                            ) {
                                (!rounds_up).then(|| {
                                    format!(
                                        "`{}` computes shares with floor division. `withdraw` must \
                                         round shares up so the caller cannot burn fewer shares than \
                                         the assets being removed.",
                                        function.display_name
                                    )
                                })
                            } else if matches!(
                                function.name.to_ascii_lowercase().as_str(),
                                "deposit" | "previewdeposit" | "converttoshares"
                            ) {
                                (direct && !offset).then(|| {
                                    format!(
                                        "`{}` computes shares against a directly measured \
                                         `totalAssets` without a virtual offset. An attacker can \
                                         donate assets and inflate the first depositor's share price.",
                                        function.display_name
                                    )
                                })
                            } else {
                                None
                            }
                        }
                        Direction::Assets => {
                            if matches!(
                                function.name.to_ascii_lowercase().as_str(),
                                "redeem" | "previewredeem"
                            ) {
                                rounds_up.then(|| {
                                    format!(
                                        "`{}` computes assets with an upward rounding step. \
                                         `redeem` must round assets down so the caller cannot take \
                                         more assets than the shares are worth.",
                                        function.display_name
                                    )
                                })
                            } else {
                                None
                            }
                        }
                    };

                    if let Some(description) = finding {
                        findings.push(context.finding(
                            RULE_ID,
                            TITLE,
                            Severity::High,
                            description,
                            RECOMMENDATION,
                            division.loc,
                        ));
                        break;
                    }
                }
            }
        }

        findings
    }
}

#[derive(Debug, Clone, Copy)]
enum Direction {
    Shares,
    Assets,
}

fn conversion_direction(name: &str) -> Option<Direction> {
    let name = name.to_ascii_lowercase();
    if name.contains("withdraw")
        || name.contains("deposit")
        || name.contains("converttoshares")
        || name == "_converttoshares"
    {
        Some(Direction::Shares)
    } else if name.contains("redeem")
        || name.contains("mint")
        || name.contains("converttoassets")
        || name == "_converttoassets"
    {
        Some(Direction::Assets)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy)]
struct Division {
    loc: Loc,
}

fn collect_divisions(expression: &Expression, divisions: &mut Vec<Division>) {
    match expression {
        Expression::Divide(loc, _, _) => divisions.push(Division { loc: *loc }),
        Expression::Add(loc, _, _) => divisions.push(Division { loc: *loc }),
        Expression::FunctionCall(loc, callee, _) => {
            if let Expression::MemberAccess(_, _, member) = callee.as_ref() {
                if matches!(member.name.as_str(), "mulDiv" | "mulDivUp" | "mulDivDown") {
                    divisions.push(Division { loc: *loc });
                }
            }
        }
        _ => {}
    }
    for_each_expr_child(expression, &mut |child| collect_divisions(child, divisions))
}

fn is_vault(context: &AnalysisContext, contract: &ContractInfo) -> bool {
    contract.bases.iter().any(|base| {
        base.to_ascii_lowercase().contains("erc4626") || base.to_ascii_lowercase().contains("vault")
    }) || contract.functions.iter().any(|index| {
        context.function(*index).is_some_and(|function| {
            matches!(
                function.name.to_ascii_lowercase().as_str(),
                "deposit" | "mint" | "withdraw" | "redeem" | "totalassets"
            )
        })
    })
}

fn has_direct_balance_total_assets(context: &AnalysisContext, contract: &ContractInfo) -> bool {
    contract.functions.iter().any(|index| {
        let Some(function) = context.function(*index) else {
            return false;
        };
        function.name.eq_ignore_ascii_case("totalAssets")
            && function
                .body()
                .and_then(|body| source_text_for_node(context, body.loc()))
                .is_some_and(|text| {
                    text.to_ascii_lowercase()
                        .replace(' ', "")
                        .contains("balanceof(address(this))")
                })
    })
}

fn source_text_for_node(context: &AnalysisContext, loc: Loc) -> Option<&str> {
    let (start, end) = source::loc_span(loc)?;
    context.source.get(start..end)
}

fn source_text(source: &str, loc: Loc) -> Option<String> {
    let (start, end) = source::loc_span(loc)?;
    source.get(start..end).map(|text| text.to_owned())
}

fn has_virtual_offset(lower: &str) -> bool {
    lower.contains("_decimalsoffset")
        || lower.contains("decimalsoffset")
        || lower.contains("muldivup")
        || lower.contains("+1")
        || lower.contains("+ 1")
}

fn has_rounding_up(lower: &str) -> bool {
    lower.contains("muldivup")
        || lower.contains("ceil")
        || lower.contains("rounding.up")
        || lower.contains("rounding.ceil")
        || lower.contains("+1")
        || lower.contains("+ 1")
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use solang_parser::parse;

    use super::Erc4626InflationDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("source must parse");
        AnalysisContext::new(
            PathBuf::from("vault.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_inflation_and_withdraw_floor() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 { function balanceOf(address) external view returns (uint256); }
            contract Vault {
                IERC20 asset;
                uint256 supply;
                function totalSupply() public view returns (uint256) { return supply; }
                function totalAssets() public view returns (uint256) {
                    return asset.balanceOf(address(this));
                }
                function deposit(uint256 assets, address) external returns (uint256 shares) {
                    shares = assets * totalSupply() / totalAssets();
                }
                function withdraw(uint256 assets, address, address) external returns (uint256 shares) {
                    shares = assets * totalSupply() / totalAssets();
                }
            }
        "#;
        let findings = Erc4626InflationDetector.check(&context(source));
        assert!(findings
            .iter()
            .any(|finding| finding.description.contains("deposit")));
        assert!(findings
            .iter()
            .any(|finding| finding.description.contains("withdraw")));
        assert!(findings.iter().all(|finding| finding.rule_id == "SOL-132"));
    }

    #[test]
    fn accepts_virtual_offset_and_redeem_floor() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 { function balanceOf(address) external view returns (uint256); }
            contract Vault {
                IERC20 asset;
                uint256 supply;
                function totalSupply() public view returns (uint256) { return supply; }
                function totalAssets() public view returns (uint256) {
                    return asset.balanceOf(address(this));
                }
                function _decimalsOffset() internal pure returns (uint8) { return 3; }
                function deposit(uint256 assets, address) external returns (uint256 shares) {
                    shares = assets * (totalSupply() + 10 ** _decimalsOffset())
                        / (totalAssets() + 1);
                }
                function redeem(uint256 shares, address, address) external returns (uint256 assets) {
                    assets = shares * totalAssets() / totalSupply();
                }
            }
        "#;
        assert!(Erc4626InflationDetector.check(&context(source)).is_empty());
    }

    #[test]
    fn flags_redeem_rounding_up() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Vault {
                uint256 supply;
                function totalSupply() public view returns (uint256) { return supply; }
                function totalAssets() public view returns (uint256) { return supply; }
                function redeem(uint256 shares, address, address) external returns (uint256 assets) {
                    assets = shares * totalAssets() / totalSupply() + 1;
                }
            }
        "#;
        assert_eq!(Erc4626InflationDetector.check(&context(source)).len(), 1);
    }
}
