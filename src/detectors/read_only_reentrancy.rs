//! SOL-138: read-only reentrancy through a view function.
//!
//! A locked write path updates state after an external interaction, while a
//! public view/price function reads that state without a lock and is consumed by
//! another contract in the workspace.

use std::collections::BTreeSet;

use solang_parser::pt::{Expression, Statement};

use crate::ast::{for_each_expr_child, for_each_statement, for_each_statement_expression};
use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::{AnalysisContext, ExternalCallKind, FunctionInfo};
use crate::source;

const RULE_ID: &str = "SOL-138";
const RULE_NAME: &str = "read-only-reentrancy";
const TITLE: &str = "Read-only reentrancy through a view function";
const RECOMMENDATION: &str =
    "Protect price/share views with the same reentrancy lock as write paths, or snapshot the \
     accounting state before the external interaction. Consumers must not price shares from a \
     view that can observe a partially updated vault.";

pub struct ReadOnlyReentrancyDetector;

impl Detector for ReadOnlyReentrancyDetector {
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
        let Some(index) = context.workspace_index.as_ref() else {
            return Vec::new();
        };
        let mut findings = Vec::new();
        let mut seen = BTreeSet::new();

        for write_function in context.functions.iter() {
            if write_function.inherited
                || !(write_function.has_non_reentrant
                    || write_function.has_storage_reentrancy_guard)
                || !write_function.is_exposed()
                || write_function.is_view_or_pure()
            {
                continue;
            }
            let unsafe_writes = unsafe_writes_after_calls(write_function);
            if unsafe_writes.is_empty() {
                continue;
            }

            for read_function in &context.functions {
                if read_function.inherited
                    || !read_function.is_exposed()
                    || !read_function.is_view_or_pure()
                    || read_function.body().is_none()
                    || read_function.has_non_reentrant
                    || read_function.has_storage_reentrancy_guard
                    || read_function.contract_index != write_function.contract_index
                {
                    continue;
                }
                let Some(unsafe_write) = unsafe_writes
                    .iter()
                    .find(|write| reads_state(read_function, &write.state, write.eth_like))
                else {
                    continue;
                };
                if !is_called_cross_contract(context, index, read_function) {
                    continue;
                }
                let key = source::loc_span(read_function.loc)
                    .map(|(start, _)| start)
                    .unwrap_or(0);
                if !seen.insert(key) {
                    continue;
                }

                let high =
                    write_function.has_non_reentrant && is_price_or_share_view(&read_function.name);
                let confidence = if high {
                    Confidence::High
                } else {
                    Confidence::Medium
                };
                let description = format!(
                    "`{}` reads `{}` through the public view `{}` without a \
                     reentrancy lock. `{}` updates that state after the external interaction \
                     `{}`, so another workspace contract can price shares from a partially \
                     updated vault during the callback.",
                    write_function.display_name,
                    unsafe_write.state,
                    read_function.display_name,
                    write_function.display_name,
                    unsafe_write.call
                );
                findings.push(
                    context
                        .finding(
                            RULE_ID,
                            TITLE,
                            Severity::Critical,
                            description,
                            RECOMMENDATION,
                            read_function.loc,
                        )
                        .with_confidence(confidence),
                );
            }
        }

        findings
    }
}

struct UnsafeWrite {
    state: String,
    call: String,
    /// True when the call can move ETH, so `address(this).balance` is a valid
    /// accounting read.
    eth_like: bool,
}

fn unsafe_writes_after_calls(function: &FunctionInfo) -> Vec<UnsafeWrite> {
    let mut writes_after_calls = Vec::new();
    for call in &function.external_calls {
        if !call.can_reenter_state() {
            continue;
        }
        let Some((call_start, _)) = source::loc_span(call.loc) else {
            continue;
        };
        let eth_like = call.transfers_eth
            || matches!(
                call.kind,
                ExternalCallKind::LowLevel | ExternalCallKind::Send
            );
        for write in function.state_writes.iter() {
            let Some((write_start, _)) = source::loc_span(write.loc) else {
                continue;
            };
            if write_start > call_start {
                writes_after_calls.push(UnsafeWrite {
                    state: write.name.clone(),
                    call: call.method.clone(),
                    eth_like,
                });
            }
        }
    }
    writes_after_calls
}

fn reads_state(function: &FunctionInfo, state_name: &str, allow_balance: bool) -> bool {
    function
        .state_reads
        .iter()
        .any(|read| read.name == state_name)
        || function.reads_state.contains(state_name)
        || (allow_balance && function.body().is_some_and(reads_contract_balance))
}

fn reads_contract_balance(body: &Statement) -> bool {
    let mut found = false;
    for_each_statement(body, &mut |statement| {
        for_each_statement_expression(statement, &mut |expression| {
            if contains_balance(expression) {
                found = true;
            }
        });
    });
    found
}

fn contains_balance(expression: &Expression) -> bool {
    if is_balance_expression(expression) {
        return true;
    }
    let mut found = false;
    for_each_expr_child(expression, &mut |child| {
        if contains_balance(child) {
            found = true;
        }
    });
    found
}

fn is_balance_expression(expression: &Expression) -> bool {
    match expression {
        Expression::MemberAccess(_, base, member) if member.name == "balance" => {
            is_address_this(base)
        }
        Expression::FunctionCall(_, callee, args)
            if args.len() == 1
                && is_address_this(&args[0])
                && called_member(callee).is_some_and(|name| name == "balanceOf") =>
        {
            true
        }
        Expression::Parenthesis(_, inner) => is_balance_expression(inner),
        _ => false,
    }
}

fn is_address_this(expression: &Expression) -> bool {
    match expression {
        Expression::FunctionCall(_, callee, args) if args.len() == 1 => {
            let address_cast = matches!(
                callee.as_ref(),
                Expression::Type(_, solang_parser::pt::Type::Address)
                    | Expression::Type(_, solang_parser::pt::Type::AddressPayable)
            ) || matches!(
                callee.as_ref(),
                Expression::Variable(identifier) if identifier.name == "address"
            );
            address_cast && is_this(&args[0])
        }
        Expression::Parenthesis(_, inner) => is_address_this(inner),
        _ => false,
    }
}

fn is_this(expression: &Expression) -> bool {
    matches!(expression, Expression::Variable(identifier) if identifier.name == "this")
}

fn called_member(expression: &Expression) -> Option<&str> {
    match expression {
        Expression::MemberAccess(_, _, member) => Some(member.name.as_str()),
        Expression::Parenthesis(_, inner) => called_member(inner),
        _ => None,
    }
}

fn is_price_or_share_view(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    [
        "price",
        "totalassets",
        "convertshares",
        "converttoassets",
        "getvirtualprice",
        "exchangerate",
        "shares",
        "reserves",
        "getreserves",
    ]
    .iter()
    .any(|needle| name.contains(needle))
}

fn is_called_cross_contract(
    context: &AnalysisContext,
    index: &crate::sema::WorkspaceIndex,
    function: &FunctionInfo,
) -> bool {
    let Some((start, _)) = source::loc_span(function.loc) else {
        return false;
    };
    let Some(id) = index
        .indexed_functions
        .iter()
        .find(|indexed| {
            indexed.file == context.path
                && source::loc_span(indexed.loc).map(|(s, _)| s) == Some(start)
        })
        .map(|indexed| indexed.id)
    else {
        return false;
    };
    index
        .edges
        .iter()
        .any(|edge| edge.to == id && edge.kind == crate::sema::GraphEdgeKind::CrossContract)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::ReadOnlyReentrancyDetector;
    use crate::detector::{Confidence, Detector};
    use crate::sema::AnalysisContext;

    #[test]
    fn flags_locked_write_with_unlocked_price_view() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Vault {
                uint256 public totalAssets;
                modifier nonReentrant() { _; }
                function withdraw(uint256 amount) external nonReentrant {
                    (bool ok, ) = msg.sender.call{value: amount}("");
                    require(ok, "call");
                    totalAssets -= amount;
                }
                function getPrice() external view returns (uint256) {
                    return totalAssets / 1e18;
                }
            }
            contract Consumer {
                Vault public vault;
                function price() external view returns (uint256) {
                    return vault.getPrice();
                }
            }
        "#;
        let (dir, context) = workspace_context("price", source);
        let findings = ReadOnlyReentrancyDetector.check(&context);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule_id, "SOL-138");
        assert_eq!(findings[0].confidence, Confidence::High);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn downgrades_generic_state_view_to_medium() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Vault {
                uint256 public totalAssets;
                modifier nonReentrant() { _; }
                function withdraw(uint256 amount) external nonReentrant {
                    (bool ok, ) = msg.sender.call{value: amount}("");
                    require(ok, "call");
                    totalAssets -= amount;
                }
                function assetsHeld() external view returns (uint256) {
                    return totalAssets;
                }
            }
            contract Consumer {
                Vault public vault;
                function peek() external view returns (uint256) {
                    return vault.assetsHeld();
                }
            }
        "#;
        let (dir, context) = workspace_context("medium", source);
        let findings = ReadOnlyReentrancyDetector.check(&context);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].confidence, Confidence::Medium);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ignores_view_without_cross_contract_consumer() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Vault {
                uint256 public totalAssets;
                modifier nonReentrant() { _; }
                function withdraw(uint256 amount) external nonReentrant {
                    (bool ok, ) = msg.sender.call{value: amount}("");
                    require(ok, "call");
                    totalAssets -= amount;
                }
                function getPrice() external view returns (uint256) {
                    return totalAssets / 1e18;
                }
            }
        "#;
        let (dir, context) = workspace_context("unconsumed", source);
        assert!(ReadOnlyReentrancyDetector.check(&context).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ignores_write_path_without_a_lock() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Vault {
                uint256 public totalAssets;
                function withdraw(uint256 amount) external {
                    (bool ok, ) = msg.sender.call{value: amount}("");
                    require(ok, "call");
                    totalAssets -= amount;
                }
                function getPrice() external view returns (uint256) {
                    return totalAssets / 1e18;
                }
            }
            contract Consumer {
                Vault public vault;
                function price() external view returns (uint256) {
                    return vault.getPrice();
                }
            }
        "#;
        let (dir, context) = workspace_context("unlocked", source);
        assert!(ReadOnlyReentrancyDetector.check(&context).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ignores_writes_from_helpers_called_before_the_external_call() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract AccessManager {
                mapping(bytes32 => uint256) private _schedules;
                bytes32 private _executionId;
                modifier nonReentrant() { _; }
                function execute(address target, bytes calldata data) external payable nonReentrant {
                    _consume(data);
                    (bool ok, ) = target.call(data);
                    require(ok, "call");
                    _executionId = bytes32(0);
                }
                function _consume(bytes calldata data) internal {
                    _schedules[keccak256(data)] = 0;
                }
                function getNonce(bytes32 id) external view returns (uint256) {
                    return _schedules[id];
                }
            }
            contract Consumer {
                AccessManager public manager;
                function nonce(bytes32 id) external view returns (uint256) {
                    return manager.getNonce(id);
                }
            }
        "#;
        let (dir, context) = workspace_context("helper-before-call", source);
        assert!(ReadOnlyReentrancyDetector.check(&context).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    fn workspace_context(name: &str, source: &str) -> (PathBuf, AnalysisContext) {
        let dir =
            std::env::temp_dir().join(format!("solguard-sol138-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).expect("src");
        std::fs::write(dir.join("src/Vault.sol"), source).expect("source");
        let workspace =
            crate::workspace::Workspace::discover(&dir, false, false).expect("workspace");
        let context = workspace
            .context_for(&dir.join("src/Vault.sol"))
            .expect("context");
        (dir, context)
    }
}
