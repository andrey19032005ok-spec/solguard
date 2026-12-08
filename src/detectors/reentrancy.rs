//! SOL-107: Checks-Effects-Interactions violation / reentrancy.
//!
//! A function is flagged when a state-changing function performs an external
//! interaction and then writes state, either directly or through an internal
//! call. Transitive writes come from the semantic call graph, so this catches
//! the classic "external call, then `_updateAccounting()`" pattern as well as a
//! direct write after the call.

use solang_parser::pt::{FunctionTy, Loc};

use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::{
    AnalysisContext, ExternalCallInfo, FunctionInfo, StateAccess, ASSEMBLY_STORAGE_MARKER,
    ASSEMBLY_TRANSIENT_MARKER,
};
use crate::source;

const RULE_ID: &str = "SOL-107";
const RULE_NAME: &str = "reentrancy-state-change";
const TITLE: &str = "Reentrancy: state change after external call";
const RECOMMENDATION: &str =
    "Follow Checks-Effects-Interactions: update all state before the external call. If an \
     interaction must happen first, guard the function with a reentrancy lock (`nonReentrant`) \
     and/or use a pull-payments pattern where users withdraw funds themselves.";

pub struct ReentrancyDetector;

impl Detector for ReentrancyDetector {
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
            if function.inherited {
                continue;
            }
            if !matches!(
                function.kind,
                FunctionTy::Function | FunctionTy::Fallback | FunctionTy::Receive
            ) || function.body().is_none()
                || function.is_view_or_pure()
                || function.has_non_reentrant
                || function.has_storage_reentrancy_guard
                || function.external_calls.is_empty()
            {
                continue;
            }
            if has_transient_guard(function, &context.source) {
                continue;
            }

            if let Some((call, write, via)) = find_violation(context, function) {
                let via_text = via
                    .as_ref()
                    .map(|call| format!(" through the internal call `{call}`"))
                    .unwrap_or_default();
                let value_text = if call.transfers_eth {
                    " (value-bearing)"
                } else {
                    ""
                };
                let written = if write.name == ASSEMBLY_STORAGE_MARKER {
                    "Storage written by assembly `sstore`".to_owned()
                } else if write.name == ASSEMBLY_TRANSIENT_MARKER {
                    "Transient storage written by assembly `tstore`".to_owned()
                } else {
                    format!("State variable `{}`", write.name)
                };
                let description = format!(
                    "`{}` performs an external `{}` interaction{} before updating state. {} \
                     is written afterwards{}. An attacker controlling the callee can re-enter \
                     the contract while this state is stale, which enables theft or \
                     double-spending.",
                    function.display_name, call.method, value_text, written, via_text
                );

                let related = context.related(
                    write.loc,
                    format!("{} is changed after the external call", written),
                );
                let confidence = if function.has_auth_check
                    && matches!(function.name.as_str(), "execute" | "executeBatch")
                    && write.name == ASSEMBLY_STORAGE_MARKER
                {
                    Confidence::Medium
                } else if call.target_is_parameter || call.target_is_caller {
                    Confidence::High
                } else {
                    Confidence::Medium
                };
                let finding = context
                    .finding(
                        RULE_ID,
                        TITLE,
                        Severity::Critical,
                        description,
                        RECOMMENDATION,
                        call.loc,
                    )
                    .with_related(related)
                    .with_confidence(confidence);
                findings.push(finding);
            }
        }

        findings
    }
}

/// Finds the earliest external interaction that is followed by a state write.
fn find_violation(
    context: &AnalysisContext,
    function: &FunctionInfo,
) -> Option<(ExternalCallInfo, StateAccess, Option<String>)> {
    for call in &function.external_calls {
        if !call.can_reenter_state() {
            continue;
        }
        // Calls to a protocol-owned state contract that cannot be replaced by
        // an unauthenticated caller are not attacker-controlled reentrancy
        // surfaces. Parameters, caller-controlled targets and mutable state
        // with an exposed unauth setter are still reported.
        if target_is_trusted(context, function, call) {
            continue;
        }
        let call_start = start_of(call.loc)?;

        let direct_state = function.state_writes.iter().filter_map(|write| {
            let start = start_of(write.loc)?;
            (start > call_start).then_some(write.clone())
        });
        let direct_yul = function.yul_sstore_locs.iter().filter_map(|loc| {
            let start = start_of(*loc)?;
            (start > call_start).then(|| StateAccess {
                name: ASSEMBLY_STORAGE_MARKER.to_owned(),
                loc: *loc,
            })
        });
        let direct_transient = function.yul_tstore_locs.iter().filter_map(|loc| {
            let start = start_of(*loc)?;
            (start > call_start).then(|| StateAccess {
                name: ASSEMBLY_TRANSIENT_MARKER.to_owned(),
                loc: *loc,
            })
        });
        let direct_write = direct_state
            .chain(direct_yul)
            .chain(direct_transient)
            .min_by_key(|write| start_of(write.loc).unwrap_or(usize::MAX));

        // Writes reached through an internal call after the interaction. For
        // inherited callees, point the secondary label at the child call site:
        // the actual write lives in another file and must not be rendered
        // against this file's source.
        let mut indirect_write = None;
        for internal in &function.internal_calls {
            let Some(internal_start) = start_of(internal.loc) else {
                continue;
            };
            if internal_start <= call_start {
                continue;
            }
            let Some(target) = internal.target else {
                continue;
            };
            let Some(callee) = context.function(target) else {
                continue;
            };

            if callee.inherited {
                let name = callee.transitive_writes.iter().next().cloned().or_else(|| {
                    (!callee.transitive_yul_sstore_locs.is_empty())
                        .then(|| ASSEMBLY_STORAGE_MARKER.to_owned())
                });
                let name = name.or_else(|| {
                    (!callee.transitive_yul_tstore_locs.is_empty())
                        .then(|| ASSEMBLY_TRANSIENT_MARKER.to_owned())
                });
                if let Some(name) = name {
                    indirect_write = Some((
                        StateAccess {
                            name,
                            loc: internal.loc,
                        },
                        internal.name.clone(),
                    ));
                    break;
                }
                continue;
            }

            let mut sites = callee.transitive_write_sites.to_vec();
            sites.extend(
                callee
                    .transitive_yul_sstore_locs
                    .iter()
                    .map(|loc| StateAccess {
                        name: ASSEMBLY_STORAGE_MARKER.to_owned(),
                        loc: *loc,
                    }),
            );
            sites.extend(
                callee
                    .transitive_yul_tstore_locs
                    .iter()
                    .map(|loc| StateAccess {
                        name: ASSEMBLY_TRANSIENT_MARKER.to_owned(),
                        loc: *loc,
                    }),
            );
            if let Some(write) = sites
                .into_iter()
                .min_by_key(|write| start_of(write.loc).unwrap_or(usize::MAX))
            {
                indirect_write = Some((write, internal.name.clone()));
                break;
            }
        }

        match (direct_write, indirect_write) {
            (Some(write), _) => return Some((call.clone(), write, None)),
            (None, Some((write, via))) => return Some((call.clone(), write, Some(via))),
            (None, None) => {}
        }
    }

    None
}

fn target_is_trusted(
    context: &AnalysisContext,
    function: &FunctionInfo,
    call: &ExternalCallInfo,
) -> bool {
    if call.target_is_parameter || call.target_is_caller || call.yul {
        return false;
    }
    let Some(target) = call.target.as_deref() else {
        return false;
    };
    let Some(variable) = context.state_variables.iter().find(|variable| {
        variable.name == target && Some(variable.contract_index) == function.contract_index
    }) else {
        return false;
    };
    if variable.is_constant || variable.is_immutable || !variable.is_mutable {
        return true;
    }

    let mut exposed_writer = false;
    for other in &context.functions {
        if other.contract_index != function.contract_index {
            continue;
        }
        if matches!(other.kind, FunctionTy::Constructor | FunctionTy::Modifier) {
            continue;
        }
        if !other.transitive_writes.contains(target) {
            continue;
        }
        if other.is_exposed() && !other.has_auth_check && !is_initializer(other) {
            exposed_writer = true;
            break;
        }
    }
    !exposed_writer
}

fn is_initializer(function: &FunctionInfo) -> bool {
    function.name.to_ascii_lowercase().starts_with("initialize")
        || function.modifiers.iter().any(|modifier| {
            let normalized = modifier.to_ascii_lowercase();
            normalized.contains("initializ")
        })
}

fn start_of(loc: Loc) -> Option<usize> {
    source::loc_span(loc).map(|(start, _)| start)
}

/// Detects the common EIP-1153 guard shape:
/// `if tload(slot) { revert } tstore(slot, 1); ... call ...; tstore(slot, 0)`.
fn has_transient_guard(function: &FunctionInfo, source_text: &str) -> bool {
    let tload_slots = function
        .yul_tload_locs
        .iter()
        .filter_map(|loc| yul_call_argument(source_text, *loc, 0))
        .collect::<std::collections::HashSet<_>>();
    if tload_slots.is_empty() {
        return false;
    }

    let tstores = function
        .yul_tstore_locs
        .iter()
        .filter_map(|loc| {
            let start = start_of(*loc)?;
            let slot = yul_call_argument(source_text, *loc, 0)?;
            let value = yul_call_argument(source_text, *loc, 1)?;
            Some((start, slot, is_zero_yul_text(&value)))
        })
        .collect::<Vec<_>>();

    for call in &function.external_calls {
        if !call.can_reenter_state() {
            continue;
        }
        let Some(call_start) = start_of(call.loc) else {
            continue;
        };
        for (start, slot, zero) in &tstores {
            if *zero || !tload_slots.contains(slot) || *start >= call_start {
                continue;
            }
            if tstores.iter().any(|(after, after_slot, after_zero)| {
                *after_zero && after_slot == slot && *after > call_start
            }) {
                return true;
            }
        }
    }
    false
}

fn yul_call_argument(source_text: &str, loc: Loc, index: usize) -> Option<String> {
    let (start, end) = source::loc_span(loc)?;
    let text = source_text.get(start..end)?;
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    let inner = text.get(open + 1..close)?;
    split_yul_arguments(inner).get(index).cloned()
}

fn split_yul_arguments(text: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (index, character) in text.char_indices() {
        match character {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                args.push(text[start..index].trim().to_owned());
                start = index + 1;
            }
            _ => {}
        }
    }
    args.push(text[start..].trim().to_owned());
    args
}

fn is_zero_yul_text(value: &str) -> bool {
    let value = value.trim();
    value == "0"
        || value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))
            .is_some_and(|hex| !hex.is_empty() && hex.chars().all(|character| character == '0'))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::ReentrancyDetector;
    use crate::detector::{Confidence, Detector};
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("reentrancy.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_direct_and_cross_function_violations() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Vault {
                mapping(address => uint256) balances;

                function direct() external {
                    (bool ok, ) = msg.sender.call{value: balances[msg.sender]}("");
                    require(ok);
                    balances[msg.sender] = 0;
                }

                function cross() external {
                    (bool ok, ) = msg.sender.call{value: balances[msg.sender]}("");
                    require(ok);
                    _accounting();
                }

                function _accounting() internal {
                    balances[msg.sender] = 0;
                }
            }
        "#;

        let context = context(source);
        let findings = ReentrancyDetector.check(&context);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|finding| finding.rule_id == "SOL-107"));
        assert!(findings
            .iter()
            .all(|finding| finding.secondary_spans.len() == 1));
        assert!(findings
            .iter()
            .all(|finding| finding.severity == crate::detector::Severity::Critical));
    }

    #[test]
    fn respects_cei_and_non_reentrant() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Safe {
                mapping(address => uint256) balances;
                modifier nonReentrant() { _; }

                function cei() external {
                    balances[msg.sender] = 0;
                    (bool ok, ) = msg.sender.call{value: 1}("");
                    require(ok);
                }

                function guarded() external nonReentrant {
                    (bool ok, ) = msg.sender.call{value: 1}("");
                    require(ok);
                    balances[msg.sender] = 0;
                }

                function viewOnly() external view returns (uint256) {
                    return balances[msg.sender];
                }
            }
        "#;

        let context = context(source);
        let findings = ReentrancyDetector.check(&context);
        assert!(findings.is_empty());
    }

    #[test]
    fn detects_transient_state_after_call_and_respects_transient_guard() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract TransientVault {
                function direct() external {
                    (bool ok, ) = msg.sender.call{value: 1}("");
                    require(ok);
                    assembly { tstore(0, 1) }
                }

                function guarded() external {
                    assembly {
                        if tload(0) { revert(0, 0) }
                        tstore(0, 1)
                    }
                    (bool ok, ) = msg.sender.call{value: 1}("");
                    require(ok);
                    assembly { tstore(0, 0) }
                }
            }
        "#;

        let context = context(source);
        let findings = ReentrancyDetector.check(&context);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].description.contains("tstore"));
    }

    #[test]
    fn ignores_view_calls_and_storage_lock_guards() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IOracle {
                function price() external view returns (uint256);
            }
            contract Guarded {
                uint256 private _status;
                uint256 private constant ENTERED = 2;
                uint256 private constant NOT_ENTERED = 1;

                modifier lock() {
                    require(_status != ENTERED, "entered");
                    _status = ENTERED;
                    _;
                    _status = NOT_ENTERED;
                }

                function read(IOracle oracle) external lock {
                    uint256 value = oracle.price();
                    _status = value;
                }

                function readOnly(IOracle oracle) external {
                    uint256 value = oracle.price();
                    _status = value;
                }

                function inlineGuard() external {
                    require(_status != ENTERED, "entered");
                    _status = ENTERED;
                    (bool ok, ) = msg.sender.call{value: 1}("");
                    require(ok);
                    _status = NOT_ENTERED;
                }
            }
        "#;

        let context = context(source);
        assert!(ReentrancyDetector.check(&context).is_empty());
    }

    #[test]
    fn ignores_trusted_state_contracts_but_flags_unauth_setters() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IDebt {
                function mint(address account, uint256 amount) external;
            }
            contract TrustedPool {
                IDebt internal debt;
                uint256 internal total;
                function initialize(IDebt debt_) external {
                    debt = debt_;
                }
                function borrow(uint256 amount) external {
                    debt.mint(msg.sender, amount);
                    total += amount;
                }
            }
            contract UntrustedPool {
                IDebt internal debt;
                uint256 internal total;
                function setDebt(IDebt debt_) external {
                    debt = debt_;
                }
                function borrow(uint256 amount) external {
                    debt.mint(msg.sender, amount);
                    total += amount;
                }
            }
        "#;

        let findings = ReentrancyDetector.check(&context(source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].description.contains("UntrustedPool.borrow"));
    }

    #[test]
    fn lowers_authorized_smart_account_execute_counter_write() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Account {
                address public owner;

                modifier onlyValidSigner() {
                    require(msg.sender == owner, "not signer");
                    _;
                }

                function execute(address target, uint256 value, bytes calldata data, uint8 operation)
                    external
                    payable
                    onlyValidSigner
                {
                    require(operation == 0, "unsupported");
                    (bool ok, ) = target.call{value: value}(data);
                    require(ok, "call failed");
                    assembly {
                        sstore(0, add(sload(0), 1))
                    }
                }
            }
        "#;

        let findings = ReentrancyDetector.check(&context(source));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].confidence, Confidence::Medium);
        assert!(findings[0].description.contains("execute"));
    }
}
