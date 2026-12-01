//! SOL-105: unprotected selfdestruct / delegatecall.
//!
//! Flags a `selfdestruct` or `delegatecall` in an externally reachable function
//! (or an internal function reachable from one) when the contract has no
//! authorization check on that path and the dangerous target is controlled by
//! a parameter or mutable state.

use std::collections::{BTreeSet, HashSet};

use solang_parser::pt::{FunctionTy, Loc};

use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::AnalysisContext;
use crate::source;

const RULE_ID: &str = "SOL-105";
const RULE_NAME: &str = "unprotected-selfdestruct-or-delegatecall";
const TITLE: &str = "Unprotected selfdestruct or delegatecall";
const RECOMMENDATION: &str =
    "Gate the dangerous operation with explicit authorization (`onlyOwner`, `AccessControl`, \
     or a correctly checked `msg.sender`) and never delegatecall to a caller-supplied or \
     mutable state address. Treat the implementation address as immutable/trusted, and avoid \
     `selfdestruct` entirely (deprecated; use an explicit pause/withdraw migration path).";

pub struct UnprotectedCallDetector;

impl Detector for UnprotectedCallDetector {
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
        let mut seen = BTreeSet::new();

        for (entry_index, entry) in context.functions.iter().enumerate() {
            if entry.inherited
                || !entry.is_exposed()
                || entry.has_auth_check
                || entry.is_view_or_pure()
                || !matches!(
                    entry.kind,
                    FunctionTy::Function | FunctionTy::Fallback | FunctionTy::Receive
                )
            {
                continue;
            }

            for target_index in reachable_functions(context, entry_index) {
                let Some(target) = context.function(target_index) else {
                    continue;
                };
                if target.inherited {
                    continue;
                }

                for call in &target.external_calls {
                    if !call.is_delegatecall() {
                        continue;
                    }
                    if call.target.as_deref() == Some("address()")
                        || call.target.as_deref() == Some("this")
                    {
                        continue;
                    }
                    if !(call.yul
                        || call.target_is_parameter
                        || call.target_is_mutable_state
                        || call.target_is_caller)
                    {
                        continue;
                    }
                    if call.target_is_parameter
                        && !call.yul
                        && (entry.params.is_empty() || entry.taint_summary.param_to_sink.is_empty())
                    {
                        continue;
                    }

                    let proxy_fallback = entry.kind == FunctionTy::Fallback
                        && entry
                            .contract_name
                            .as_deref()
                            .is_some_and(|name| name.ends_with("Proxy"));
                    let mutable_with_setter = call.target_is_mutable_state
                        && call
                            .target
                            .as_deref()
                            .is_some_and(|target| has_unauthenticated_setter(context, target));
                    if proxy_fallback && !mutable_with_setter {
                        continue;
                    }

                    let key = ("delegatecall", start_of(call.loc).unwrap_or(0));
                    if !seen.insert(key) {
                        continue;
                    }

                    let confidence =
                        if call.target_is_parameter || call.target_is_caller || mutable_with_setter
                        {
                            Confidence::High
                        } else {
                            Confidence::Low
                        };
                    let target_text = call
                        .target
                        .as_deref()
                        .map(|target| format!("`{target}`"))
                        .unwrap_or_else(|| "an attacker-controlled address".to_owned());
                    let reach = if target_index == entry_index {
                        format!("externally callable `{}`", entry.display_name)
                    } else {
                        format!(
                            "`{}`, reachable from externally callable `{}`",
                            target.display_name, entry.display_name
                        )
                    };
                    let description = format!(
                        "`delegatecall` in {reach} targets {target_text} with no authorization \
                         check on the call path. Anyone can execute arbitrary code in the \
                         contract's storage context, typically leading to full takeover."
                    );
                    findings.push(
                        context
                            .finding(
                                RULE_ID,
                                TITLE,
                                Severity::Critical,
                                description,
                                RECOMMENDATION,
                                call.loc,
                            )
                            .with_confidence(confidence),
                    );
                }

                for selfdestruct in &target.selfdestruct_calls {
                    if !(selfdestruct.yul
                        || selfdestruct.target_is_parameter
                        || selfdestruct.target_is_mutable_state
                        || selfdestruct.target_is_caller)
                    {
                        continue;
                    }

                    let key = ("selfdestruct", start_of(selfdestruct.loc).unwrap_or(0));
                    if !seen.insert(key) {
                        continue;
                    }

                    let target_text = selfdestruct
                        .target
                        .as_deref()
                        .map(|target| format!("`{target}`"))
                        .unwrap_or_else(|| "a caller-controlled address".to_owned());
                    let reach = if target_index == entry_index {
                        format!("externally callable `{}`", entry.display_name)
                    } else {
                        format!(
                            "`{}`, reachable from externally callable `{}`",
                            target.display_name, entry.display_name
                        )
                    };
                    let description = format!(
                        "`selfdestruct` in {reach} sends the contract balance to {target_text} \
                         with no authorization check on the call path. Any caller can destroy \
                         the contract and drain its funds."
                    );
                    findings.push(context.finding(
                        RULE_ID,
                        TITLE,
                        Severity::Critical,
                        description,
                        RECOMMENDATION,
                        selfdestruct.loc,
                    ));
                }
            }
        }

        findings
    }
}

fn has_unauthenticated_setter(context: &AnalysisContext, target: &str) -> bool {
    let state = target.split(['[', '.']).next().unwrap_or(target).trim();
    context.functions.iter().any(|function| {
        !function.inherited
            && function.is_exposed()
            && !function.has_auth_check
            && !function.is_view_or_pure()
            && function.writes_state.contains(state)
    })
}

fn reachable_functions(context: &AnalysisContext, start_index: usize) -> Vec<usize> {
    let mut reachable = Vec::new();
    let mut seen = HashSet::new();
    let mut stack = vec![start_index];

    while let Some(index) = stack.pop() {
        if !seen.insert(index) {
            continue;
        }
        reachable.push(index);
        stack.extend(context.call_graph.callees(index).iter().copied());
    }

    reachable
}

fn start_of(loc: Loc) -> Option<usize> {
    source::loc_span(loc).map(|(start, _)| start)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::UnprotectedCallDetector;
    use crate::detector::{Confidence, Detector};
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("unprotected.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_unprotected_delegatecall_and_selfdestruct() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Unsafe {
                address public implementation;
                address public owner;

                function execute(address target, bytes calldata data) external {
                    target.delegatecall(data);
                }

                function kill(address payable recipient) external {
                    selfdestruct(recipient);
                }
            }
        "#;

        let context = context(source);
        let findings = UnprotectedCallDetector.check(&context);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|finding| finding.rule_id == "SOL-105"));
    }

    #[test]
    fn follows_internal_calls_from_exposed_entrypoints() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Internal {
                function entry(address target, bytes calldata data) external {
                    _run(target, data);
                }

                function _run(address target, bytes calldata data) internal {
                    target.delegatecall(data);
                }
            }
        "#;

        let context = context(source);
        let findings = UnprotectedCallDetector.check(&context);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SOL-105");
        assert!(findings[0].description.contains("reachable from"));
    }

    #[test]
    fn sanitized_helper_target_is_not_reported() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract SafeInternal {
                function entry(address target, bytes calldata data) external {
                    require(target == msg.sender, "target");
                    _run(target, data);
                }

                function _run(address target, bytes calldata data) internal {
                    target.delegatecall(data);
                }
            }
        "#;

        let context = context(source);
        assert!(UnprotectedCallDetector.check(&context).is_empty());
    }

    #[test]
    fn accepts_authorization_and_trusted_targets() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Safe {
                address public owner;
                address public immutable implementation;
                modifier onlyOwner() { require(msg.sender == owner); _; }

                function execute(address target, bytes calldata data) external onlyOwner {
                    target.delegatecall(data);
                }

                function executeChecked(address target, bytes calldata data) external {
                    require(msg.sender == owner, "not owner");
                    (bool ok, ) = target.delegatecall(data);
                    require(ok, "delegatecall failed");
                }

                function executeTrusted(bytes calldata data) external onlyOwner {
                    implementation.delegatecall(data);
                }

                function kill(address payable recipient) external onlyOwner {
                    selfdestruct(recipient);
                }
            }
        "#;

        let context = context(source);
        let findings = UnprotectedCallDetector.check(&context);
        assert!(findings.is_empty());
    }

    #[test]
    fn accepts_self_delegatecall_and_standard_proxy_fallbacks() {
        let source = r#"
            pragma solidity ^0.8.20;

            contract Batch {
                function run(bytes calldata data) external {
                    assembly {
                        if iszero(delegatecall(gas(), address(), data.offset, data.length, 0, 0)) {
                            revert(0, 0)
                        }
                    }
                }
            }

            contract Proxy {
                fallback() external payable {
                    _delegate(_implementation());
                }

                function _delegate(address implementation) internal {
                    implementation.delegatecall(msg.data);
                }

                function _implementation() internal view returns (address) {
                    return address(this);
                }
            }
        "#;

        let context = context(source);
        let findings = UnprotectedCallDetector.check(&context);
        assert!(findings.is_empty(), "findings: {findings:?}");
    }

    #[test]
    fn lowers_confidence_for_internal_slot_relay_and_keeps_public_setter_high() {
        let source = r#"
            pragma solidity ^0.8.20;

            contract Relay {
                fallback() external payable {
                    assembly {
                        let implementation := sload(0)
                        if iszero(delegatecall(gas(), implementation, 0, calldatasize(), 0, 0)) {
                            revert(0, 0)
                        }
                    }
                }
            }

            contract UpgradeProxy {
                address public implementation;

                function setImplementation(address next) external {
                    implementation = next;
                }

                fallback() external payable {
                    implementation.delegatecall(msg.data);
                }
            }
        "#;

        let context = context(source);
        let findings = UnprotectedCallDetector.check(&context);
        assert_eq!(findings.len(), 2, "findings: {findings:?}");
        assert!(findings
            .iter()
            .any(|finding| finding.description.contains("Relay")
                && finding.confidence == Confidence::Low));
        assert!(findings
            .iter()
            .any(|finding| finding.description.contains("UpgradeProxy")
                && finding.confidence == Confidence::High));
    }
}
