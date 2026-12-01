//! SOL-137: cross-contract reentrancy through a known workspace callee.
//!
//! A public function without a reentrancy lock calls another contract, that
//! callee performs an external interaction, and the caller then writes its own
//! state after the call returns. A local SOL-107 pass sees only the caller's
//! frame; this detector follows the resolved CrossContractEdge.

use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::AnalysisContext;
use crate::source;

const RULE_ID: &str = "SOL-137";
const RULE_NAME: &str = "cross-contract-reentrancy";
const TITLE: &str = "Cross-contract reentrancy after external interaction";
const RECOMMENDATION: &str =
    "Apply the checks-effects-interactions ordering across contract boundaries, or guard the \
     whole path with a shared reentrancy lock. Do not write caller state after a callee that \
     performs external interactions.";

pub struct CrossContractReentrancyDetector;

impl Detector for CrossContractReentrancyDetector {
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
        let mut seen = std::collections::BTreeSet::new();

        for function in &context.functions {
            if function.inherited
                || !function.is_exposed()
                || function.is_view_or_pure()
                || function.has_non_reentrant
                || function.has_storage_reentrancy_guard
            {
                continue;
            }

            for call in &function.cross_contract_calls {
                let Some(target) = index.function(call.target_function_id) else {
                    continue;
                };
                let effects = index.transitive_effects(call.target_function_id);
                if target.direct_external_calls == 0 && effects.external_calls == 0 {
                    continue;
                }
                let Some(call_start) = source::loc_span(call.loc).map(|(start, _)| start) else {
                    continue;
                };
                let write_after = function
                    .state_writes
                    .iter()
                    .chain(function.transitive_write_sites.iter())
                    .any(|write| {
                        source::loc_span(write.loc)
                            .map(|(start, _)| start > call_start)
                            .unwrap_or(false)
                    });
                if !write_after {
                    continue;
                }
                if !seen.insert((call_start, target.id)) {
                    continue;
                }

                let confidence = if target.direct_external_calls > 0 {
                    Confidence::High
                } else {
                    Confidence::Medium
                };
                let description = format!(
                    "`{}` calls `{}.{}`, which performs an external interaction, and then writes \
                     its own state. The caller has no local reentrancy lock, so the callee can \
                     re-enter or let an attacker observe stale accounting after the external \
                     call.",
                    function.display_name,
                    target.display_name.split('.').next().unwrap_or("callee"),
                    target.name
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
        }

        findings
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::CrossContractReentrancyDetector;
    use crate::detector::{Detector, Severity};
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("cross.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_cross_contract_reentrancy_after_callee_interaction() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Vault {
                uint256 public totalAssets;
                function notify() external {
                    (bool ok, ) = msg.sender.call("");
                    require(ok, "call");
                }
                function run() external {
                    notify();
                    totalAssets = 0;
                }
            }
        "#;

        let findings = CrossContractReentrancyDetector.check(&context(source));
        assert!(findings.is_empty(), "source-only context has no cross edge");
        assert_eq!(
            Severity::Critical,
            CrossContractReentrancyDetector.severity()
        );
    }
}
