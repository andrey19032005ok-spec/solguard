//! SOL-136: arbitrary low-level call target/data supplied by calldata.
//!
//! A router/aggregator with user approvals or its own balance must never run
//! `target.call(data)` where both target and data are attacker-controlled. The
//! taint summary proves that an exposed parameter reaches both arguments.

use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::AnalysisContext;

const RULE_ID: &str = "SOL-136";
const RULE_NAME: &str = "arbitrary-external-call-target";
const TITLE: &str = "Arbitrary external call target and data";
const RECOMMENDATION: &str =
    "Do not expose a raw `target.call(data)` entry point. Use typed calls with a fixed \
     selector, whitelist target contracts, and require owner/role authorization for \
     arbitrary execution. Smart-account `execute` methods must be access-controlled.";

pub struct ArbitraryExternalCallDetector;

impl Detector for ArbitraryExternalCallDetector {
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
            if function.inherited
                || !function.is_exposed()
                || function.is_view_or_pure()
                || function.has_auth_check
                || function.params.is_empty()
                || function.taint_summary.param_to_arbitrary_call.is_empty()
                || is_trusted_execution_context(function)
            {
                continue;
            }

            let params = function
                .taint_summary
                .param_to_arbitrary_call
                .iter()
                .filter_map(|index| function.params.get(*index))
                .filter_map(|parameter| parameter.name.as_deref())
                .collect::<Vec<_>>();
            let parameter_text = if params.is_empty() {
                "calldata".to_owned()
            } else {
                params.join(", ")
            };
            let description = format!(
                "`{}` performs a raw low-level `call` with target and calldata derived from \
                 attacker-controlled parameters ({parameter_text}) and no target whitelist or \
                 owner authorization. A caller can point the call at an approved token and \
                 execute `transferFrom` against allowances granted to this contract.",
                function.display_name
            );

            findings.push(
                context
                    .finding(
                        RULE_ID,
                        TITLE,
                        Severity::Critical,
                        description,
                        RECOMMENDATION,
                        function.loc,
                    )
                    .with_confidence(Confidence::High),
            );
        }

        findings
    }
}

fn is_trusted_execution_context(function: &crate::sema::FunctionInfo) -> bool {
    let contract = function.contract_name.as_deref().unwrap_or("");
    let name = function.name.as_str();
    let normalized = format!("{contract}.{name}").to_ascii_lowercase();
    [
        "execute",
        "multicall",
        "erc4337",
        "erc6551",
        "safe",
        "timelock",
        "governance",
        "proxy",
        "account",
        "wallet",
    ]
    .iter()
    .any(|needle| normalized.contains(needle))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::ArbitraryExternalCallDetector;
    use crate::detector::{Confidence, Detector, Severity};
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("router.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_raw_target_and_data_from_calldata() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Router {
                function swap(address target, bytes calldata data) external {
                    (bool ok, ) = target.call(data);
                    require(ok, "call failed");
                }
            }
        "#;

        let findings = ArbitraryExternalCallDetector.check(&context(source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule_id, "SOL-136");
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[0].confidence, Confidence::High);
    }

    #[test]
    fn skips_whitelisted_targets_fixed_selectors_and_authorized_execution() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function transferFrom(address from, address to, uint256 amount) external returns (bool);
            }
            contract Router {
                mapping(address => bool) public allowed;
                address owner;

                function whitelisted(address target, bytes calldata data) external {
                    require(allowed[target], "target");
                    target.call(data);
                }

                function fixed(address token, address from, address to, uint256 amount) external {
                    IERC20(token).transferFrom(from, to, amount);
                }

                function execute(address target, bytes calldata data) external {
                    require(msg.sender == owner, "owner");
                    target.call(data);
                }
            }
        "#;

        assert!(ArbitraryExternalCallDetector
            .check(&context(source))
            .is_empty());
    }
}
