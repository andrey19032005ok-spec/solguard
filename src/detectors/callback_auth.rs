//! SOL-133: an exposed pool/flash-loan callback performs a state change or an
//! external call without authenticating the caller.

use std::collections::BTreeSet;

use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::AnalysisContext;

const RULE_ID: &str = "SOL-133";
const RULE_NAME: &str = "unprotected-callback-or-hook";
const TITLE: &str = "Unprotected pool callback or hook";
const RECOMMENDATION: &str =
    "Authenticate the callback caller before touching state or moving tokens: compare \
     `msg.sender` with the pool/vault, use `onlyPoolManager`/`onlyVault`/`onlyLendingPool`, \
     or validate the pool through the factory (`CallbackValidation.verifyCallback`).";

/// Callback names from Uniswap v4, Uniswap v3 forks and EIP-3156/Aave/Balancer.
const CALLBACK_NAMES: &[&str] = &[
    // Uniswap v4 hooks and unlock callback.
    "unlockCallback",
    "beforeInitialize",
    "afterInitialize",
    "beforeAddLiquidity",
    "afterAddLiquidity",
    "beforeRemoveLiquidity",
    "afterRemoveLiquidity",
    "beforeSwap",
    "afterSwap",
    "beforeDonate",
    "afterDonate",
    // Uniswap v3, Algebra and Pancake v3.
    "uniswapV3SwapCallback",
    "uniswapV3MintCallback",
    "uniswapV3FlashCallback",
    "algebraSwapCallback",
    "pancakeV3SwapCallback",
    // Flash loans.
    "onFlashLoan",
    "receiveFlashLoan",
    "executeOperation",
];

const VALIDATOR_CALLS: &[&str] = &["verifycallback", "computeaddress", "computepooladdress"];

pub struct UnprotectedCallbackDetector;

impl Detector for UnprotectedCallbackDetector {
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

        for (index, function) in context.functions.iter().enumerate() {
            if function.inherited
                || !function.is_exposed()
                || function.body().is_none()
                || function.is_view_or_pure()
                || !is_callback_name(&function.name)
            {
                continue;
            }

            if !has_effect(context, index) {
                continue;
            }

            if function.has_auth_check {
                continue;
            }

            let validator = has_validator_call(context, function);
            let confidence = if validator {
                Confidence::Medium
            } else {
                Confidence::High
            };
            let route = if validator {
                " A factory/pool validator call is present, but no explicit `msg.sender` check \
                  guards this path."
            } else {
                ""
            };
            let description = format!(
                "`{}` is an externally callable callback that changes state or performs an \
                 external interaction without authenticating the caller.{} Any address can call \
                 it directly with forged calldata and mutate the contract or move its tokens.",
                function.display_name, route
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
                    .with_confidence(confidence),
            );
        }

        findings
    }
}

fn is_callback_name(name: &str) -> bool {
    CALLBACK_NAMES
        .iter()
        .any(|callback| callback.eq_ignore_ascii_case(name))
}

fn has_validator_call(context: &AnalysisContext, function: &crate::sema::FunctionInfo) -> bool {
    if function
        .external_calls
        .iter()
        .any(|call| VALIDATOR_CALLS.contains(&call.method.to_ascii_lowercase().as_str()))
        || function
            .internal_calls
            .iter()
            .any(|call| VALIDATOR_CALLS.contains(&call.name.to_ascii_lowercase().as_str()))
    {
        return true;
    }

    let Some((start, end)) = crate::source::loc_span(function.loc) else {
        return false;
    };
    let Some(source) = context.source.get(start..end) else {
        return false;
    };
    let source = source.to_ascii_lowercase();
    VALIDATOR_CALLS.iter().any(|name| source.contains(name))
}

/// True when the function or a reachable internal helper writes state, writes
/// Yul storage/transient storage, or performs an external call.
fn has_effect(context: &AnalysisContext, index: usize) -> bool {
    let mut stack = vec![index];
    let mut seen = BTreeSet::new();

    while let Some(current) = stack.pop() {
        if !seen.insert(current) {
            continue;
        }
        let Some(function) = context.functions.get(current) else {
            continue;
        };
        if !function.state_writes.is_empty()
            || !function.external_calls.is_empty()
            || !function.yul_sstore_locs.is_empty()
            || !function.yul_tstore_locs.is_empty()
        {
            return true;
        }
        stack.extend(context.call_graph.callees(current).iter().copied());
    }

    false
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::UnprotectedCallbackDetector;
    use crate::detector::{Confidence, Detector, Severity};
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("callbacks.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_unauthenticated_callbacks_and_hooks() {
        let source = r#"
            pragma solidity ^0.8.20;

            contract Pool {
                uint256 public total;

                function unlockCallback(bytes calldata data) external returns (bytes memory) {
                    total += 1;
                    return data;
                }

                function beforeSwap(address, address, bool, bytes calldata)
                    external
                    returns (bytes4)
                {
                    total += 2;
                    return this.beforeSwap.selector;
                }

                function onFlashLoan(address, address, uint256, uint256, bytes calldata)
                    external
                    returns (bytes32)
                {
                    total += 3;
                    return keccak256("ERC3156FlashBorrower.onFlashLoan");
                }
            }
        "#;

        let findings = UnprotectedCallbackDetector.check(&context(source));
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|finding| finding.rule_id == "SOL-133"));
        assert!(findings
            .iter()
            .all(|finding| finding.severity == Severity::Critical));
        assert!(findings
            .iter()
            .all(|finding| finding.confidence == Confidence::High));
    }

    #[test]
    fn skips_authenticated_stubs_and_view_hooks() {
        let source = r#"
            pragma solidity ^0.8.20;

            abstract contract BaseHook {
                address internal poolManager;

                modifier onlyPoolManager() {
                    require(msg.sender == poolManager, "not pool manager");
                    _;
                }
            }

            contract Hook is BaseHook {
                uint256 public total;

                function afterSwap(address, address, bool, bytes calldata)
                    external
                    onlyPoolManager
                    returns (bytes4)
                {
                    total += 1;
                    return this.afterSwap.selector;
                }
            }

            contract StubHook {
                function beforeSwap(address, address, bool, bytes calldata)
                    external
                    view
                    returns (bytes4)
                {
                    return this.beforeSwap.selector;
                }
            }

            contract DirectCheck {
                address public pool;
                uint256 public total;

                function unlockCallback(bytes calldata) external returns (bytes memory) {
                    require(msg.sender == pool, "not pool");
                    total += 1;
                    return "";
                }
            }
        "#;

        assert!(UnprotectedCallbackDetector
            .check(&context(source))
            .is_empty());
    }

    #[test]
    fn validator_without_explicit_sender_check_is_medium() {
        let source = r#"
            pragma solidity ^0.8.20;

            library CallbackValidation {
                function verifyCallback(address factory, bytes calldata data)
                    internal
                    view
                    returns (address)
                {
                    return factory;
                }
            }

            contract Pool {
                address public factory;
                uint256 public total;

                function uniswapV3SwapCallback(int256, int256, bytes calldata data) external {
                    address pool = CallbackValidation.verifyCallback(factory, data);
                    require(pool != address(0), "pool");
                    total += 1;
                }
            }
        "#;

        let findings = UnprotectedCallbackDetector.check(&context(source));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SOL-133");
        assert_eq!(findings[0].confidence, Confidence::Medium);
    }
}
