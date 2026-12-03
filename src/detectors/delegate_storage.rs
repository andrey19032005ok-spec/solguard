//! SOL-139: uninitialized upgradeable implementation or delegatecall storage
//! collision between a proxy and its implementation.

use std::collections::BTreeSet;

use solang_parser::pt::{CodeLocation, FunctionTy};

use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::{AnalysisContext, ContractKind, FunctionInfo};
use crate::source;

const RULE_ID: &str = "SOL-139";
const RULE_NAME: &str = "delegate-storage-collision-or-uninitialized-impl";
const TITLE: &str = "Uninitialized implementation or delegatecall storage collision";
const RECOMMENDATION: &str =
    "Call `_disableInitializers()` in every implementation constructor, use ERC-1967/ERC-7201 \
     namespaced storage for proxies, and never mix ordinary storage variables with a delegatecall \
     implementation that has a different slot layout.";

pub struct DelegateStorageDetector;

impl Detector for DelegateStorageDetector {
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

        for (contract_index, contract) in context.contracts.iter().enumerate() {
            if contract.kind != ContractKind::Contract
                || is_mock_path(&context.path)
                || contract.name.to_ascii_lowercase().contains("mock")
                || is_namespaced_storage(context, contract)
            {
                continue;
            }

            if let Some(loc) = uninitialized_implementation(context, contract_index) {
                if seen.insert(("init", contract_index)) {
                    findings.push(
                        context
                            .finding(
                                RULE_ID,
                                TITLE,
                                Severity::Critical,
                                format!(
                                    "`{}` is an upgradeable/initializable implementation with a \
                                     constructor that does not call `_disableInitializers()`. An \
                                     attacker can initialize the implementation directly and gain \
                                     control of its storage.",
                                    contract.name
                                ),
                                RECOMMENDATION,
                                loc,
                            )
                            .with_confidence(Confidence::High),
                    );
                }
            }

            if let Some((loc, target)) = storage_collision(context, contract_index) {
                if seen.insert(("slot", contract_index)) {
                    findings.push(
                        context
                            .finding(
                                RULE_ID,
                                TITLE,
                                Severity::Critical,
                                format!(
                                    "`{}` delegatecalls `{target}` while both declare ordinary \
                                     state variables at slot 0 with different names/types. The \
                                     implementation can overwrite the proxy's storage layout.",
                                    contract.name
                                ),
                                RECOMMENDATION,
                                loc,
                            )
                            .with_confidence(Confidence::High),
                    );
                }
            }
        }

        findings
    }
}

fn uninitialized_implementation(
    context: &AnalysisContext,
    contract_index: usize,
) -> Option<solang_parser::pt::Loc> {
    let contract = context.contracts.get(contract_index)?;
    let upgradeable_base = contract.bases.iter().any(|base| {
        let base = base.to_ascii_lowercase();
        base.contains("uups")
            || base.contains("initializable")
            || base.contains("erc1967")
            || base.contains("upgradeable")
    });
    let has_initializer = contract
        .functions
        .iter()
        .filter_map(|index| context.function(*index))
        .any(|function| {
            function.name.eq_ignore_ascii_case("initialize")
                && function.modifiers.iter().any(|modifier| {
                    let lower = modifier.to_ascii_lowercase();
                    lower.contains("initializer") || lower.contains("reinitializer")
                })
        });
    if !(upgradeable_base || has_initializer) {
        return None;
    }

    let constructor = contract
        .functions
        .iter()
        .filter_map(|index| context.function(*index))
        .find(|function| function.kind == FunctionTy::Constructor)?;
    if constructor_body_has_disable(constructor, &context.source) {
        return None;
    }
    Some(constructor.loc)
}

fn constructor_body_has_disable(function: &FunctionInfo, source: &str) -> bool {
    function
        .body()
        .and_then(|body| source::loc_span(body.loc()))
        .and_then(|(start, end)| source.get(start..end))
        .is_some_and(|body| body.contains("_disableInitializers"))
}

fn storage_collision(
    context: &AnalysisContext,
    contract_index: usize,
) -> Option<(solang_parser::pt::Loc, String)> {
    let index = context.workspace_index.as_ref()?;
    let contract = context.contracts.get(contract_index)?;
    let proxy_slot = first_mutable_context_state(context, contract_index)?;

    for function_index in &contract.functions {
        let function = context.function(*function_index)?;
        for call in function
            .external_calls
            .iter()
            .filter(|call| call.is_delegatecall())
        {
            let target_name = call.target.as_deref().and_then(root_identifier)?;
            let target_type = context
                .state_variables
                .iter()
                .find(|variable| {
                    variable.contract_index == contract_index && variable.name == target_name
                })
                .map(|variable| variable.type_name.as_str())?;
            let target_id = index.contracts.get(target_type).copied()?;
            let target = index.contract(target_id)?;
            let target_slot = target.first_mutable_state.as_ref()?;
            if target_slot.0 != proxy_slot.0 || target_slot.1 != proxy_slot.1 {
                return Some((call.loc, target.name.clone()));
            }
        }
    }
    None
}

fn first_mutable_context_state(
    context: &AnalysisContext,
    contract_index: usize,
) -> Option<(String, String)> {
    let contract = context.contracts.get(contract_index)?;
    contract.state_variables.iter().find_map(|index| {
        let variable = context.state_variables.get(*index)?;
        if variable.is_constant || variable.is_immutable {
            return None;
        }
        Some((variable.name.clone(), variable.type_name.clone()))
    })
}

fn is_namespaced_storage(context: &AnalysisContext, contract: &crate::sema::ContractInfo) -> bool {
    let Some((start, end)) = source::loc_span(contract.loc) else {
        return false;
    };
    let Some(text) = context.source.get(start..end) else {
        return false;
    };
    let text = text.to_ascii_lowercase();
    text.contains("erc7201")
        || text.contains("erc-7201")
        || text.contains("erc1967")
        || text.contains("_implementation_slot")
        || text.contains("_admin_slot")
        || (text.contains("sload") && text.contains("sstore") && text.contains("slot"))
}

fn root_identifier(expression: &str) -> Option<&str> {
    expression
        .split(['[', '.'])
        .next()
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn is_mock_path(path: &std::path::Path) -> bool {
    path.components()
        .filter_map(|component| component.as_os_str().to_str())
        .map(|component| component.to_ascii_lowercase())
        .any(|component| {
            component == "mock"
                || component == "mocks"
                || component.ends_with("mock.sol")
                || component.ends_with("mocks.sol")
        })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::DelegateStorageDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("proxy.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_upgradeable_implementation_without_disable_initializers() {
        let source = r#"
            pragma solidity ^0.8.20;
            abstract contract Initializable {
                modifier initializer() { _; }
            }
            contract Impl is Initializable {
                address public owner;
                constructor() {}
                function initialize(address newOwner) external initializer {
                    owner = newOwner;
                }
            }
        "#;
        let findings = DelegateStorageDetector.check(&context(source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule_id, "SOL-139");
    }

    #[test]
    fn ignores_plain_initialize_function_on_non_upgradeable_contract() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract PoolManager {
                address public owner;
                constructor() { owner = msg.sender; }
                function initialize(uint256 poolId) external { poolId; }
            }
        "#;
        assert!(DelegateStorageDetector.check(&context(source)).is_empty());
    }

    #[test]
    fn accepts_disable_initializers() {
        let source = r#"
            pragma solidity ^0.8.20;
            abstract contract Initializable {
                function _disableInitializers() internal {}
            }
            contract Impl is Initializable {
                address public owner;
                constructor() { _disableInitializers(); }
                function initialize(address newOwner) external { owner = newOwner; }
            }
        "#;
        assert!(DelegateStorageDetector.check(&context(source)).is_empty());
    }

    #[test]
    fn flags_proxy_implementation_slot_collision() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Impl {
                address public owner;
                uint256 public total;
                function ping() external {}
            }
            contract Proxy {
                Impl public implementation;
                address public admin;
                function forward(bytes calldata data) external payable {
                    (bool ok, ) = implementation.delegatecall(data);
                    require(ok, "delegate");
                }
            }
        "#;
        let (dir, context) = workspace_context("slot", source);
        let findings = DelegateStorageDetector.check(&context);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].description.contains("slot 0"), "{findings:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ignores_namespaced_implementation_without_plain_slots() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Impl {
                bytes32 private constant MAIN_STORAGE_LOCATION =
                    0x183a6125c38840424c4a85fa12a9e5b5d0e4b5b4a6d2b8c3c5e6f7a8b9c0d1e2;
                function ping() external {}
            }
            contract Proxy {
                Impl public implementation;
                address public admin;
                function forward(bytes calldata data) external payable {
                    (bool ok, ) = implementation.delegatecall(data);
                    require(ok, "delegate");
                }
            }
        "#;
        let (dir, context) = workspace_context("namespaced", source);
        assert!(DelegateStorageDetector.check(&context).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    fn workspace_context(name: &str, source: &str) -> (std::path::PathBuf, AnalysisContext) {
        let dir =
            std::env::temp_dir().join(format!("solguard-sol139-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).expect("src");
        std::fs::write(dir.join("src/Proxy.sol"), source).expect("source");
        let workspace =
            crate::workspace::Workspace::discover(&dir, false, false).expect("workspace");
        let context = workspace
            .context_for(&dir.join("src/Proxy.sol"))
            .expect("context");
        (dir, context)
    }
}
