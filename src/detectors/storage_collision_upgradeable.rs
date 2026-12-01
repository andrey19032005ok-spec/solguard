//! SOL-130: upgradeable storage layout and UUPS authorization.
//!
//! Flags upgradeable base contracts that keep mutable state without a
//! `uint256[N] private __gap`, gaps that are not last (or are malformed), and
//! a locally declared `_authorizeUpgrade` without an authorization check.

use std::collections::HashSet;
use std::path::Path;

use crate::detector::{Detector, Finding, Severity};
use crate::sema::{AnalysisContext, ContractInfo, ContractKind, VariableVisibility};
use crate::source;

const RULE_ID: &str = "SOL-130";
const RULE_NAME: &str = "storage-collision-upgradeable";
const TITLE: &str = "Upgradeable storage collision or unprotected upgrade";
const RECOMMENDATION: &str =
    "Reserve storage in every upgradeable base with `uint256[N] private __gap` (or use \
     namespaced storage), keep the gap as the final declaration, and protect \
     `_authorizeUpgrade` with `onlyOwner`/`AccessControl`.";

pub struct StorageCollisionUpgradeableDetector;

impl Detector for StorageCollisionUpgradeableDetector {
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
        if is_mock_or_test_path(&context.path) {
            return findings;
        }
        let base_names = upgradeable_base_names(context);

        for contract in &context.contracts {
            if matches!(
                contract.kind,
                ContractKind::Interface | ContractKind::Library
            ) {
                continue;
            }
            let is_base = base_names.contains(&contract.name);
            let is_abstract_upgradeable = contract.kind == ContractKind::Abstract
                && contract.name.to_ascii_lowercase().contains("upgradeable");
            if !is_base && !is_abstract_upgradeable {
                continue;
            }

            check_gap(context, contract, &mut findings);
        }

        for function in &context.functions {
            if function.inherited || function.name != "_authorizeUpgrade" {
                continue;
            }
            if function.body().is_none() {
                continue;
            }
            let contract_is_uups = function
                .contract_name
                .as_deref()
                .and_then(|name| {
                    context
                        .contracts
                        .iter()
                        .find(|contract| contract.name == name)
                })
                .is_some_and(is_uups_contract);
            if !contract_is_uups
                || function.has_auth_check
                || has_protected_super_authorizer(context, function)
            {
                continue;
            }
            findings.push(context.finding(
                RULE_ID,
                TITLE,
                Severity::Critical,
                format!(
                    "`{}` overrides `_authorizeUpgrade` without an authorization check. Anyone \
                     can upgrade the implementation and take over the proxy.",
                    function.display_name
                ),
                RECOMMENDATION,
                function.definition.name_loc,
            ));
        }

        findings
    }
}

fn is_mock_or_test_path(path: &Path) -> bool {
    let path = path
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('\\', "/");
    path.contains("/mock") || path.contains("/test/")
}

fn has_protected_super_authorizer(
    context: &AnalysisContext,
    function: &crate::sema::FunctionInfo,
) -> bool {
    function.internal_calls.iter().any(|call| {
        call.name == "_authorizeUpgrade"
            && call
                .target
                .and_then(|index| context.function(index))
                .is_some_and(|target| target.has_auth_check)
    })
}

fn upgradeable_base_names(context: &AnalysisContext) -> HashSet<String> {
    let mut names = HashSet::new();
    for contract in &context.contracts {
        if is_upgradeable_contract(context, contract) {
            names.extend(contract.bases.iter().cloned());
        }
    }
    names
}

fn is_upgradeable_contract(context: &AnalysisContext, contract: &ContractInfo) -> bool {
    contract.bases.iter().any(|base| {
        base.to_ascii_lowercase().contains("upgradeable")
            || base.eq_ignore_ascii_case("Initializable")
            || base.eq_ignore_ascii_case("UUPSUpgradeable")
            || base.eq_ignore_ascii_case("ERC1967Upgrade")
    }) || contract.functions.iter().any(|index| {
        context
            .function(*index)
            .is_some_and(|function| function.name == "initialize")
    })
}

fn is_uups_contract(contract: &ContractInfo) -> bool {
    contract.name.to_ascii_lowercase().contains("uups")
        || contract.bases.iter().any(|base| {
            let base = base.to_ascii_lowercase();
            base.contains("uups") || base.contains("erc1967")
        })
}

fn check_gap(context: &AnalysisContext, contract: &ContractInfo, findings: &mut Vec<Finding>) {
    let variables = contract
        .state_variables
        .iter()
        .filter_map(|index| context.state_variables.get(*index))
        .collect::<Vec<_>>();
    if variables.is_empty() {
        return;
    }
    if uses_namespaced_storage(context, contract) {
        return;
    }

    let gap = variables
        .iter()
        .position(|variable| variable.name.eq_ignore_ascii_case("__gap"));
    let mutable = variables
        .iter()
        .filter(|variable| variable.is_mutable && !variable.name.eq_ignore_ascii_case("__gap"))
        .collect::<Vec<_>>();
    if mutable.is_empty() {
        return;
    }

    if let Some(gap_index) = gap {
        let gap_variable = variables[gap_index];
        let valid_type = gap_variable
            .type_name
            .replace(' ', "")
            .starts_with("uint256[");
        if !valid_type || !matches!(gap_variable.visibility, VariableVisibility::Private) {
            findings.push(context.finding(
                RULE_ID,
                TITLE,
                Severity::Critical,
                format!(
                    "`{}` has a malformed `__gap`: expected `uint256[N] private __gap`, found \
                     `{} {:?} __gap`.",
                    contract.name, gap_variable.type_name, gap_variable.visibility
                ),
                RECOMMENDATION,
                gap_variable.loc,
            ));
            return;
        }

        if let Some((_, contract_end)) = source::loc_span(contract.loc) {
            let local_after_gap = variables.iter().find(|variable| {
                variable.is_mutable
                    && !variable.name.eq_ignore_ascii_case("__gap")
                    && source::loc_span(variable.loc).is_some_and(|(start, end)| {
                        start >= contract.loc.start() && end <= contract_end
                    })
                    && source::loc_span(variable.loc)
                        .is_some_and(|(start, _)| start > gap_variable.loc.start())
            });
            if let Some(variable) = local_after_gap {
                findings.push(context.finding(
                    RULE_ID,
                    TITLE,
                    Severity::Critical,
                    format!(
                        "`{}` declares mutable state variable `{}` after `__gap`. The gap must be \
                         the final declaration in an upgradeable base, otherwise added storage \
                         shifts every derived contract's slots.",
                        contract.name, variable.name
                    ),
                    RECOMMENDATION,
                    variable.loc,
                ));
            }
        }
        return;
    }

    findings.push(context.finding(
        RULE_ID,
        TITLE,
        Severity::Critical,
        format!(
            "`{}` is an upgradeable base with mutable storage but has no `uint256[N] private \
             __gap`. Adding variables in a later version will shift derived contract storage.",
            contract.name
        ),
        RECOMMENDATION,
        contract.loc,
    ));
}

fn uses_namespaced_storage(context: &AnalysisContext, contract: &ContractInfo) -> bool {
    let Some((start, end)) = source::loc_span(contract.loc) else {
        return false;
    };
    let Some(text) = context.source.get(start..end) else {
        return false;
    };
    let lower = text.to_ascii_lowercase();
    lower.contains("struct storage")
        || lower.contains("struct initializablestorage")
        || lower.contains("storage_slot")
        || lower.contains("storage slot")
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use solang_parser::parse;

    use super::StorageCollisionUpgradeableDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("source must parse");
        AnalysisContext::new(
            PathBuf::from("upgrade.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_missing_and_misordered_gaps() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract BaseUpgradeable {
                uint256 public value;
            }
            contract OrderedUpgradeable {
                uint256[50] private __gap;
                uint256 public value;
            }
            contract Vault is BaseUpgradeable, OrderedUpgradeable {
                function initialize() external {}
            }
        "#;
        let findings = StorageCollisionUpgradeableDetector.check(&context(source));
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|finding| finding.rule_id == "SOL-130"));
    }

    #[test]
    fn accepts_gap_and_protected_uups_authorizer() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract BaseUpgradeable {
                uint256 public value;
                uint256[50] private __gap;
            }
            contract Vault is BaseUpgradeable, UUPSUpgradeable {
                address private owner;
                modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }
                function initialize() external {}
                function _authorizeUpgrade(address) internal onlyOwner {}
            }
        "#;
        assert!(StorageCollisionUpgradeableDetector
            .check(&context(source))
            .is_empty());
    }

    #[test]
    fn flags_unprotected_uups_authorizer() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Vault is UUPSUpgradeable {
                function _authorizeUpgrade(address) internal {}
            }
        "#;
        let findings = StorageCollisionUpgradeableDetector.check(&context(source));
        assert!(findings
            .iter()
            .any(|finding| finding.description.contains("_authorizeUpgrade")));
    }

    #[test]
    fn ignores_leaf_upgradeable_contracts() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract LeafUpgradeable {
                uint256 public value;
            }
            contract BaseUpgradeable {
                uint256 public value;
            }
            contract Child is BaseUpgradeable {
                function initialize() external {}
            }
        "#;
        let findings = StorageCollisionUpgradeableDetector.check(&context(source));
        assert_eq!(findings.len(), 1);
        assert!(findings[0].description.contains("BaseUpgradeable"));
    }
}
