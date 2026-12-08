//! SOL-126: unprotected upgradeable initializer.

use solang_parser::pt::{Expression, Statement};

use crate::ast::{for_each_expr_child, for_each_statement};
use crate::detector::{Detector, Finding, Severity};
use crate::sema::AnalysisContext;

use super::upgradeable_utils::is_upgradeable_context;

const RULE_ID: &str = "SOL-126";
const RULE_NAME: &str = "unprotected-initializer";
const TITLE: &str = "Unprotected upgradeable initializer";
const RECOMMENDATION: &str =
    "Protect one-time initialization with OpenZeppelin's `initializer`/`reinitializer` modifier \
     or an explicit one-time boolean check, and call `_disableInitializers()` in the \
     implementation constructor.";

pub struct UnprotectedInitializerDetector;

impl Detector for UnprotectedInitializerDetector {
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
                || !is_initializer_name(&function.name)
                || (function.writes_state.is_empty() && function.transitive_writes.is_empty())
            {
                continue;
            }
            let Some(contract_index) = function.contract_index else {
                continue;
            };
            let Some(contract) = context.contracts.get(contract_index) else {
                continue;
            };
            if !is_upgradeable_context(context, contract) {
                continue;
            }

            let guarded_by_modifier = function.modifiers.iter().any(|modifier| {
                modifier.to_ascii_lowercase().contains("initializer")
                    || modifier.to_ascii_lowercase().contains("reinitializer")
            });
            if guarded_by_modifier {
                continue;
            }

            let Some(body) = function.body() else {
                continue;
            };
            if has_own_initializer_guard(body) {
                continue;
            }

            let description = format!(
                "`{}` is a public/external initializer that writes state but has no \
                 `initializer`/`reinitializer` modifier or one-time boolean guard. An attacker \
                 can call it again on the proxy (or on the implementation directly) and \
                 replace the owner/configuration.",
                function.display_name
            );
            findings.push(context.finding(
                RULE_ID,
                TITLE,
                Severity::Critical,
                description,
                RECOMMENDATION,
                function.definition.name_loc,
            ));
        }

        findings
    }
}

fn is_initializer_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "initialize" | "init" | "initializer"
    )
}

fn has_own_initializer_guard(statement: &Statement) -> bool {
    let mut found = false;
    for_each_statement(statement, &mut |statement| match statement {
        Statement::If(_, condition, _, _) => {
            if condition_has_initializer_guard(condition) {
                found = true;
            }
        }
        Statement::Expression(_, expression) => {
            if let Some(condition) = require_or_assert_condition(expression) {
                if condition_has_initializer_guard(condition) {
                    found = true;
                }
            }
        }
        _ => {}
    });
    found
}

fn condition_has_initializer_guard(expression: &Expression) -> bool {
    match expression {
        Expression::Variable(identifier) => is_initializer_state(&identifier.name),
        Expression::MemberAccess(_, base, member) => {
            is_initializer_state(&member.name) || condition_has_initializer_guard(base)
        }
        Expression::Not(_, inner) => condition_has_initializer_guard(inner),
        Expression::Equal(_, left, right) | Expression::NotEqual(_, left, right) => {
            condition_has_initializer_guard(left) || condition_has_initializer_guard(right)
        }
        Expression::And(_, left, right) | Expression::Or(_, left, right) => {
            condition_has_initializer_guard(left) || condition_has_initializer_guard(right)
        }
        Expression::Parenthesis(_, inner) => condition_has_initializer_guard(inner),
        _ => {
            let mut found = false;
            for_each_expr_child(expression, &mut |child| {
                if condition_has_initializer_guard(child) {
                    found = true;
                }
            });
            found
        }
    }
}

fn is_initializer_state(name: &str) -> bool {
    let normalized = name.to_ascii_lowercase();
    normalized.contains("initializ") || normalized == "initialized" || normalized == "inited"
}

fn require_or_assert_condition(expression: &Expression) -> Option<&Expression> {
    match expression {
        Expression::Parenthesis(_, inner) => require_or_assert_condition(inner),
        Expression::FunctionCall(_, callee, args) => match callee.as_ref() {
            Expression::Variable(identifier)
                if matches!(identifier.name.as_str(), "require" | "assert") =>
            {
                args.first()
            }
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::UnprotectedInitializerDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;
    use solang_parser::parse;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("test source must parse");
        AnalysisContext::new(PathBuf::from("init.sol"), source.to_owned(), unit, comments)
    }

    #[test]
    fn flags_unguarded_initializer_with_state_writes() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Proxy {
                address public owner;
                bool private initialized;

                function initialize(address newOwner) external {
                    owner = newOwner;
                }

                function init(address newOwner) external {
                    owner = newOwner;
                }
            }
        "#;
        let findings = UnprotectedInitializerDetector.check(&context(source));
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|finding| finding.rule_id == "SOL-126"));
        assert!(findings
            .iter()
            .all(|finding| finding.severity == crate::detector::Severity::Critical));
    }

    #[test]
    fn ignores_ordinary_initialize_without_proxy_evidence() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract PoolManager {
                mapping(bytes32 => bool) public initializedPools;
                function initialize(bytes32 poolId) external {
                    initializedPools[poolId] = true;
                }
            }
        "#;
        assert!(UnprotectedInitializerDetector
            .check(&context(source))
            .is_empty());
    }

    #[test]
    fn accepts_initializer_modifier_and_boolean_guard() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Proxy {
                address public owner;
                bool private initialized;
                modifier initializer() { require(!initialized); _; initialized = true; }

                function initialize(address newOwner) external initializer {
                    owner = newOwner;
                }
            }

            contract Proxy2 {
                address public owner;
                bool private initialized;

                function initialize(address newOwner) external {
                    require(!initialized, "already initialized");
                    initialized = true;
                    owner = newOwner;
                }
            }
        "#;
        assert!(UnprotectedInitializerDetector
            .check(&context(source))
            .is_empty());
    }
}
