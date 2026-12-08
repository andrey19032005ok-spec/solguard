//! SOL-148: EIP-712 domain binding and ECDSA malleability for manual recovery.

use std::collections::HashSet;

use solang_parser::pt::{Expression, Loc};

use crate::ast::{for_each_expr_child, for_each_statement, for_each_statement_expression};
use crate::detector::{Confidence, Detector, Finding, Severity};
use crate::sema::AnalysisContext;

use super::token_utils::function_text;

const RULE_ID: &str = "SOL-148";
const RULE_NAME: &str = "eip712-domain-and-ecdsa-malleability";
const TITLE: &str = "Missing EIP-712 domain binding or ECDSA malleability check";
const RECOMMENDATION: &str =
    "Use OpenZeppelin `ECDSA`/`EIP712` (or `SignatureChecker`), bind the digest to \
     `block.chainid`, `address(this)`, a unique nonce and a deadline, and reject malleable \
     signatures by enforcing the lower-half `s` range and a valid `v`.";

pub struct Eip712SignatureDetector;

impl Detector for Eip712SignatureDetector {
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
        let source_lower = context.source.to_ascii_lowercase();
        if source_lower.contains("ecdsa")
            || source_lower.contains("eip712")
            || source_lower.contains("signaturechecker")
        {
            return findings;
        }
        let has_s_range = source_lower.contains("secp256k1n")
            || source_lower.contains("secp256k1")
            || source_lower
                .contains("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0");

        for function in &context.functions {
            if function.inherited || !function.is_exposed() || function.is_view_or_pure() {
                continue;
            }
            let Some(body) = function.body() else {
                continue;
            };
            let calls = ecrecover_calls(body);
            if calls.is_empty() {
                continue;
            }
            let text = semantic_text(context, function);
            let lower = text.to_ascii_lowercase();
            let mut reasons = Vec::new();
            if !has_s_range {
                reasons.push("no lower-half `s` check, so the same signature has a malleable twin");
            }
            if !lower.contains("address(this)") && !lower.contains("address (this)") {
                reasons.push("the digest does not bind `address(this)`");
            }
            if !lower.contains("deadline")
                && !lower.contains("expiry")
                && !lower.contains("expires")
                && !lower.contains("validuntil")
            {
                reasons.push("the signature has no deadline/expiry window");
            }
            if reasons.is_empty() {
                continue;
            }
            findings.push(
                context
                    .finding(
                        RULE_ID,
                        TITLE,
                        Severity::High,
                        format!(
                            "`{}` manually recovers a signature but {}. A signature accepted on \
                             one deployment or after an arbitrary delay can be replayed, and a \
                             malleable `s` value produces a second valid signature.",
                            function.display_name,
                            reasons.join("; ")
                        ),
                        RECOMMENDATION,
                        calls[0],
                    )
                    .with_confidence(Confidence::High),
            );
        }
        findings
    }
}

fn semantic_text(context: &AnalysisContext, function: &crate::sema::FunctionInfo) -> String {
    let mut text = function_text(context, function);
    let Some(index) = context
        .functions
        .iter()
        .position(|candidate| std::ptr::eq(candidate, function))
    else {
        return text;
    };
    let mut visited = HashSet::new();
    for callee in context.call_graph.callees(index) {
        if !visited.insert(*callee) {
            continue;
        }
        if let Some(callee) = context.function(*callee) {
            text.push('\n');
            text.push_str(&function_text(context, callee));
        }
    }
    text
}

fn ecrecover_calls(body: &solang_parser::pt::Statement) -> Vec<Loc> {
    let mut calls = Vec::new();
    for_each_statement(body, &mut |statement| {
        for_each_statement_expression(statement, &mut |expression| {
            collect_ecrecover(expression, &mut calls)
        });
    });
    calls
}

fn collect_ecrecover(expression: &Expression, calls: &mut Vec<Loc>) {
    if let Expression::FunctionCall(loc, callee, _) = expression {
        if matches!(callee.as_ref(), Expression::Variable(identifier) if identifier.name == "ecrecover")
        {
            calls.push(*loc);
        }
    }
    for_each_expr_child(expression, &mut |child| collect_ecrecover(child, calls));
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::Eip712SignatureDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = solang_parser::parse(source, 0).expect("test source must parse");
        AnalysisContext::new(
            PathBuf::from("signature.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_manual_ecrecover_without_domain_or_malleability_check() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Signer {
                mapping(address => uint256) public nonces;
                function execute(bytes32 digest, uint8 v, bytes32 r, bytes32 s, uint256 nonce)
                    external
                {
                    require(nonce == nonces[msg.sender], "nonce");
                    nonces[msg.sender]++;
                    address signer = ecrecover(digest, v, r, s);
                    require(signer == msg.sender, "signer");
                }
            }
        "#;
        let findings = Eip712SignatureDetector.check(&context(source));
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule_id, "SOL-148");
        assert!(findings[0].description.contains("address(this)"));
        assert!(findings[0].description.contains("deadline"));
        assert!(findings[0].description.contains("malleable"));
    }

    #[test]
    fn accepts_oz_ecdsa_and_full_manual_binding() {
        let safe = r#"
            pragma solidity ^0.8.20;
            import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
            contract Signer {
                using ECDSA for bytes32;
                function execute(bytes32 digest, bytes memory signature) external {
                    address signer = digest.recover(signature);
                    require(signer != address(0), "signer");
                }
            }
        "#;
        assert!(Eip712SignatureDetector.check(&context(safe)).is_empty());

        let manual = r#"
            pragma solidity ^0.8.20;
            contract Signer {
                uint256 internal constant SECP256K1N =
                    0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
                mapping(address => uint256) public nonces;
                function execute(
                    bytes32 digest, uint8 v, bytes32 r, bytes32 s, uint256 nonce, uint256 deadline
                ) external {
                    require(block.timestamp <= deadline, "deadline");
                    require(nonce == nonces[msg.sender], "nonce");
                    nonces[msg.sender]++;
                    require(uint256(s) <= SECP256K1N / 2, "s");
                    bytes32 bound = keccak256(abi.encode(digest, block.chainid, address(this)));
                    address signer = ecrecover(bound, v, r, s);
                    require(signer == msg.sender, "signer");
                }
            }
        "#;
        assert!(Eip712SignatureDetector.check(&context(manual)).is_empty());
    }
}
