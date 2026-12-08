//! SOL-128: stale Chainlink oracle price.
//!
//! Flags `latestRoundData()` calls that are not followed by the three standard
//! Chainlink safety checks: `updatedAt` freshness, a positive `answer`, and a
//! sane `answeredInRound`/`roundId` relationship. Checks performed in an
//! internal wrapper (or in a wrapper called by the current function) are
//! treated as covering the read.

use std::collections::BTreeSet;

use solang_parser::helpers::CodeLocation;
use solang_parser::pt::{Expression, Loc, Statement};

use crate::ast::{for_each_expr_child, for_each_statement};
use crate::detector::{Detector, Finding, Severity};
use crate::sema::AnalysisContext;

const RULE_ID: &str = "SOL-128";
const RULE_NAME: &str = "stale-oracle-price";
const TITLE: &str = "Stale or unvalidated Chainlink price";
const RECOMMENDATION: &str =
    "After `latestRoundData()`, require `updatedAt` to be recent, `answer > 0`, and \
     `answeredInRound >= roundId` (or use a validated oracle wrapper). Reject stale, zero, \
     negative, or incomplete rounds before using the price.";

pub struct StaleOraclePriceDetector;

impl Detector for StaleOraclePriceDetector {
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

        for (index, function) in context.functions.iter().enumerate() {
            if function.inherited {
                continue;
            }
            let Some(body) = function.body() else {
                continue;
            };
            let calls = latest_round_calls(body);
            if calls.is_empty() {
                continue;
            }
            // Adapters deliberately expose `updatedAt` so the consumer can
            // enforce its own freshness policy. Do not flag the adapter when
            // it returns the timestamp alongside the value.
            if returns_updated_at(function) {
                continue;
            }

            let names = oracle_names(body);
            let checks = oracle_checks(context, index, &names);
            let missing = checks.missing();
            if missing.is_empty() {
                continue;
            }

            // A raw internal getter is not a finding when an exposed caller
            // applies the checks to the returned tuple.
            if !function.is_exposed() {
                let covered_by_caller = context
                    .call_graph
                    .callers(index)
                    .iter()
                    .any(|caller| oracle_checks(context, *caller, &names).missing().is_empty());
                if covered_by_caller {
                    continue;
                }
            }

            let missing_text = missing.join(", ");
            let description = format!(
                "`{}` reads `latestRoundData()` but does not validate {}. A stale, zero, \
                 negative, or incomplete round can be consumed as a valid price and lead to \
                 incorrect liquidations, minting, or swaps.",
                function.display_name, missing_text
            );
            findings.push(context.finding(
                RULE_ID,
                TITLE,
                Severity::High,
                description,
                RECOMMENDATION,
                calls[0],
            ));
        }

        findings
    }
}

#[derive(Debug, Clone)]
struct OracleNames {
    answer: Vec<String>,
    updated_at: Vec<String>,
    answered_in_round: Vec<String>,
    round_id: Vec<String>,
}

impl OracleNames {
    fn merge(&mut self, other: &Self) {
        extend_unique(&mut self.answer, &other.answer);
        extend_unique(&mut self.updated_at, &other.updated_at);
        extend_unique(&mut self.answered_in_round, &other.answered_in_round);
        extend_unique(&mut self.round_id, &other.round_id);
    }
}

fn extend_unique(target: &mut Vec<String>, source: &[String]) {
    for name in source {
        if !target
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(name))
        {
            target.push(name.clone());
        }
    }
}

impl Default for OracleNames {
    fn default() -> Self {
        Self {
            answer: vec!["answer".to_owned()],
            updated_at: vec!["updatedAt".to_owned(), "updated_at".to_owned()],
            answered_in_round: vec!["answeredInRound".to_owned(), "answered_in_round".to_owned()],
            round_id: vec!["roundId".to_owned(), "round_id".to_owned()],
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct OracleChecks {
    freshness: bool,
    positive: bool,
    round: bool,
}

impl OracleChecks {
    fn missing(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if !self.freshness {
            missing.push("`updatedAt` freshness");
        }
        if !self.positive {
            missing.push("a positive `answer`");
        }
        if !self.round {
            missing.push("`answeredInRound >= roundId`");
        }
        missing
    }
}

fn latest_round_calls(body: &Statement) -> Vec<Loc> {
    let mut calls = Vec::new();
    for_each_statement(body, &mut |statement| {
        let mut visit = |expression: &Expression| collect_latest_calls(expression, &mut calls);
        match statement {
            Statement::Expression(_, expression) => visit(expression),
            Statement::VariableDefinition(_, _, Some(expression)) => visit(expression),
            Statement::Return(_, Some(expression)) => visit(expression),
            Statement::Emit(_, expression) => visit(expression),
            Statement::If(_, expression, _, _) => visit(expression),
            Statement::While(_, expression, _) => visit(expression),
            Statement::DoWhile(_, _, expression) => visit(expression),
            Statement::For(_, _, Some(expression), _, _) => visit(expression),
            _ => {}
        }
    });
    calls.sort_by_key(|loc| loc.start());
    calls.dedup();
    calls
}

fn collect_latest_calls(expression: &Expression, calls: &mut Vec<Loc>) {
    if is_latest_round_data(expression) {
        calls.push(expression.loc());
    }
    for_each_expr_child(expression, &mut |child| collect_latest_calls(child, calls));
}

fn returns_updated_at(function: &crate::sema::FunctionInfo) -> bool {
    if function.definition.returns.iter().any(|(_, parameter)| {
        parameter
            .as_ref()
            .and_then(|parameter| parameter.name.as_ref())
            .is_some_and(|name| name.name == "updatedAt" || name.name == "updated_at")
    }) {
        return true;
    }
    let Some(body) = function.body() else {
        return false;
    };
    let mut found = false;
    for_each_statement(body, &mut |statement| {
        if let Statement::Return(_, Some(expression)) = statement {
            if mentions_identifier(expression, "updatedAt")
                || mentions_identifier(expression, "updated_at")
            {
                found = true;
            }
        }
    });
    found
}

fn mentions_identifier(expression: &Expression, name: &str) -> bool {
    if let Expression::Variable(identifier) = expression {
        if identifier.name == name {
            return true;
        }
    }
    let mut found = false;
    for_each_expr_child(expression, &mut |child| {
        if mentions_identifier(child, name) {
            found = true;
        }
    });
    found
}

fn is_latest_round_data(expression: &Expression) -> bool {
    match expression {
        Expression::FunctionCall(_, callee, _) | Expression::FunctionCallBlock(_, callee, _) => {
            match callee.as_ref() {
                Expression::MemberAccess(_, _, member) => member.name == "latestRoundData",
                Expression::Parenthesis(_, inner) => is_latest_round_data(inner),
                _ => false,
            }
        }
        Expression::Parenthesis(_, inner) => is_latest_round_data(inner),
        _ => false,
    }
}

fn oracle_names(body: &Statement) -> OracleNames {
    let mut names = OracleNames::default();
    for_each_statement(body, &mut |statement| match statement {
        Statement::VariableDefinition(_, declaration, Some(_)) => {
            if let Expression::List(_, parameters) = &declaration.ty {
                apply_tuple_names(&mut names, parameters);
            } else if let Some(name) = &declaration.name {
                names.answer.push(name.name.clone());
            }
        }
        Statement::Expression(_, Expression::Assign(_, left, _)) => {
            if let Expression::List(_, parameters) = left.as_ref() {
                apply_tuple_names(&mut names, parameters);
            } else if let Expression::Variable(identifier) = left.as_ref() {
                names.answer.push(identifier.name.clone());
            }
        }
        _ => {}
    });
    names
}

fn apply_tuple_names(
    names: &mut OracleNames,
    parameters: &[(Loc, Option<solang_parser::pt::Parameter>)],
) {
    let mut names_by_index = Vec::new();
    for (_, parameter) in parameters {
        names_by_index.push(
            parameter
                .as_ref()
                .and_then(|parameter| parameter.name.as_ref())
                .map(|name| name.name.clone()),
        );
    }
    if let Some(Some(name)) = names_by_index.get(1) {
        names.answer.push(name.clone());
    }
    if let Some(Some(name)) = names_by_index.get(3) {
        names.updated_at.push(name.clone());
    }
    if let Some(Some(name)) = names_by_index.get(4) {
        names.answered_in_round.push(name.clone());
    }
    if let Some(Some(name)) = names_by_index.first() {
        names.round_id.push(name.clone());
    }
}

fn oracle_checks(
    context: &AnalysisContext,
    function_index: usize,
    names: &OracleNames,
) -> OracleChecks {
    let mut checks = OracleChecks::default();
    let mut names = names.clone();
    let mut visited = BTreeSet::new();
    let mut stack = vec![function_index];

    while let Some(index) = stack.pop() {
        if !visited.insert(index) {
            continue;
        }
        let Some(function) = context.function(index) else {
            continue;
        };
        if let Some(body) = function.body() {
            names.merge(&oracle_names(body));
            collect_checks(body, &names, &mut checks);
        }
        stack.extend(context.call_graph.callees(index).iter().copied());
    }

    checks
}

fn collect_checks(statement: &Statement, names: &OracleNames, checks: &mut OracleChecks) {
    for_each_statement(statement, &mut |statement| match statement {
        Statement::If(_, condition, _, _) => inspect_condition(condition, names, checks),
        Statement::While(_, condition, _) => inspect_condition(condition, names, checks),
        Statement::DoWhile(_, _, condition) => inspect_condition(condition, names, checks),
        Statement::For(_, _, Some(condition), _, _) => inspect_condition(condition, names, checks),
        Statement::Expression(_, expression) => {
            if let Some(condition) = require_condition(expression) {
                inspect_condition(condition, names, checks);
            }
        }
        _ => {}
    });
}

fn require_condition(expression: &Expression) -> Option<&Expression> {
    match expression {
        Expression::Parenthesis(_, inner) => require_condition(inner),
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

fn inspect_condition(expression: &Expression, names: &OracleNames, checks: &mut OracleChecks) {
    match expression {
        Expression::And(_, left, right) | Expression::Or(_, left, right) => {
            inspect_condition(left, names, checks);
            inspect_condition(right, names, checks);
        }
        Expression::Not(_, inner) | Expression::Parenthesis(_, inner) => {
            inspect_condition(inner, names, checks);
        }
        Expression::Equal(_, left, right) => {
            check_comparison(left, right, Comparison::Equal, names, checks);
        }
        Expression::NotEqual(_, left, right) => {
            check_comparison(left, right, Comparison::NotEqual, names, checks);
        }
        Expression::Less(_, left, right) => {
            check_comparison(left, right, Comparison::Less, names, checks);
        }
        Expression::More(_, left, right) => {
            check_comparison(left, right, Comparison::More, names, checks);
        }
        Expression::LessEqual(_, left, right) => {
            check_comparison(left, right, Comparison::LessEqual, names, checks);
        }
        Expression::MoreEqual(_, left, right) => {
            check_comparison(left, right, Comparison::MoreEqual, names, checks);
        }
        Expression::FunctionCall(_, callee, args) => {
            if let Expression::Variable(identifier) = callee.as_ref() {
                if matches!(identifier.name.as_str(), "require" | "assert") {
                    if let Some(condition) = args.first() {
                        inspect_condition(condition, names, checks);
                    }
                }
            }
        }
        _ => {}
    }
}

#[derive(Debug, Clone, Copy)]
enum Comparison {
    Equal,
    NotEqual,
    Less,
    More,
    LessEqual,
    MoreEqual,
}

fn check_comparison(
    left: &Expression,
    right: &Expression,
    comparison: Comparison,
    names: &OracleNames,
    checks: &mut OracleChecks,
) {
    let timestamp_right = contains_member(right, "timestamp");
    let timestamp_left = contains_member(left, "timestamp");
    if (contains_any(left, &names.updated_at) && timestamp_right)
        || (contains_any(right, &names.updated_at) && timestamp_left)
    {
        checks.freshness = true;
    }

    let positive_left = contains_any(left, &names.answer) && is_zero(right);
    let positive_right = contains_any(right, &names.answer) && is_zero(left);
    if (positive_left && matches!(comparison, Comparison::More | Comparison::NotEqual))
        || (positive_right && matches!(comparison, Comparison::Less | Comparison::NotEqual))
    {
        checks.positive = true;
    }

    let round_left =
        contains_any(left, &names.answered_in_round) && contains_any(right, &names.round_id);
    let round_right =
        contains_any(right, &names.answered_in_round) && contains_any(left, &names.round_id);
    if (round_left || round_right)
        && matches!(comparison, Comparison::MoreEqual | Comparison::Equal)
    {
        checks.round = true;
    }
}

fn contains_any(expression: &Expression, names: &[String]) -> bool {
    if let Expression::Variable(identifier) = expression {
        if names
            .iter()
            .any(|name| identifier.name.eq_ignore_ascii_case(name))
        {
            return true;
        }
    }
    let mut found = false;
    for_each_expr_child(expression, &mut |child| {
        if contains_any(child, names) {
            found = true;
        }
    });
    found
}

fn contains_member(expression: &Expression, member_name: &str) -> bool {
    if let Expression::MemberAccess(_, _, member) = expression {
        if member.name.eq_ignore_ascii_case(member_name) {
            return true;
        }
    }
    let mut found = false;
    for_each_expr_child(expression, &mut |child| {
        if contains_member(child, member_name) {
            found = true;
        }
    });
    found
}

fn is_zero(expression: &Expression) -> bool {
    match expression {
        Expression::NumberLiteral(_, value, _, _) => {
            value.chars().all(|character| character == '0')
        }
        Expression::HexNumberLiteral(_, value, _) => value
            .trim_start_matches("0x")
            .trim_start_matches("0X")
            .chars()
            .all(|character| character == '0'),
        Expression::Parenthesis(_, inner) | Expression::UnaryPlus(_, inner) => is_zero(inner),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use solang_parser::parse;

    use super::StaleOraclePriceDetector;
    use crate::detector::Detector;
    use crate::sema::AnalysisContext;

    fn context(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("source must parse");
        AnalysisContext::new(
            PathBuf::from("oracle.sol"),
            source.to_owned(),
            unit,
            comments,
        )
    }

    #[test]
    fn flags_missing_oracle_checks() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface AggregatorV3Interface {
                function latestRoundData() external view returns (
                    uint80 roundId, int256 answer, uint256 startedAt,
                    uint256 updatedAt, uint80 answeredInRound
                );
            }
            contract Vault {
                AggregatorV3Interface public feed;
                function price() external view returns (int256) {
                    (, int256 answer, , , ) = feed.latestRoundData();
                    return answer;
                }
            }
        "#;
        let findings = StaleOraclePriceDetector.check(&context(source));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SOL-128");
        assert_eq!(findings[0].severity, crate::detector::Severity::High);
    }

    #[test]
    fn accepts_all_standard_checks_and_internal_wrapper() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface AggregatorV3Interface {
                function latestRoundData() external view returns (
                    uint80 roundId, int256 answer, uint256 startedAt,
                    uint256 updatedAt, uint80 answeredInRound
                );
            }
            contract Vault {
                AggregatorV3Interface public feed;
                function price() external view returns (int256) {
                    return _read();
                }
                function _read() internal view returns (int256) {
                    (uint80 roundId, int256 answer, , uint256 updatedAt, uint80 answeredInRound) =
                        feed.latestRoundData();
                    require(updatedAt >= block.timestamp - 1 hours, "stale");
                    require(answer > 0, "bad answer");
                    require(answeredInRound >= roundId, "bad round");
                    return answer;
                }
            }
        "#;
        assert!(StaleOraclePriceDetector.check(&context(source)).is_empty());
    }

    #[test]
    fn accepts_checks_in_calling_wrapper() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface AggregatorV3Interface {
                function latestRoundData() external view returns (
                    uint80 roundId, int256 answer, uint256 startedAt,
                    uint256 updatedAt, uint80 answeredInRound
                );
            }
            contract Vault {
                AggregatorV3Interface public feed;
                function price() external view returns (int256) {
                    (uint80 roundId, int256 answer, , uint256 updatedAt, uint80 answeredInRound) =
                        _raw();
                    require(updatedAt >= block.timestamp - 1 hours, "stale");
                    require(answer > 0, "bad answer");
                    require(answeredInRound >= roundId, "bad round");
                    return answer;
                }
                function _raw() internal view returns (
                    uint80, int256, uint256, uint256, uint80
                ) {
                    return feed.latestRoundData();
                }
            }
        "#;
        assert!(StaleOraclePriceDetector.check(&context(source)).is_empty());
    }

    #[test]
    fn accepts_adapter_that_returns_updated_at() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface AggregatorV3Interface {
                function latestRoundData() external view returns (
                    uint80 roundId, int256 answer, uint256 startedAt,
                    uint256 updatedAt, uint80 answeredInRound
                );
            }
            contract FeedYieldAdapter {
                AggregatorV3Interface public feed;
                function apr() external view returns (int256, uint256) {
                    return _apr();
                }
                function _apr() private view returns (int256 apr_, uint256 updatedAt) {
                    int256 answer;
                    (, answer, , updatedAt, ) = feed.latestRoundData();
                    apr_ = answer;
                }
            }
        "#;
        assert!(StaleOraclePriceDetector.check(&context(source)).is_empty());
    }

    #[test]
    fn flags_adapter_that_hides_freshness() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface AggregatorV3Interface {
                function latestRoundData() external view returns (
                    uint80 roundId, int256 answer, uint256 startedAt,
                    uint256 updatedAt, uint80 answeredInRound
                );
            }
            contract FeedYieldAdapter {
                AggregatorV3Interface public feed;
                function apr() external view returns (int256) {
                    return _apr();
                }
                function _apr() private view returns (int256 apr_) {
                    int256 answer;
                    (, answer, , , ) = feed.latestRoundData();
                    apr_ = answer;
                }
            }
        "#;
        assert_eq!(StaleOraclePriceDetector.check(&context(source)).len(), 1);
    }

    #[test]
    fn accepts_non_standard_tuple_names_in_a_wrapper() {
        let source = r#"
            pragma solidity ^0.8.20;
            interface AggregatorV3Interface {
                function latestRoundData() external view returns (
                    uint80, int256, uint256, uint256, uint80
                );
            }
            contract Vault {
                AggregatorV3Interface public feed;
                function price() external view returns (int256) {
                    (uint80 rid, int256 p, , uint256 ts, uint80 air) = _raw();
                    require(ts >= block.timestamp - 1 hours, "stale");
                    require(p > 0, "bad answer");
                    require(air >= rid, "bad round");
                    return p;
                }
                function _raw() internal view returns (
                    uint80, int256, uint256, uint256, uint80
                ) {
                    return feed.latestRoundData();
                }
            }
        "#;
        assert!(StaleOraclePriceDetector.check(&context(source)).is_empty());
    }
}
