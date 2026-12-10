//! Stage 15.1: semantic attack-surface map for a Solidity workspace.
//!
//! The surface is derived entirely from the existing [`WorkspaceIndex`] and
//! [`AnalysisContext`] model: no source is parsed twice and no detector output
//! is required. This lets the LLM layer reason about a protocol even when the
//! static detectors return zero findings.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

use anyhow::Result;
use serde::Serialize;

use crate::sema::{
    AnalysisContext, ContractInfo, ContractKind, FunctionInfo, FunctionVisibility, StateMutability,
    VariableVisibility, WorkspaceIndex,
};
use crate::source;
use crate::taint::{
    FuncTaintSummary, TAINT_CALLDATA, TAINT_SENDER, TAINT_UNTRUSTED_RET, TAINT_VALUE,
};
use crate::workspace::Workspace;

const SCHEMA_VERSION: &str = "1.0";
const HELPER_TOKENS: &[&str] = &["accrue", "update", "sync", "refresh", "poke"];

// ---------------------------------------------------------------------------
// Report model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct SurfaceReport {
    pub schema_version: String,
    pub project: ProjectSurface,
    pub contracts: Vec<ContractSurface>,
    pub anomalies: Vec<Anomaly>,
    pub informational: Vec<Anomaly>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProjectSurface {
    pub root: String,
    pub files_analyzed: usize,
    pub contracts_analyzed: usize,
    pub excluded: ExcludedSurface,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExcludedSurface {
    pub tests: bool,
    pub scripts: bool,
    pub libs: bool,
    pub interfaces: bool,
    pub abstract_without_concrete: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContractSurface {
    pub name: String,
    pub file: String,
    pub line: usize,
    pub kind: String,
    pub bases: Vec<String>,
    pub state_variables: Vec<StateVariableSurface>,
    pub entry_points: Vec<EntryPointSurface>,
    pub access_control: AccessControlSurface,
    pub summary: ContractSummary,
}

#[derive(Debug, Clone, Serialize)]
pub struct StateVariableSurface {
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
    pub visibility: String,
    #[serde(rename = "constant")]
    pub is_constant: bool,
    #[serde(rename = "immutable")]
    pub is_immutable: bool,
    pub readers: Vec<FunctionRef>,
    pub writers: Vec<WriterRef>,
    pub anomalies: Vec<VariableAnomaly>,
    pub informational: Vec<VariableAnomaly>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FunctionRef {
    pub contract: String,
    pub function: String,
    pub signature: String,
    pub visibility: String,
    pub modifiers: Vec<String>,
    pub file: String,
    pub line: usize,
    pub inherited: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct WriterRef {
    pub contract: String,
    pub function: String,
    pub signature: String,
    pub visibility: String,
    pub modifiers: Vec<String>,
    pub auth: bool,
    pub direct: bool,
    pub via: Vec<String>,
    pub file: String,
    pub line: usize,
    pub inherited: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct VariableAnomaly {
    pub kind: String,
    pub functions: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EntryPointSurface {
    pub contract: String,
    pub function: String,
    pub signature: String,
    pub visibility: String,
    pub mutability: String,
    pub modifiers: Vec<String>,
    pub payable: bool,
    pub reasons: Vec<String>,
    pub external_calls: Vec<ExternalCallSurface>,
    pub writes: Vec<String>,
    pub reads: Vec<String>,
    pub taint: TaintSurface,
    pub file: String,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExternalCallSurface {
    pub method: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub target_is_parameter: bool,
    pub target_is_mutable_state: bool,
    pub transfers_eth: bool,
    pub read_only: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TaintSurface {
    pub params_to_return: Vec<usize>,
    pub params_to_sink: Vec<usize>,
    pub params_to_transfer_from: Vec<usize>,
    pub params_to_arbitrary_call: Vec<usize>,
    pub return_mask: Vec<&'static str>,
    pub sink_mask: Vec<&'static str>,
    pub transfer_from_mask: Vec<&'static str>,
    pub arbitrary_call_mask: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccessControlSurface {
    pub privileged: Vec<RoleGroup>,
    pub guards: Vec<RoleGroup>,
    pub inline_auth: Vec<FunctionRef>,
    pub setters_missing_sanity_checks: Vec<SetterCheck>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoleGroup {
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modifier: Option<String>,
    pub functions: Vec<FunctionRef>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SetterCheck {
    pub contract: String,
    pub function: String,
    pub signature: String,
    pub params: Vec<String>,
    pub missing: Vec<String>,
    pub heuristic: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContractSummary {
    pub state_variables: usize,
    pub entry_points: usize,
    pub privileged: usize,
    pub anomalies: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Anomaly {
    pub contract: String,
    pub variable: String,
    pub kind: String,
    pub functions: Vec<String>,
    pub detail: String,
}

// ---------------------------------------------------------------------------
// Analysis
// ---------------------------------------------------------------------------

/// Build the attack-surface map for `path` (a project root or one `.sol` file).
pub fn analyze(path: &Path, contract_filter: Option<&str>) -> Result<SurfaceReport> {
    analyze_with_scope(path, contract_filter, None)
}

pub fn analyze_with_scope(
    path: &Path,
    contract_filter: Option<&str>,
    scope: Option<&crate::scope::Scope>,
) -> Result<SurfaceReport> {
    let workspace = Workspace::discover_with_scope(path, false, false, &[], &[], scope)?;
    let root = workspace.root.clone();
    let mut contracts = Vec::new();
    let mut warnings = workspace.warnings.clone();
    let mut files_analyzed = 0usize;

    for file in &workspace.report_files {
        if scope.is_some_and(|scope| !scope.contains(file)) {
            continue;
        }
        let context = match workspace.context_for(file) {
            Ok(context) => context,
            Err(error) => {
                warnings.push(format!("{}: {error:#}", display_path(&root, file)));
                continue;
            }
        };
        files_analyzed += 1;
        for contract in &context.contracts {
            if contract.kind != ContractKind::Contract {
                continue;
            }
            if let Some(filter) = contract_filter {
                if contract.name != filter {
                    continue;
                }
            }
            contracts.push(analyze_contract(
                &context,
                contract,
                &workspace.index,
                &root,
            ));
        }
    }

    contracts.sort_by(|left, right| {
        (left.file.as_str(), left.name.as_str()).cmp(&(right.file.as_str(), right.name.as_str()))
    });
    if contracts.is_empty() {
        match contract_filter {
            Some(filter) => {
                warnings.push(format!("no production contract named '{filter}' was found"))
            }
            None => warnings.push("no production contracts were found".to_owned()),
        }
    }

    let mut anomalies = Vec::new();
    let mut informational = Vec::new();
    for contract in &contracts {
        for variable in &contract.state_variables {
            for anomaly in &variable.anomalies {
                anomalies.push(Anomaly {
                    contract: contract.name.clone(),
                    variable: variable.name.clone(),
                    kind: anomaly.kind.clone(),
                    functions: anomaly.functions.clone(),
                    detail: anomaly.detail.clone(),
                });
            }
            for note in &variable.informational {
                informational.push(Anomaly {
                    contract: contract.name.clone(),
                    variable: variable.name.clone(),
                    kind: note.kind.clone(),
                    functions: note.functions.clone(),
                    detail: note.detail.clone(),
                });
            }
        }
    }

    Ok(SurfaceReport {
        schema_version: SCHEMA_VERSION.to_owned(),
        project: ProjectSurface {
            root: display_path(&root, &root),
            files_analyzed,
            contracts_analyzed: contracts.len(),
            excluded: ExcludedSurface {
                tests: true,
                scripts: true,
                libs: true,
                interfaces: true,
                abstract_without_concrete: true,
            },
        },
        contracts,
        anomalies,
        informational,
        warnings,
    })
}

fn analyze_contract(
    context: &AnalysisContext,
    contract: &ContractInfo,
    index: &WorkspaceIndex,
    root: &Path,
) -> ContractSurface {
    let auth_modifiers = auth_modifier_names(context, contract);
    let mut state_variables = Vec::new();
    for &variable_index in &contract.state_variables {
        let variable = &context.state_variables[variable_index];
        if !variable.is_mutable {
            continue;
        }
        let mut readers = Vec::new();
        let mut writers = Vec::new();
        for &function_index in &contract.functions {
            let function = &context.functions[function_index];
            if !is_surface_function(function) {
                continue;
            }
            if function.reads_state.contains(&variable.name) {
                readers.push(function_ref(context, root, index, &contract.name, function));
            }
            if function.transitive_writes.contains(&variable.name) {
                let direct = function.writes_state.contains(&variable.name);
                let via = if direct {
                    Vec::new()
                } else {
                    writing_callees(context, function, &variable.name)
                };
                writers.push(WriterRef {
                    contract: contract.name.clone(),
                    function: function.name.clone(),
                    signature: signature(function),
                    visibility: visibility_name(function.visibility).to_owned(),
                    modifiers: function.modifiers.clone(),
                    auth: function_auth(function, &auth_modifiers),
                    direct,
                    via,
                    file: function_file(context, root, index, function),
                    line: function_line(context, index, function),
                    inherited: function.inherited,
                });
            }
        }
        sort_function_refs(&mut readers);
        writers.sort_by(|left, right| {
            (left.function.as_str(), left.signature.as_str())
                .cmp(&(right.function.as_str(), right.signature.as_str()))
        });

        let mut anomalies = Vec::new();
        let mut informational = Vec::new();
        let has_privileged_writer = writers.iter().any(|writer| writer.auth);
        // Only direct exposed writes make a variable attacker-controlled.
        // Transitive writes through a shared internal fee/accounting helper
        // are not a missing access check on the variable itself.
        let unprotected = writers
            .iter()
            .filter(|writer| {
                !writer.auth
                    && !has_initializer_guard(writer)
                    && !is_token_operation(&writer.function)
                    && writer.direct
                    && matches!(writer.visibility.as_str(), "public" | "external")
            })
            .map(|writer| writer.function.clone())
            .collect::<Vec<_>>();
        if has_privileged_writer && !unprotected.is_empty() {
            let mut functions = unprotected;
            functions.sort();
            functions.dedup();
            let container =
                variable.type_name.contains("mapping") || variable.type_name.starts_with("struct");
            let detail = format!(
                "`{}` is also written by an auth-protected function, but {} has no access check",
                variable.name,
                functions.join(", ")
            );
            if container && functions.len() >= 2 {
                informational.push(VariableAnomaly {
                    kind: "mixed_access_core_state".to_owned(),
                    functions: functions.clone(),
                    detail: format!(
                        "mapping or struct `{}` has {} permissionless writers and separate auth writers; \
                         treat as core state, not a missing admin modifier",
                        variable.name,
                        functions.len()
                    ),
                });
            } else {
                anomalies.push(VariableAnomaly {
                    kind: "unprotected_writer".to_owned(),
                    functions: functions.clone(),
                    detail,
                });
            }
        }

        // Stage 22: do not raise static severity.  A variable whose exposed
        // writers mostly share a guard/accrual/sync helper, except for one or
        // two direct writers, is a coupled-state review lead.  It is emitted as
        // informational so Safe FPR is unchanged.
        let exposed_writers = writers
            .iter()
            .filter(|writer| matches!(writer.visibility.as_str(), "public" | "external"))
            .collect::<Vec<_>>();
        let guarded_writers = exposed_writers
            .iter()
            .filter(|writer| writer_uses_guard(writer))
            .map(|writer| writer.function.clone())
            .collect::<Vec<_>>();
        let unguarded_writers = exposed_writers
            .iter()
            .filter(|writer| !writer_uses_guard(writer))
            .map(|writer| writer.function.clone())
            .collect::<Vec<_>>();
        if exposed_writers.len() >= 3
            && guarded_writers.len() >= 2
            && !unguarded_writers.is_empty()
            && unguarded_writers.len() <= 2
            && guarded_writers.len() > unguarded_writers.len()
        {
            let mut guarded_writers = guarded_writers;
            let mut unguarded_writers = unguarded_writers;
            guarded_writers.sort();
            guarded_writers.dedup();
            unguarded_writers.sort();
            unguarded_writers.dedup();
            informational.push(VariableAnomaly {
                kind: "coupled_state_anomaly".to_owned(),
                functions: unguarded_writers.clone(),
                detail: format!(
                    "`{}` is written by {} guarded/accrual/sync writers ({}) but also by {} direct exposed writer(s) ({}); treat as a coupled-state chain lead, not a static severity bump",
                    variable.name,
                    guarded_writers.len(),
                    guarded_writers.join(", "),
                    unguarded_writers.len(),
                    unguarded_writers.join(", ")
                ),
            });
        }

        state_variables.push(StateVariableSurface {
            name: variable.name.clone(),
            type_name: variable.type_name.clone(),
            visibility: variable_visibility_name(variable.visibility).to_owned(),
            is_constant: variable.is_constant,
            is_immutable: variable.is_immutable,
            readers,
            writers,
            anomalies,
            informational,
        });
    }

    let mut access = AccessControlSurface {
        privileged: Vec::new(),
        guards: Vec::new(),
        inline_auth: Vec::new(),
        setters_missing_sanity_checks: Vec::new(),
    };
    let mut roles: BTreeMap<String, Vec<FunctionRef>> = BTreeMap::new();
    let mut guards: BTreeMap<String, Vec<FunctionRef>> = BTreeMap::new();
    for &function_index in &contract.functions {
        let function = &context.functions[function_index];
        if !is_surface_function(function) {
            continue;
        }
        for modifier in &function.modifiers {
            if is_guard_modifier_name(modifier) {
                guards
                    .entry(modifier.clone())
                    .or_default()
                    .push(function_ref(context, root, index, &contract.name, function));
            }
        }
        let function_roles = function
            .modifiers
            .iter()
            .filter(|modifier| {
                auth_modifiers.contains(*modifier) || is_auth_modifier_name(modifier)
            })
            .cloned()
            .collect::<Vec<_>>();
        if function_roles.is_empty() {
            if function_auth(function, &auth_modifiers) {
                access.inline_auth.push(function_ref(
                    context,
                    root,
                    index,
                    &contract.name,
                    function,
                ));
            }
        } else {
            for modifier in function_roles {
                roles.entry(modifier).or_default().push(function_ref(
                    context,
                    root,
                    index,
                    &contract.name,
                    function,
                ));
            }
        }
        if function.is_exposed()
            && (!function.writes_state.is_empty() || !function.transitive_writes.is_empty())
        {
            if let Some(check) = setter_check(
                context,
                &contract.name,
                function,
                function_auth(function, &auth_modifiers),
            ) {
                access.setters_missing_sanity_checks.push(check);
            }
        }
    }
    for (role, mut functions) in roles {
        sort_function_refs(&mut functions);
        access.privileged.push(RoleGroup {
            role: role.clone(),
            modifier: Some(role),
            functions,
        });
    }
    for (role, mut functions) in guards {
        sort_function_refs(&mut functions);
        access.guards.push(RoleGroup {
            role: role.clone(),
            modifier: Some(role),
            functions,
        });
    }
    sort_function_refs(&mut access.inline_auth);
    access.setters_missing_sanity_checks.sort_by(|left, right| {
        (left.function.as_str(), left.signature.as_str())
            .cmp(&(right.function.as_str(), right.signature.as_str()))
    });

    let mut entry_points = Vec::new();
    for &function_index in &contract.functions {
        let function = &context.functions[function_index];
        if !is_surface_function(function) || !function.is_exposed() {
            continue;
        }
        let reasons = entry_reasons(function);
        if reasons.is_empty() {
            continue;
        }
        entry_points.push(EntryPointSurface {
            contract: contract.name.clone(),
            function: function.name.clone(),
            signature: signature(function),
            visibility: visibility_name(function.visibility).to_owned(),
            mutability: mutability_name(function.mutability).to_owned(),
            modifiers: function.modifiers.clone(),
            payable: is_payable(function),
            reasons,
            external_calls: function
                .external_calls
                .iter()
                .map(|call| ExternalCallSurface {
                    method: call.method.clone(),
                    kind: external_kind_name(call.kind).to_owned(),
                    target: call.target.clone(),
                    target_is_parameter: call.target_is_parameter,
                    target_is_mutable_state: call.target_is_mutable_state,
                    transfers_eth: call.transfers_eth,
                    read_only: call.is_read_only_call,
                })
                .collect(),
            writes: function.transitive_writes.iter().cloned().collect(),
            reads: function.reads_state.iter().cloned().collect(),
            taint: taint_surface(&function.taint_summary),
            file: function_file(context, root, index, function),
            line: function_line(context, index, function),
        });
    }
    entry_points.sort_by(|left, right| {
        (left.function.as_str(), left.signature.as_str())
            .cmp(&(right.function.as_str(), right.signature.as_str()))
    });

    let anomalies = state_variables
        .iter()
        .map(|variable| variable.anomalies.len())
        .sum();
    let privileged = access
        .privileged
        .iter()
        .map(|group| group.functions.len())
        .sum();

    ContractSurface {
        name: contract.name.clone(),
        file: display_path(root, &context.path),
        line: loc_line(context, contract.loc).unwrap_or(1),
        kind: "contract".to_owned(),
        bases: contract.bases.clone(),
        summary: ContractSummary {
            state_variables: state_variables.len(),
            entry_points: entry_points.len(),
            privileged,
            anomalies,
        },
        state_variables,
        entry_points,
        access_control: access,
    }
}

fn writer_uses_guard(writer: &WriterRef) -> bool {
    writer.auth
        || writer
            .modifiers
            .iter()
            .any(|modifier| is_guard_modifier_name(modifier) || is_auth_modifier_name(modifier))
        || writer.via.iter().any(|helper| is_sync_helper(helper))
}

fn is_sync_helper(name: &str) -> bool {
    let normalized = normalized_modifier(name);
    HELPER_TOKENS.iter().any(|token| normalized.contains(token))
}

fn has_initializer_guard(writer: &WriterRef) -> bool {
    writer
        .modifiers
        .iter()
        .any(|modifier| modifier.to_ascii_lowercase().contains("initializ"))
}

fn is_token_operation(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "transfer" | "transferfrom" | "approve" | "mint" | "burn"
    )
}

fn normalized_modifier(name: &str) -> String {
    name.to_ascii_lowercase().replace(['_', '-'], "")
}

fn is_guard_modifier_name(name: &str) -> bool {
    let normalized = normalized_modifier(name);
    matches!(
        normalized.as_str(),
        "onlywhenunlocked"
            | "nonreentrant"
            | "whennotpaused"
            | "whenpaused"
            | "nodelegatecall"
            | "lock"
            | "unlocked"
            | "reentrancyguard"
            | "notentered"
            | "entered"
            | "initializer"
            | "reinitializer"
            | "onlyinitializing"
            | "onlyproxy"
    ) || normalized.contains("reentrancy")
}

fn is_auth_modifier_name(name: &str) -> bool {
    let normalized = normalized_modifier(name);
    if is_guard_modifier_name(name)
        || normalized.contains("initializ")
        || normalized.contains("nonreentrant")
    {
        return false;
    }
    normalized == "auth"
        || normalized.starts_with("requiresauth")
        || normalized.starts_with("onlyowner")
        || normalized.starts_with("onlyrole")
        || normalized.starts_with("onlyadmin")
        || normalized.starts_with("onlygovern")
        || normalized.starts_with("onlycontroller")
        || normalized.starts_with("onlyauthoriz")
        || normalized.starts_with("onlyauthoris")
        || normalized.starts_with("onlyminter")
        || normalized.starts_with("onlymanager")
        || normalized.starts_with("onlyguardian")
        || normalized.starts_with("onlyoperator")
        || normalized.starts_with("onlydao")
        || normalized.starts_with("onlycouncil")
        || normalized.starts_with("onlyexecutor")
}

fn auth_modifier_names(context: &AnalysisContext, contract: &ContractInfo) -> HashSet<String> {
    let mut names = HashSet::new();
    for &function_index in &contract.functions {
        let function = &context.functions[function_index];
        if matches!(function.kind, solang_parser::pt::FunctionTy::Modifier)
            && (is_auth_modifier_name(&function.name)
                || (function.has_auth_check && !function.auth_check_locs.is_empty()))
        {
            names.insert(function.name.clone());
        }
        for modifier in &function.modifiers {
            if is_auth_modifier_name(modifier) {
                names.insert(modifier.clone());
            }
        }
    }
    names
}

fn function_auth(function: &FunctionInfo, auth_modifiers: &HashSet<String>) -> bool {
    function
        .modifiers
        .iter()
        .any(|modifier| auth_modifiers.contains(modifier) || is_auth_modifier_name(modifier))
        || (function.has_auth_check && !function.auth_check_locs.is_empty())
}

fn is_surface_function(function: &FunctionInfo) -> bool {
    !matches!(
        function.kind,
        solang_parser::pt::FunctionTy::Constructor | solang_parser::pt::FunctionTy::Modifier
    )
}

fn is_payable(function: &FunctionInfo) -> bool {
    matches!(function.mutability, StateMutability::Payable)
        || function.uses_msg_value
        || function.transitive_msg_value
}

fn entry_reasons(function: &FunctionInfo) -> Vec<String> {
    let mut reasons = Vec::new();
    if is_payable(function) {
        reasons.push("payable".to_owned());
    }
    if !function.external_calls.is_empty() {
        reasons.push("external_call".to_owned());
    }
    if function.external_calls.iter().any(is_token_call) {
        reasons.push("token_transfer".to_owned());
    }
    if has_state_mutation(function) {
        reasons.push("state_writer".to_owned());
    }
    let taint = &function.taint_summary;
    if function
        .external_calls
        .iter()
        .any(|call| call.target_is_parameter)
        || !taint.param_to_arbitrary_call.is_empty()
        || !taint.param_to_transfer_from.is_empty()
    {
        reasons.push("user_controlled_target".to_owned());
    }
    let dangerous_sink = function.external_calls.iter().any(|call| {
        call.kind == crate::sema::ExternalCallKind::DelegateCall
            || call.target_is_parameter
            || call.target_is_caller
    }) || !taint.param_to_transfer_from.is_empty();
    if dangerous_sink {
        reasons.push("tainted_sink".to_owned());
    }
    if function
        .params
        .iter()
        .any(|parameter| parameter.type_name.contains("function"))
    {
        reasons.push("callback_parameter".to_owned());
    }
    reasons
}

fn has_state_mutation(function: &FunctionInfo) -> bool {
    !function.is_view_or_pure()
        && (!function.transitive_writes.is_empty()
            || !function.writes_state.is_empty()
            || !function.yul_sstore_locs.is_empty()
            || !function.yul_tstore_locs.is_empty())
}

fn is_token_call(call: &crate::sema::ExternalCallInfo) -> bool {
    if matches!(
        call.kind,
        crate::sema::ExternalCallKind::Transfer | crate::sema::ExternalCallKind::Send
    ) {
        return true;
    }
    let method = call.method.to_ascii_lowercase();
    ["transfer", "mint", "burn", "approve"]
        .iter()
        .any(|needle| method.contains(needle))
}

fn writing_callees(
    context: &AnalysisContext,
    function: &FunctionInfo,
    variable: &str,
) -> Vec<String> {
    let mut names = Vec::new();
    for call in &function.internal_calls {
        let Some(target) = call.target else {
            continue;
        };
        let Some(callee) = context.functions.get(target) else {
            continue;
        };
        if callee.transitive_writes.contains(variable) && !names.contains(&callee.name) {
            names.push(callee.name.clone());
        }
    }
    names.sort();
    names
}

fn setter_check(
    context: &AnalysisContext,
    contract: &str,
    function: &FunctionInfo,
    auth: bool,
) -> Option<SetterCheck> {
    // Inherited bodies live in another source file; do not guess from the
    // current file's text.
    if function.inherited {
        return None;
    }
    let normalized = function.name.to_ascii_lowercase();
    const OPERATIONS: &[&str] = &[
        "mint",
        "burn",
        "swap",
        "donate",
        "deposit",
        "withdraw",
        "transfer",
        "transferfrom",
        "approve",
        "settle",
        "take",
        "sync",
        "unlock",
        "modifyliquidity",
        "repay",
        "borrow",
        "liquidate",
    ];
    if OPERATIONS.contains(&normalized.as_str()) {
        return None;
    }
    let config_name = ["set", "update", "change", "configure", "initialize", "init"]
        .iter()
        .any(|prefix| normalized.starts_with(prefix));
    if !config_name && !auth {
        return None;
    }
    let params = function
        .params
        .iter()
        .filter_map(|parameter| {
            let name = parameter.name.clone()?;
            let type_name = clean_type(&parameter.type_name);
            Some((name, type_name))
        })
        .collect::<Vec<_>>();
    if params.is_empty() {
        return None;
    }
    // Upgradeable-style initializers take a domain key (PoolKey, struct,
    // bytes) and are not simple admin config setters.
    if normalized.starts_with("initialize")
        && params.iter().any(|(_, type_name)| {
            type_name.contains("Key")
                || type_name.contains("Params")
                || type_name.contains("struct")
                || type_name.contains("bytes")
        })
    {
        return None;
    }
    let (start, end) = source::loc_span(function.loc)?;
    let body = context.source.get(start..end)?;
    let mut missing = Vec::new();
    let mut affected = Vec::new();
    for (name, type_name) in &params {
        if param_validated_in_callee(context, function, name) {
            continue;
        }
        if type_name.contains("address") {
            if !body.contains("address(0)") && !body.contains("address(0x0)") {
                missing.push("zero_check".to_owned());
                affected.push(name.clone());
            }
        } else if is_numeric_type(type_name) && !param_has_bound(body, name) {
            missing.push("bounds_check".to_owned());
            affected.push(name.clone());
        }
    }
    missing.sort();
    missing.dedup();
    if missing.is_empty() {
        return None;
    }
    affected.sort();
    affected.dedup();
    Some(SetterCheck {
        contract: contract.to_owned(),
        function: function.name.clone(),
        signature: signature(function),
        params: affected,
        missing,
        heuristic: true,
    })
}

fn param_validated_in_callee(
    context: &AnalysisContext,
    function: &FunctionInfo,
    param: &str,
) -> bool {
    let Some((start, end)) = source::loc_span(function.loc) else {
        return false;
    };
    let Some(body) = context.source.get(start..end) else {
        return false;
    };
    for candidate in &context.functions {
        if candidate.inherited
            || candidate.name == function.name
            || !body.contains(&format!("{}(", candidate.name))
        {
            continue;
        }
        let Some((candidate_start, candidate_end)) = source::loc_span(candidate.loc) else {
            continue;
        };
        let Some(text) = context.source.get(candidate_start..candidate_end) else {
            continue;
        };
        if text.contains(param)
            && (text.contains("require(")
                || text.contains("revert")
                || text.contains("validate(")
                || param_has_bound(text, param))
        {
            return true;
        }
    }
    false
}

fn is_numeric_type(type_name: &str) -> bool {
    type_name.starts_with("uint") || type_name.starts_with("int") || type_name.starts_with("bytes")
}

/// Byte-window bound check. The function is explicitly heuristic: it only
/// looks for a comparison operator near a parameter name.
fn param_has_bound(text: &str, name: &str) -> bool {
    if text.contains(&format!("{name}.validate("))
        || text.contains(&format!("{name}.check("))
        || text.contains(&format!("{name}.require("))
    {
        return true;
    }
    let haystack = text.as_bytes();
    let needle = name.as_bytes();
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let mut offset = 0usize;
    while offset + needle.len() <= haystack.len() {
        if &haystack[offset..offset + needle.len()] == needle {
            let start = offset.saturating_sub(60);
            let end = (offset + needle.len() + 60).min(haystack.len());
            let window = &haystack[start..end];
            if window.contains(&b'<')
                || window.contains(&b'>')
                || window.windows(2).any(|pair| pair == b"!=" || pair == b"==")
            {
                return true;
            }
        }
        offset += 1;
    }
    false
}

fn taint_surface(summary: &FuncTaintSummary) -> TaintSurface {
    TaintSurface {
        params_to_return: summary.param_to_return.iter().copied().collect(),
        params_to_sink: summary.param_to_sink.iter().copied().collect(),
        params_to_transfer_from: summary.param_to_transfer_from.iter().copied().collect(),
        params_to_arbitrary_call: summary.param_to_arbitrary_call.iter().copied().collect(),
        return_mask: taint_mask_names(summary.return_mask),
        sink_mask: taint_mask_names(summary.sink_mask),
        transfer_from_mask: taint_mask_names(summary.transfer_from_mask),
        arbitrary_call_mask: taint_mask_names(summary.arbitrary_call_mask),
    }
}

fn taint_mask_names(mask: u8) -> Vec<&'static str> {
    let mut names = Vec::new();
    if mask & TAINT_CALLDATA != 0 {
        names.push("calldata");
    }
    if mask & TAINT_SENDER != 0 {
        names.push("sender");
    }
    if mask & TAINT_VALUE != 0 {
        names.push("value");
    }
    if mask & TAINT_UNTRUSTED_RET != 0 {
        names.push("untrusted_return");
    }
    names
}

fn function_ref(
    context: &AnalysisContext,
    root: &Path,
    index: &WorkspaceIndex,
    contract: &str,
    function: &FunctionInfo,
) -> FunctionRef {
    FunctionRef {
        contract: contract.to_owned(),
        function: function.name.clone(),
        signature: signature(function),
        visibility: visibility_name(function.visibility).to_owned(),
        modifiers: function.modifiers.clone(),
        file: function_file(context, root, index, function),
        line: function_line(context, index, function),
        inherited: function.inherited,
    }
}

fn sort_function_refs(functions: &mut Vec<FunctionRef>) {
    functions.sort_by(|left, right| {
        (left.function.as_str(), left.signature.as_str())
            .cmp(&(right.function.as_str(), right.signature.as_str()))
    });
    functions.dedup_by(|left, right| {
        left.function == right.function && left.signature == right.signature
    });
}

fn function_file(
    context: &AnalysisContext,
    root: &Path,
    index: &WorkspaceIndex,
    function: &FunctionInfo,
) -> String {
    if !function.inherited {
        return display_path(root, &context.path);
    }
    indexed_function(index, function)
        .map(|indexed| display_path(root, &indexed.file))
        .unwrap_or_else(|| display_path(root, &context.path))
}

fn function_line(
    context: &AnalysisContext,
    index: &WorkspaceIndex,
    function: &FunctionInfo,
) -> usize {
    if !function.inherited {
        return loc_line(context, function.loc).unwrap_or(0);
    }
    indexed_function(index, function)
        .map(|indexed| indexed.line)
        .unwrap_or(0)
}

fn indexed_function<'a>(
    index: &'a WorkspaceIndex,
    function: &FunctionInfo,
) -> Option<&'a crate::sema::IndexedFunction> {
    index.indexed_functions.iter().find(|indexed| {
        indexed.display_name == function.display_name
            && indexed.param_count == function.params.len()
    })
}

fn signature(function: &FunctionInfo) -> String {
    let params = function
        .params
        .iter()
        .map(|parameter| clean_type(&parameter.type_name))
        .collect::<Vec<_>>()
        .join(",");
    format!("{}({params})", function.name)
}

fn clean_type(value: &str) -> String {
    value
        .split_whitespace()
        .filter(|part| {
            !matches!(
                part.to_ascii_lowercase().as_str(),
                "memory" | "calldata" | "storage" | "payable"
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn visibility_name(visibility: FunctionVisibility) -> &'static str {
    match visibility {
        FunctionVisibility::Public => "public",
        FunctionVisibility::External => "external",
        FunctionVisibility::Internal => "internal",
        FunctionVisibility::Private => "private",
    }
}

fn variable_visibility_name(visibility: VariableVisibility) -> &'static str {
    match visibility {
        VariableVisibility::Public => "public",
        VariableVisibility::Internal => "internal",
        VariableVisibility::Private => "private",
    }
}

fn mutability_name(mutability: StateMutability) -> &'static str {
    match mutability {
        StateMutability::Pure => "pure",
        StateMutability::View => "view",
        StateMutability::Payable => "payable",
        StateMutability::NonPayable => "nonpayable",
    }
}

fn external_kind_name(kind: crate::sema::ExternalCallKind) -> &'static str {
    match kind {
        crate::sema::ExternalCallKind::LowLevel => "call",
        crate::sema::ExternalCallKind::DelegateCall => "delegatecall",
        crate::sema::ExternalCallKind::StaticCall => "staticcall",
        crate::sema::ExternalCallKind::Send => "send",
        crate::sema::ExternalCallKind::Transfer => "transfer",
        crate::sema::ExternalCallKind::ContractCall => "contract_call",
    }
}

fn display_path(root: &Path, file: &Path) -> String {
    let relative = file
        .strip_prefix(root)
        .unwrap_or(file)
        .to_string_lossy()
        .replace('\\', "/");
    if relative.is_empty() {
        ".".to_owned()
    } else {
        relative
    }
}

fn loc_line(context: &AnalysisContext, loc: solang_parser::pt::Loc) -> Option<usize> {
    source::loc_span(loc).map(|(start, _)| source::line_column(&context.source, start).0)
}

// ---------------------------------------------------------------------------
// Markdown
// ---------------------------------------------------------------------------

pub fn render_markdown(report: &SurfaceReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# SolGuard attack surface");
    let _ = writeln!(out);
    let _ = writeln!(out, "- project: `{}`", report.project.root);
    let _ = writeln!(out, "- files: {}", report.project.files_analyzed);
    let _ = writeln!(out, "- contracts: {}", report.project.contracts_analyzed);
    if !report.warnings.is_empty() {
        let _ = writeln!(out, "- warnings: {}", report.warnings.join("; "));
    }
    let _ = writeln!(out);

    for contract in &report.contracts {
        let _ = writeln!(
            out,
            "## {} — `{}:{}`",
            contract.name, contract.file, contract.line
        );
        let _ = writeln!(out);
        if !contract.bases.is_empty() {
            let _ = writeln!(out, "bases: `{}`", contract.bases.join("`, `"));
            let _ = writeln!(out);
        }

        let _ = writeln!(out, "### State mutation matrix");
        let _ = writeln!(out);
        let _ = writeln!(out, "| variable | type | readers | writers | anomalies |");
        let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
        for variable in &contract.state_variables {
            let readers = variable
                .readers
                .iter()
                .map(|reader| reader.function.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let writers = variable
                .writers
                .iter()
                .map(|writer| {
                    let mut label = writer.function.clone();
                    if !writer.modifiers.is_empty() {
                        let _ = write!(label, " [{}]", writer.modifiers.join(", "));
                    }
                    if !writer.direct && !writer.via.is_empty() {
                        let _ = write!(label, " via {}", writer.via.join("+"));
                    }
                    if writer.auth {
                        let _ = write!(label, " (auth)");
                    }
                    label
                })
                .collect::<Vec<_>>()
                .join(", ");
            let anomalies = variable
                .anomalies
                .iter()
                .map(|anomaly| anomaly.kind.clone())
                .collect::<Vec<_>>()
                .join(", ");
            let informational = variable
                .informational
                .iter()
                .map(|note| format!("{} (info)", note.kind))
                .collect::<Vec<_>>()
                .join(", ");
            let flags = if anomalies.is_empty() {
                informational
            } else {
                anomalies
            };
            let _ = writeln!(
                out,
                "| `{}` | `{}` | {} | {} | {} |",
                variable.name,
                variable.type_name,
                cell(&readers),
                cell(&writers),
                cell(&flags)
            );
        }
        let _ = writeln!(out);

        let _ = writeln!(out, "### Entry points");
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "| function | payable | modifiers | writes | external calls | reasons |"
        );
        let _ = writeln!(out, "| --- | --- | --- | --- | --- | --- |");
        for entry in &contract.entry_points {
            let calls = entry
                .external_calls
                .iter()
                .map(|call| {
                    let mut label = format!("{}:{}", call.kind, call.method);
                    if call.target_is_parameter {
                        let _ = write!(label, " [param]");
                    }
                    if call.transfers_eth {
                        let _ = write!(label, " [eth]");
                    }
                    label
                })
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} | {} | {} |",
                entry.signature,
                if entry.payable { "yes" } else { "no" },
                cell(&entry.modifiers.join(", ")),
                cell(&entry.writes.join(", ")),
                cell(&calls),
                cell(&entry.reasons.join(", "))
            );
        }
        let _ = writeln!(out);

        let _ = writeln!(out, "### Access control");
        let _ = writeln!(out);
        if contract.access_control.privileged.is_empty()
            && contract.access_control.guards.is_empty()
            && contract.access_control.inline_auth.is_empty()
        {
            let _ = writeln!(out, "No privileged functions were detected.");
        }
        for role in &contract.access_control.privileged {
            let functions = role
                .functions
                .iter()
                .map(|function| function.signature.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(out, "- `{}`: {}", role.role, functions);
        }
        if !contract.access_control.guards.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "Guards / state locks:");
            for role in &contract.access_control.guards {
                let functions = role
                    .functions
                    .iter()
                    .map(|function| function.signature.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(out, "- `{}`: {}", role.role, functions);
            }
        }
        if !contract.access_control.inline_auth.is_empty() {
            let functions = contract
                .access_control
                .inline_auth
                .iter()
                .map(|function| function.signature.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(out, "- inline `msg.sender` checks: {functions}");
        }
        if !contract
            .access_control
            .setters_missing_sanity_checks
            .is_empty()
        {
            let _ = writeln!(out);
            let _ = writeln!(out, "Setters without visible sanity checks (heuristic):");
            let _ = writeln!(out);
            for check in &contract.access_control.setters_missing_sanity_checks {
                let _ = writeln!(
                    out,
                    "- `{}` — {} on `{}`",
                    check.signature,
                    check.missing.join(", "),
                    check.params.join(", ")
                );
            }
        }
        let _ = writeln!(out);

        if contract.summary.anomalies != 0 {
            let _ = writeln!(out, "### Anomalies");
            let _ = writeln!(out);
            for variable in &contract.state_variables {
                for anomaly in &variable.anomalies {
                    let _ = writeln!(
                        out,
                        "- `{}` `{}`: {}",
                        variable.name, anomaly.kind, anomaly.detail
                    );
                }
            }
            let _ = writeln!(out);
        }
        if contract
            .state_variables
            .iter()
            .any(|variable| !variable.informational.is_empty())
        {
            let _ = writeln!(out, "### Informational");
            let _ = writeln!(out);
            for variable in &contract.state_variables {
                for note in &variable.informational {
                    let _ = writeln!(
                        out,
                        "- `{}` `{}`: {}",
                        variable.name, note.kind, note.detail
                    );
                }
            }
            let _ = writeln!(out);
        }
    }

    out
}

fn cell(value: &str) -> String {
    if value.is_empty() {
        "—".to_owned()
    } else {
        value.replace('|', "\\|").replace('\n', " ")
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/surface")
    }

    #[test]
    fn detects_unprotected_writer_and_internal_via_chain() {
        let report = analyze(&fixture(), Some("Vault")).expect("surface");
        assert_eq!(report.contracts.len(), 1);
        let contract = &report.contracts[0];
        let owner = contract
            .state_variables
            .iter()
            .find(|variable| variable.name == "owner")
            .expect("owner variable");
        assert!(owner
            .anomalies
            .iter()
            .any(|anomaly| anomaly.kind == "unprotected_writer"));

        let set_owner = owner
            .writers
            .iter()
            .find(|writer| writer.function == "setOwner")
            .expect("setOwner writer");
        assert!(set_owner.auth);
        assert!(!set_owner.direct);
        assert_eq!(set_owner.via, vec!["_setOwner".to_owned()]);
    }

    #[test]
    fn maps_entry_points_and_access_control() {
        let report = analyze(&fixture(), Some("Vault")).expect("surface");
        let contract = &report.contracts[0];
        let deposit = contract
            .entry_points
            .iter()
            .find(|entry| entry.function == "deposit")
            .expect("deposit entry");
        assert!(deposit.payable);
        assert!(deposit.reasons.contains(&"token_transfer".to_owned()));
        assert!(deposit.reasons.contains(&"external_call".to_owned()));
        assert!(deposit.reasons.contains(&"state_writer".to_owned()));
        assert!(
            !deposit.reasons.contains(&"tainted_sink".to_owned()),
            "a token transfer to a trusted state target is not a tainted sink"
        );

        let withdraw = contract
            .entry_points
            .iter()
            .find(|entry| entry.function == "withdraw")
            .expect("withdraw entry");
        assert!(withdraw
            .reasons
            .contains(&"user_controlled_target".to_owned()));
        assert!(withdraw.reasons.contains(&"tainted_sink".to_owned()));

        let owner_role = contract
            .access_control
            .privileged
            .iter()
            .find(|group| group.role == "onlyOwner")
            .expect("onlyOwner role");
        assert!(owner_role
            .functions
            .iter()
            .any(|function| function.function == "setFee"));

        assert!(
            !contract
                .access_control
                .privileged
                .iter()
                .any(|group| group.role == "onlyWhenUnlocked"),
            "reentrancy guard must not be treated as an auth role"
        );
        let guard = contract
            .access_control
            .guards
            .iter()
            .find(|group| group.role == "onlyWhenUnlocked")
            .expect("onlyWhenUnlocked guard");
        assert!(guard
            .functions
            .iter()
            .any(|function| function.function == "deposit"));
        assert!(contract
            .access_control
            .setters_missing_sanity_checks
            .iter()
            .all(|check| check.function != "mint"));
        assert!(contract
            .access_control
            .setters_missing_sanity_checks
            .iter()
            .all(|check| check.function != "initializeDomain"));

        let set_fee = contract
            .access_control
            .setters_missing_sanity_checks
            .iter()
            .find(|check| check.function == "setFee")
            .expect("setFee sanity check");
        assert!(set_fee.missing.contains(&"bounds_check".to_owned()));
        assert!(set_fee.heuristic);

        let synced_fee = contract
            .state_variables
            .iter()
            .find(|variable| variable.name == "syncedFee")
            .expect("syncedFee variable");
        assert!(
            synced_fee.anomalies.is_empty(),
            "transitive writes through _syncFee must not be an unprotected_writer"
        );

        let guarded = contract
            .state_variables
            .iter()
            .find(|variable| variable.name == "guardedValue")
            .expect("guardedValue variable");
        assert!(
            guarded.anomalies.is_empty(),
            "an initializer-guarded writer must not be an unprotected_writer"
        );
    }

    #[test]
    fn excludes_interfaces_and_abstract_bases_from_top_level() {
        let report = analyze(&fixture(), None).expect("surface");
        assert!(report
            .contracts
            .iter()
            .all(|contract| contract.name != "Base"));
        assert!(report
            .contracts
            .iter()
            .all(|contract| contract.name != "IToken"));
        assert!(report
            .contracts
            .iter()
            .any(|contract| contract.name == "Vault"));
    }

    #[test]
    fn detects_storage_pointer_and_library_writes() {
        let report = analyze(&fixture(), Some("Vault")).expect("surface");
        let contract = &report.contracts[0];
        let pools = contract
            .state_variables
            .iter()
            .find(|variable| variable.name == "pools")
            .expect("pools variable");
        let writers = pools
            .writers
            .iter()
            .map(|writer| writer.function.as_str())
            .collect::<Vec<_>>();
        assert!(writers.contains(&"writePool"), "writers: {writers:?}");
        assert!(writers.contains(&"writePoolAlias"), "writers: {writers:?}");
        assert!(writers.contains(&"writePoolHelper"), "writers: {writers:?}");
        assert!(
            pools.anomalies.is_empty(),
            "core mapping with many permissionless writers must not be a strict anomaly"
        );
        assert!(pools
            .informational
            .iter()
            .any(|note| note.kind == "mixed_access_core_state"));
        assert!(report
            .informational
            .iter()
            .any(|note| note.variable == "pools" && note.kind == "mixed_access_core_state"));
    }

    #[test]
    fn detects_coupled_state_asymmetry_as_informational_only() {
        let report = analyze(&fixture(), Some("Coupled")).expect("surface");
        let contract = &report.contracts[0];
        let total = contract
            .state_variables
            .iter()
            .find(|variable| variable.name == "total")
            .expect("total variable");
        assert!(
            total
                .informational
                .iter()
                .any(|note| note.kind == "coupled_state_anomaly"),
            "coupled-state note missing: {:?}",
            total.informational
        );
        assert!(
            total.anomalies.is_empty(),
            "coupled-state lead must not raise static severity"
        );
        assert!(report
            .informational
            .iter()
            .any(|note| note.kind == "coupled_state_anomaly"));
    }

    #[test]
    fn markdown_contains_matrices() {
        let report = analyze(&fixture(), Some("Vault")).expect("surface");
        let markdown = render_markdown(&report);
        assert!(markdown.contains("State mutation matrix"));
        assert!(markdown.contains("Entry points"));
        assert!(markdown.contains("Access control"));
        assert!(markdown.contains("onlyOwner"));
    }

    #[test]
    fn scope_is_applied_before_parsing_and_broken_files_are_skipped() {
        use std::fs;
        let dir =
            std::env::temp_dir().join(format!("solguard-surface-scope-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).expect("src");
        fs::write(
            dir.join("foundry.toml"),
            "[profile.default]\nsrc = \"src\"\ntest = \"test\"\n",
        )
        .expect("foundry.toml");
        fs::write(
            dir.join("src/InScope.sol"),
            "pragma solidity ^0.8.20; contract InScope { uint256 public x; function set(uint256 v) external { x = v; } }",
        )
        .expect("in-scope");
        fs::write(
            dir.join("src/OutOfScopeBroken.sol"),
            "pragma solidity ^0.8.20; contract Broken { function ( }",
        )
        .expect("broken");
        fs::write(dir.join("scope.txt"), "src/InScope.sol\n").expect("scope");

        let scope =
            crate::scope::Scope::from_file(&dir.join("scope.txt"), &dir).expect("parse scope");
        let scoped =
            analyze_with_scope(&dir, Some("InScope"), Some(&scope)).expect("scoped surface");
        assert_eq!(scoped.contracts.len(), 1);
        assert!(
            scoped
                .warnings
                .iter()
                .all(|warning| !warning.contains("OutOfScopeBroken.sol")),
            "out-of-scope broken file must never reach the parser: {:?}",
            scoped.warnings
        );

        let unscoped = analyze(&dir, Some("InScope")).expect("unscoped surface");
        assert_eq!(unscoped.contracts.len(), 1);
        assert!(
            unscoped
                .warnings
                .iter()
                .any(|warning| warning.contains("OutOfScopeBroken.sol")),
            "broken file should be logged and skipped: {:?}",
            unscoped.warnings
        );
        let _ = fs::remove_dir_all(dir);
    }
}
