//! Stateful Foundry invariant harness generator.
//!
//! The output is intentionally a compilable starting point: bounded inputs,
//! role-aware `vm.prank(owner)` calls, ghost accounting, state-token discovery
//! and solvency invariants with protocol-specific TODOs.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use solang_parser::pt::{FunctionTy, SourceUnitPart};

use crate::sema::{
    AnalysisContext, ContractInfo, ContractKind, FunctionInfo, StateMutability, VariableVisibility,
};
use crate::workspace::Workspace;

#[derive(Debug, Clone)]
pub struct FuzzHarness {
    pub contract: String,
    pub out_dir: PathBuf,
    pub handler_path: PathBuf,
    pub invariant_path: PathBuf,
    pub handler_source: String,
    pub invariant_source: String,
    pub state_tokens: Vec<String>,
    pub functions: Vec<String>,
    pub skipped_functions: Vec<String>,
}

/// Generates `Handler.t.sol` and `Invariant.t.sol` for a contract or file.
///
/// `target` may be a `.sol` file, a project directory, or a contract name.
/// Relative output paths are resolved against the detected project root.
pub fn generate(target: &str, contract: Option<&str>, out: &Path) -> Result<FuzzHarness> {
    let target_path = PathBuf::from(target);
    let workspace = if target_path.exists() {
        Workspace::discover(&target_path, false, false)?
    } else {
        Workspace::discover(
            &std::env::current_dir().context("cannot determine current directory")?,
            false,
            false,
        )?
    };
    let (file, contract_name) = select_contract(&workspace, &target_path, contract)?;
    let context = workspace.context_for(&file)?;
    let contract_index = context
        .contracts
        .iter()
        .position(|candidate| {
            candidate.kind == ContractKind::Contract && candidate.name == contract_name
        })
        .with_context(|| {
            format!(
                "contract '{contract_name}' not found in '{}'",
                file.display()
            )
        })?;
    let contract_info = &context.contracts[contract_index];
    let out_dir = if out.is_absolute() {
        out.to_path_buf()
    } else {
        workspace.root.join(out)
    };
    fs::create_dir_all(&out_dir)
        .with_context(|| format!("cannot create '{}'", out_dir.display()))?;

    let handler_name = format!("{}Handler", safe_ident(&contract_name));
    let invariant_name = format!("{}Invariant", safe_ident(&contract_name));
    let handler_path = out_dir.join("Handler.t.sol");
    let invariant_path = out_dir.join("Invariant.t.sol");
    if handler_path == file || invariant_path == file {
        bail!(
            "refusing to overwrite the target source '{}'; choose another --out",
            file.display()
        );
    }
    let target_import = relative_path(&out_dir, &file);
    let deploy_path = file
        .strip_prefix(&workspace.root)
        .unwrap_or(&file)
        .to_string_lossy()
        .replace('\\', "/");

    let contract_types = contract_type_names(&context);
    let imports = import_paths(&context, &out_dir, &file, &target_import);
    let state_tokens = state_tokens(&context, contract_info, &contract_types);
    let (functions, skipped_functions) = function_specs(&context, contract_info, &contract_types);
    let constructor = constructor(contract_info, &context);
    let owner_getter = owner_getter(contract_info, &context);
    let totals = totals(&context, contract_info);

    let handler_source = render_handler(
        &contract_name,
        &handler_name,
        &target_import,
        &deploy_path,
        &imports,
        &state_tokens,
        &functions,
        &skipped_functions,
        constructor.as_ref(),
        owner_getter.as_deref(),
        &contract_types,
    );
    let invariant_source = render_invariant(
        &contract_name,
        &handler_name,
        &invariant_name,
        &state_tokens,
        &totals,
    );

    fs::write(&handler_path, &handler_source)
        .with_context(|| format!("cannot write '{}'", handler_path.display()))?;
    fs::write(&invariant_path, &invariant_source)
        .with_context(|| format!("cannot write '{}'", invariant_path.display()))?;
    Ok(FuzzHarness {
        contract: contract_name,
        out_dir,
        handler_path,
        invariant_path,
        handler_source,
        invariant_source,
        state_tokens: state_tokens
            .iter()
            .map(|token| token.name.clone())
            .collect(),
        functions: functions
            .iter()
            .map(|function| function.name.clone())
            .collect(),
        skipped_functions,
    })
}

fn select_contract(
    workspace: &Workspace,
    target: &Path,
    contract: Option<&str>,
) -> Result<(PathBuf, String)> {
    let files = if target.is_file() {
        vec![target.to_path_buf()]
    } else {
        workspace.report_files.clone()
    };
    let mut candidates = Vec::<(PathBuf, String)>::new();
    for file in files {
        let context = workspace.context_for(&file)?;
        for candidate in &context.contracts {
            if candidate.kind == ContractKind::Contract {
                candidates.push((file.clone(), candidate.name.clone()));
            }
        }
    }

    if let Some(contract) = contract {
        if let Some(found) = candidates
            .iter()
            .find(|(_, name)| name == contract)
            .cloned()
        {
            return Ok(found);
        }
        bail!("contract '{contract}' not found in the target");
    }
    if !target.exists() {
        // `solguard fuzz-gen Vault` selects the contract by name.
        let requested = target.to_string_lossy();
        if let Some(found) = candidates
            .iter()
            .find(|(_, name)| name.as_str() == requested.as_ref())
            .cloned()
        {
            return Ok(found);
        }
    }
    if candidates.len() == 1 {
        return Ok(candidates.remove(0));
    }
    if candidates.is_empty() {
        bail!("no concrete contract found in the target");
    }
    let names = candidates
        .iter()
        .map(|(_, name)| name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    bail!("multiple concrete contracts found ({names}); pass --contract <NAME>");
}

fn import_paths(
    context: &AnalysisContext,
    out_dir: &Path,
    file: &Path,
    target_import: &str,
) -> Vec<String> {
    let mut imports = Vec::new();
    for part in &context.source_unit.0 {
        let SourceUnitPart::ImportDirective(import) = part else {
            continue;
        };
        let Some(literal) = import.literal() else {
            continue;
        };
        let path = literal.string.trim();
        if path.is_empty() {
            continue;
        }
        let resolved = if path.starts_with('.') {
            let base = file.parent().unwrap_or(Path::new("."));
            relative_path(out_dir, &base.join(path))
        } else {
            path.to_owned()
        };
        if resolved != target_import && !imports.contains(&resolved) {
            imports.push(resolved);
        }
    }
    imports
}

fn contract_type_names(context: &AnalysisContext) -> HashSet<String> {
    let mut names = context
        .contracts
        .iter()
        .map(|contract| contract.name.clone())
        .collect::<HashSet<_>>();
    if let Some(index) = &context.workspace_index {
        names.extend(
            index
                .indexed_contracts
                .iter()
                .map(|contract| contract.name.clone()),
        );
    }
    names
}

fn state_tokens(
    context: &AnalysisContext,
    contract: &ContractInfo,
    contract_types: &HashSet<String>,
) -> Vec<StateToken> {
    let mut tokens = Vec::new();
    for index in &contract.state_variables {
        let Some(variable) = context.state_variables.get(*index) else {
            continue;
        };
        let type_name = variable.type_name.to_ascii_lowercase();
        let name_lower = variable.name.to_ascii_lowercase();
        let address_like = matches!(type_name.as_str(), "address" | "address payable")
            || contract_types.contains(variable.type_name.as_str());
        let token_type =
            address_like && (type_name.contains("erc20") || type_name.contains("token"));
        let name_hint = address_like
            && (name_lower.contains("token")
                || name_lower.contains("asset")
                || name_lower.contains("underlying"));
        if !(token_type || name_hint)
            || type_name.contains("mapping")
            || type_name.contains('[')
            || type_name == "unknown"
        {
            continue;
        }
        let mut field = safe_ident(&variable.name);
        if field.is_empty()
            || matches!(
                field.as_str(),
                "target"
                    | "owner"
                    | "ghost_calls"
                    | "ghost_deposits"
                    | "ghost_withdrawals"
                    | "ghost_other"
            )
        {
            field = format!("stateToken{}", tokens.len());
        }
        if tokens.iter().any(|token: &StateToken| token.field == field) {
            field = format!("stateToken{}", tokens.len());
        }
        let getter = variable.visibility == VariableVisibility::Public
            || contract.functions.iter().any(|function_index| {
                context.function(*function_index).is_some_and(|function| {
                    function.name == variable.name
                        && function.params.is_empty()
                        && function.is_exposed()
                })
            });
        tokens.push(StateToken {
            name: variable.name.clone(),
            field,
            type_name: variable.type_name.clone(),
            getter,
        });
    }
    tokens
}

#[derive(Debug, Clone)]
struct StateToken {
    name: String,
    field: String,
    type_name: String,
    getter: bool,
}

#[derive(Debug, Clone)]
struct FunctionSpec {
    name: String,
    target_name: String,
    params: Vec<ParamSpec>,
    payable: bool,
    auth: bool,
    ghost: GhostKind,
}

#[derive(Debug, Clone)]
struct ParamSpec {
    name: String,
    type_name: String,
}

#[derive(Debug, Clone, Copy)]
enum GhostKind {
    Deposit,
    Withdrawal,
    Other,
}

fn function_specs(
    context: &AnalysisContext,
    contract: &ContractInfo,
    contract_types: &HashSet<String>,
) -> (Vec<FunctionSpec>, Vec<String>) {
    let mut functions = Vec::new();
    let mut skipped = Vec::new();
    let mut seen_handlers = HashSet::new();
    for index in &contract.functions {
        let Some(function) = context.function(*index) else {
            continue;
        };
        if function.kind != FunctionTy::Function
            || !function.is_exposed()
            || function.is_view_or_pure()
        {
            continue;
        }
        if let Some(parameter) = function
            .params
            .iter()
            .find(|parameter| !is_supported_parameter(&parameter.type_name, contract_types))
        {
            skipped.push(format!(
                "{} (unsupported parameter type `{}`)",
                function.name, parameter.type_name
            ));
            continue;
        }
        let base = format!("handler_{}", safe_ident(&function.name));
        let mut handler = base.clone();
        let mut suffix = 1;
        while !seen_handlers.insert(handler.clone()) {
            handler = format!("{base}_{suffix}");
            suffix += 1;
        }
        let mut used = HashSet::new();
        for reserved in [
            "target",
            "owner",
            "ghost_calls",
            "ghost_deposits",
            "ghost_withdrawals",
            "ghost_other",
            "msgValue",
        ] {
            used.insert(reserved.to_owned());
        }
        let params = function
            .params
            .iter()
            .enumerate()
            .map(|(index, parameter)| {
                let mut name = parameter
                    .name
                    .as_deref()
                    .map(safe_ident)
                    .filter(|name| !name.is_empty())
                    .unwrap_or_else(|| format!("arg{index}"));
                while !used.insert(name.clone()) {
                    name.push('_');
                }
                ParamSpec {
                    name,
                    type_name: parameter.type_name.clone(),
                }
            })
            .collect::<Vec<_>>();
        functions.push(FunctionSpec {
            name: handler,
            target_name: function.name.clone(),
            params,
            payable: function.mutability == StateMutability::Payable,
            auth: function.has_auth_check
                || function
                    .modifiers
                    .iter()
                    .any(|modifier| is_role_modifier(modifier)),
            ghost: ghost_kind(&function.name),
        });
    }
    (functions, skipped)
}

fn is_supported_parameter(type_name: &str, contract_types: &HashSet<String>) -> bool {
    let trimmed = type_name.trim();
    if trimmed.is_empty()
        || matches!(
            trimmed,
            "unknown" | "function" | "payable" | "fixed" | "mapping"
        )
        || trimmed.contains("mapping")
        || trimmed.contains('(')
    {
        return false;
    }
    let base = trimmed.trim_end_matches("[]");
    if base.is_empty() {
        return false;
    }
    is_primitive_type(base) || contract_types.contains(base)
}

fn is_primitive_type(type_name: &str) -> bool {
    let lower = type_name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "address" | "address payable" | "bool" | "string" | "bytes"
    ) || lower.starts_with("uint")
        || lower.starts_with("int")
        || (lower.starts_with("bytes") && lower.len() > 5)
}

fn constructor(contract: &ContractInfo, context: &AnalysisContext) -> Option<FunctionInfo> {
    contract
        .functions
        .iter()
        .filter_map(|index| context.function(*index))
        .find(|function| function.kind == FunctionTy::Constructor && !function.inherited)
        .cloned()
}

fn owner_getter(contract: &ContractInfo, context: &AnalysisContext) -> Option<String> {
    for expected in ["owner", "admin", "governance", "authority"] {
        if let Some(function) = contract.functions.iter().find_map(|index| {
            context.function(*index).filter(|function| {
                function.name.eq_ignore_ascii_case(expected)
                    && function.params.is_empty()
                    && function.is_exposed()
                    && function.is_view_or_pure()
            })
        }) {
            return Some(function.name.clone());
        }
        if let Some(variable) = contract.state_variables.iter().find_map(|index| {
            context.state_variables.get(*index).filter(|variable| {
                variable.name.eq_ignore_ascii_case(expected)
                    && variable.visibility == VariableVisibility::Public
                    && matches!(
                        variable.type_name.to_ascii_lowercase().as_str(),
                        "address" | "address payable"
                    )
            })
        }) {
            return Some(variable.name.clone());
        }
    }
    None
}

fn totals(context: &AnalysisContext, contract: &ContractInfo) -> Vec<String> {
    let mut names = Vec::new();
    for expected in [
        "totalAssets",
        "totalSupply",
        "totalDebt",
        "totalBorrows",
        "totalDeposits",
        "totalShares",
    ] {
        if let Some(function) = contract.functions.iter().find_map(|index| {
            context
                .function(*index)
                .filter(|function| function.name.eq_ignore_ascii_case(expected))
        }) {
            names.push(function.name.clone());
            continue;
        }
        if let Some(variable) = contract.state_variables.iter().find_map(|index| {
            context.state_variables.get(*index).filter(|variable| {
                variable.name.eq_ignore_ascii_case(expected)
                    && variable.visibility == VariableVisibility::Public
                    && !variable.type_name.contains('[')
            })
        }) {
            names.push(variable.name.clone());
        }
    }
    names
}

#[allow(clippy::too_many_arguments)]
fn render_handler(
    contract_name: &str,
    handler_name: &str,
    target_import: &str,
    deploy_path: &str,
    imports: &[String],
    state_tokens: &[StateToken],
    functions: &[FunctionSpec],
    skipped_functions: &[String],
    constructor: Option<&FunctionInfo>,
    owner_getter: Option<&str>,
    contract_types: &HashSet<String>,
) -> String {
    let mut source = String::new();
    let _ = writeln!(source, "// SPDX-License-Identifier: MIT");
    let _ = writeln!(source, "pragma solidity ^0.8.20;");
    let _ = writeln!(source);
    let _ = writeln!(source, "import {{Test}} from \"forge-std/Test.sol\";");
    for import in imports {
        let _ = writeln!(source, "import \"{import}\";");
    }
    let _ = writeln!(
        source,
        "import {{{contract_name}}} from \"{target_import}\";"
    );
    let _ = writeln!(source);
    let _ = writeln!(source, "contract {handler_name} is Test {{");
    let _ = writeln!(source, "    {contract_name} public target;");
    let _ = writeln!(source, "    address public owner;");
    let _ = writeln!(source, "    uint256 public ghost_calls;");
    let _ = writeln!(source, "    uint256 public ghost_deposits;");
    let _ = writeln!(source, "    uint256 public ghost_withdrawals;");
    let _ = writeln!(source, "    uint256 public ghost_other;");
    for token in state_tokens {
        let _ = writeln!(source, "    address public {};", token.field);
    }
    let _ = writeln!(source);
    let _ = writeln!(source, "    constructor() {{");
    let _ = writeln!(source, "        owner = address(this);");
    let _ = writeln!(source, "        vm.deal(address(this), 1_000_000 ether);");

    let constructor_args = constructor.and_then(|constructor| {
        constructor
            .params
            .iter()
            .map(|parameter| {
                zero_value(
                    &parameter.type_name,
                    parameter.name.as_deref(),
                    contract_types,
                )
            })
            .collect::<Option<Vec<_>>>()
    });
    if let Some(args) = constructor_args.filter(|args| !args.is_empty()) {
        let _ = writeln!(
            source,
            "        target = {contract_name}(vm.deployCode(\"{deploy_path}:{contract_name}\", abi.encode({})));",
            args.join(", ")
        );
    } else {
        let _ = writeln!(
            source,
            "        target = {contract_name}(vm.deployCode(\"{deploy_path}:{contract_name}\"));"
        );
        if constructor.is_some_and(|constructor| !constructor.params.is_empty()) {
            let _ = writeln!(
                source,
                "        // TODO: pass constructor arguments; complex parameter types need manual setup."
            );
        }
    }

    for token in state_tokens {
        if token.getter {
            let _ = writeln!(
                source,
                "        {} = address(target.{}());",
                token.field, token.name
            );
        } else {
            let _ = writeln!(
                source,
                "        // TODO: no public getter for state token `{}`; set {} manually.",
                token.name, token.field
            );
        }
    }
    if let Some(getter) = owner_getter {
        let _ = writeln!(source, "        owner = address(target.{getter}());");
        let _ = writeln!(
            source,
            "        if (owner == address(0)) owner = address(this);"
        );
    }
    let _ = writeln!(source, "    }}");
    let _ = writeln!(source);
    if !skipped_functions.is_empty() {
        for skipped in skipped_functions {
            let _ = writeln!(source, "    // skipped: {skipped}");
        }
        let _ = writeln!(source);
    }

    for function in functions {
        let value_name = if function
            .params
            .iter()
            .any(|parameter| parameter.name == "msgValue")
        {
            "msgValue_"
        } else {
            "msgValue"
        };
        let mut params = function
            .params
            .iter()
            .map(|parameter| {
                format!(
                    "{} {}",
                    parameter_type(&parameter.type_name),
                    parameter.name
                )
            })
            .collect::<Vec<_>>();
        if function.payable {
            params.push(format!("uint256 {value_name}"));
        }
        let _ = writeln!(
            source,
            "    function {}({}) public {{",
            function.name,
            params.join(", ")
        );
        for parameter in &function.params {
            if let Some(line) = bound_line(parameter, contract_types) {
                let _ = writeln!(source, "        {line}");
            }
        }
        if function.payable {
            let _ = writeln!(
                source,
                "        {value_name} = bound({value_name}, 0, 1 ether);"
            );
        }
        if function.auth {
            let _ = writeln!(source, "        vm.prank(owner);");
        }
        let args = function
            .params
            .iter()
            .map(|parameter| parameter.name.as_str())
            .collect::<Vec<_>>();
        let value = if function.payable {
            format!("{{value: {value_name}}}")
        } else {
            String::new()
        };
        let _ = writeln!(
            source,
            "        target.{}{}({});",
            function.target_name,
            value,
            args.join(", ")
        );
        let _ = writeln!(source, "        ghost_calls += 1;");
        match function.ghost {
            GhostKind::Deposit => {
                let _ = writeln!(source, "        ghost_deposits += 1;");
            }
            GhostKind::Withdrawal => {
                let _ = writeln!(source, "        ghost_withdrawals += 1;");
            }
            GhostKind::Other => {
                let _ = writeln!(source, "        ghost_other += 1;");
            }
        }
        let _ = writeln!(source, "    }}");
        let _ = writeln!(source);
    }
    let _ = writeln!(source, "}}");
    source
}

fn render_invariant(
    contract_name: &str,
    handler_name: &str,
    invariant_name: &str,
    state_tokens: &[StateToken],
    totals: &[String],
) -> String {
    let mut source = String::new();
    let _ = writeln!(source, "// SPDX-License-Identifier: MIT");
    let _ = writeln!(source, "pragma solidity ^0.8.20;");
    let _ = writeln!(source);
    let _ = writeln!(source, "import {{Test}} from \"forge-std/Test.sol\";");
    let _ = writeln!(
        source,
        "import {{{handler_name}}} from \"./Handler.t.sol\";"
    );
    let _ = writeln!(source);
    let _ = writeln!(source, "contract {invariant_name} is Test {{");
    let _ = writeln!(source, "    {handler_name} internal handler;");
    let _ = writeln!(source);
    let _ = writeln!(source, "    function setUp() public {{");
    let _ = writeln!(source, "        handler = new {handler_name}();");
    let _ = writeln!(source, "        targetContract(address(handler));");
    let _ = writeln!(source, "    }}");
    let _ = writeln!(source);

    let _ = writeln!(
        source,
        "    function invariant_target_has_code() public view {{"
    );
    let _ = writeln!(
        source,
        "        assertGt(address(handler.target()).code.length, 0);"
    );
    let _ = writeln!(source, "    }}");
    let _ = writeln!(source);

    if state_tokens.iter().any(|token| token.getter) {
        let _ = writeln!(
            source,
            "    function invariant_state_tokens_have_code() public view {{"
        );
        for token in state_tokens.iter().filter(|token| token.getter) {
            let _ = writeln!(
                source,
                "        if (handler.{}() != address(0)) {{",
                token.field
            );
            let _ = writeln!(
                source,
                "            assertGt(handler.{}().code.length, 0);",
                token.field
            );
            let _ = writeln!(source, "        }}");
        }
        let _ = writeln!(source, "    }}");
        let _ = writeln!(source);
    }

    let _ = writeln!(source, "    function invariant_solvency() public view {{");
    let _ = writeln!(
        source,
        "        // Baseline: a target contract cannot hold a negative ETH balance."
    );
    let _ = writeln!(
        source,
        "        assertGe(address(handler.target()).balance, 0);"
    );
    let _ = writeln!(
        source,
        "        // TODO: replace with protocol solvency checks:"
    );
    if totals.iter().any(|name| name == "totalAssets")
        && totals.iter().any(|name| name == "totalSupply")
    {
        let _ = writeln!(
            source,
            "        // assertGe(handler.target().totalAssets(), handler.target().totalSupply());"
        );
    }
    if totals.iter().any(|name| name == "totalDebt")
        && totals.iter().any(|name| name == "totalAssets")
    {
        let _ = writeln!(
            source,
            "        // assertLe(handler.target().totalDebt(), handler.target().totalAssets());"
        );
    }
    if totals.iter().any(|name| name == "totalBorrows")
        && totals.iter().any(|name| name == "totalDeposits")
    {
        let _ = writeln!(
            source,
            "        // assertLe(handler.target().totalBorrows(), handler.target().totalDeposits());"
        );
    }
    for token in state_tokens {
        let _ = writeln!(
            source,
            "        // TODO: include state token `{}` ({}) in the solvency formula.",
            token.name, token.type_name
        );
    }
    let _ = writeln!(source, "    }}");
    let _ = writeln!(source);
    let _ = writeln!(
        source,
        "    function invariant_ghost_accounting() public view {{"
    );
    let _ = writeln!(
        source,
        "        assertEq(handler.ghost_deposits() + handler.ghost_withdrawals() + handler.ghost_other(), handler.ghost_calls());"
    );
    let _ = writeln!(source, "    }}");
    let _ = writeln!(source);
    let _ = writeln!(
        source,
        "    // Generated for {contract_name}; add 2-3 protocol-specific invariants here."
    );
    let _ = writeln!(source, "}}");
    source
}

fn is_role_modifier(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "onlyowner",
        "onlyadmin",
        "onlyrole",
        "onlyminter",
        "onlygovernance",
        "onlygovernor",
        "onlyoperator",
        "onlyguardian",
        "onlymanager",
        "onlykeeper",
        "auth",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn ghost_kind(name: &str) -> GhostKind {
    let lower = name.to_ascii_lowercase();
    if [
        "deposit", "mint", "add", "stake", "supply", "provide", "join",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
    {
        GhostKind::Deposit
    } else if [
        "withdraw",
        "redeem",
        "remove",
        "unstake",
        "burn",
        "repay",
        "exit",
        "leave",
        "liquidate",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
    {
        GhostKind::Withdrawal
    } else {
        GhostKind::Other
    }
}

fn parameter_type(type_name: &str) -> String {
    let type_name = type_name.trim();
    if type_name.contains('[') || matches!(type_name, "string" | "bytes") {
        format!("{type_name} memory")
    } else {
        type_name.to_owned()
    }
}

fn bound_line(parameter: &ParamSpec, contract_types: &HashSet<String>) -> Option<String> {
    let name = &parameter.name;
    let type_name = parameter.type_name.trim();
    let lower = type_name.to_ascii_lowercase();
    if type_name.contains('[') {
        return None;
    }
    if lower == "uint256" || lower == "uint" {
        return Some(format!(
            "{name} = {}(bound(uint256({name}), 0, 1e30));",
            type_name
        ));
    }
    if lower.starts_with("uint") {
        let base = &lower;
        return Some(format!(
            "{name} = {}(bound(uint256({name}), 0, type({base}).max));",
            type_name
        ));
    }
    if lower == "int256" || lower == "int" {
        return Some(format!(
            "{name} = int256(bound(int256({name}), -1e30, 1e30));"
        ));
    }
    if lower.starts_with("int") {
        let base = &lower;
        return Some(format!(
            "{name} = {}(bound(int256({name}), type({base}).min, type({base}).max));",
            type_name
        ));
    }
    if lower == "address" {
        return Some(format!(
            "{name} = address(uint160(bound(uint160({name}), 1, type(uint160).max)));"
        ));
    }
    if lower == "address payable" {
        return Some(format!(
            "{name} = payable(address(uint160(bound(uint160({name}), 1, type(uint160).max))));"
        ));
    }
    if contract_types.contains(type_name) {
        return Some(format!(
            "{name} = {type_name}(address(uint160(bound(uint160(address({name})), 1, type(uint160).max))));"
        ));
    }
    None
}

fn zero_value(
    type_name: &str,
    parameter_name: Option<&str>,
    contract_types: &HashSet<String>,
) -> Option<String> {
    let type_name = type_name.trim();
    let lower = type_name.to_ascii_lowercase();
    if lower.ends_with("[]") {
        let base = type_name[..type_name.len() - 2].trim();
        return Some(format!("new {base}[](0)"));
    }
    if type_name.contains('[') {
        return None;
    }
    let name = parameter_name.unwrap_or_default().to_ascii_lowercase();
    let owner_like = ["owner", "admin", "governance", "authority", "deployer"]
        .iter()
        .any(|needle| name.contains(needle));
    match lower.as_str() {
        "address" | "address payable" => Some(if owner_like {
            "address(this)".to_owned()
        } else {
            "address(0)".to_owned()
        }),
        "bool" => Some("false".to_owned()),
        "string" => Some("\"\"".to_owned()),
        "bytes" => Some("hex\"\"".to_owned()),
        _ if lower.starts_with("uint") || lower.starts_with("int") => Some("0".to_owned()),
        _ if lower.starts_with("bytes") && lower.len() > 5 => Some(format!("{type_name}(0)")),
        _ if contract_types.contains(type_name) => Some("address(0)".to_owned()),
        _ => None,
    }
}

fn relative_path(from_dir: &Path, to: &Path) -> String {
    let from = from_dir.components().collect::<Vec<_>>();
    let to = to.components().collect::<Vec<_>>();
    let mut common = 0;
    while common < from.len() && common < to.len() && from[common] == to[common] {
        common += 1;
    }
    let mut parts = Vec::new();
    for _ in common..from.len() {
        parts.push("..".to_owned());
    }
    for component in &to[common..] {
        parts.push(component.as_os_str().to_string_lossy().to_string());
    }
    if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    }
}

fn safe_ident(value: &str) -> String {
    let mut result = String::new();
    for character in value.chars() {
        if character.is_ascii_alphanumeric() || character == '_' {
            result.push(character);
        } else {
            result.push('_');
        }
    }
    if result
        .chars()
        .next()
        .is_some_and(|character| character.is_ascii_digit())
    {
        result.insert(0, '_');
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT_PROJECT: AtomicUsize = AtomicUsize::new(0);

    const VAULT: &str = r#"
        pragma solidity ^0.8.20;

        interface IERC20 {
            function balanceOf(address account) external view returns (uint256);
        }

        contract Vault {
            address public owner;
            IERC20 public token;
            uint256 public totalAssets;
            uint256 public totalSupply;
            bool public paused;

            struct Config {
                uint256 fee;
            }

            constructor(address owner_, IERC20 token_) {
                owner = owner_;
                token = token_;
            }

            modifier onlyOwner() {
                require(msg.sender == owner, "not owner");
                _;
            }

            function deposit(uint256 assets) external {
                totalAssets += assets;
                totalSupply += assets;
            }

            function withdraw(uint256 assets) external {
                totalAssets -= assets;
                totalSupply -= assets;
            }

            function setPaused(bool value) external onlyOwner {
                paused = value;
            }

            function poke(address target) external {
                paused = target != address(0);
            }

            function setSeries(uint256[2] calldata series) external {
                totalAssets += series[0];
            }

            function depositEth() external payable {
                totalAssets += msg.value;
            }

            function configure(Config calldata config) external {
                totalAssets += config.fee;
            }
        }
    "#;

    fn project(source: &str) -> PathBuf {
        let id = NEXT_PROJECT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("solguard-fuzz-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).expect("src");
        fs::write(
            dir.join("foundry.toml"),
            "[profile.default]\nsrc = \"src\"\ntest = \"test\"\nlibs = [\"lib\"]\n",
        )
        .expect("foundry.toml");
        fs::write(dir.join("src/Vault.sol"), source).expect("source");
        dir
    }

    #[test]
    fn generates_compilable_handler_and_invariant() {
        let dir = project(VAULT);
        let harness = generate(
            &dir.join("src/Vault.sol").display().to_string(),
            Some("Vault"),
            Path::new("test/invariants"),
        )
        .expect("generate");

        assert_eq!(harness.contract, "Vault");
        assert_eq!(harness.state_tokens, vec!["token".to_owned()]);
        assert!(harness
            .functions
            .iter()
            .any(|function| function == "handler_deposit"));
        assert!(harness
            .skipped_functions
            .iter()
            .any(|function| function.contains("configure")));
        assert!(harness
            .handler_source
            .contains("function handler_deposit(uint256 assets) public"));
        assert!(harness
            .handler_source
            .contains("assets = uint256(bound(uint256(assets), 0, 1e30));"));
        assert!(harness.handler_source.contains("vm.prank(owner);"));
        assert!(harness
            .handler_source
            .contains("function handler_poke(address target_) public"));
        assert!(harness.handler_source.contains("target.poke(target_);"));
        assert!(harness
            .handler_source
            .contains("function handler_setSeries(uint256[2] memory series) public"));
        assert!(!harness.handler_source.contains("series = uint256"));
        assert!(harness.handler_source.contains("ghost_deposits += 1;"));
        assert!(harness
            .handler_source
            .contains("target.depositEth{value: msgValue}();"));
        assert!(harness
            .handler_source
            .contains("token = address(target.token());"));
        assert!(harness.handler_source.contains(
            "vm.deployCode(\"src/Vault.sol:Vault\", abi.encode(address(this), address(0)))"
        ));
        assert!(harness
            .invariant_source
            .contains("targetContract(address(handler));"));
        assert!(harness.invariant_source.contains("invariant_solvency"));
        assert!(harness
            .invariant_source
            .contains("handler.target().totalAssets()"));

        solang_parser::parse(&harness.handler_source, 0).expect("handler syntax");
        solang_parser::parse(&harness.invariant_source, 0).expect("invariant syntax");
        assert!(harness.handler_path.exists());
        assert!(harness.invariant_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn selects_contract_and_reports_ambiguity() {
        let source = format!("{VAULT}\ncontract Second {{ function ping() external {{}} }}");
        let dir = project(&source);
        let target = dir.join("src/Vault.sol").display().to_string();
        let harness = generate(&target, Some("Second"), Path::new("test/invariants"))
            .expect("contract by name");
        assert_eq!(harness.contract, "Second");
        assert!(harness.functions.iter().any(|name| name == "handler_ping"));

        let error =
            generate(&target, None, Path::new("test/invariants")).expect_err("ambiguous target");
        assert!(format!("{error:#}").contains("multiple concrete contracts"));

        let _ = fs::remove_dir_all(&dir);
    }
}
