//! Semantic model and intra-contract call graph.
//!
//! [`AnalysisContext`] is built exactly once per source file. It extracts
//! contracts, state variables, functions, state reads/writes, external and
//! internal call sites, authorization heuristics, `msg.value` uses, and a
//! call graph with transitive state-write information.
//!
//! Detectors consume this model instead of re-walking the raw AST.

// The semantic model intentionally exposes metadata for future detectors and
// tooling. Not every field is consumed by the bundled rule set yet.
#![allow(dead_code)]

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use solang_parser::pt::{
    Base, CatchClause, CodeLocation, Comment, ContractPart, ContractTy, Expression,
    FunctionAttribute, FunctionDefinition, FunctionTy, Identifier, Loc, Mutability, Parameter,
    SourceUnit, SourceUnitPart, Statement, StorageLocation, Type, UsingList, VariableAttribute,
    VariableDefinition, Visibility, YulBlock, YulExpression, YulFunctionCall, YulStatement,
    YulSwitchOptions,
};

use crate::ast;
use crate::detector::{Finding, RelatedSpan, Severity};
use crate::source;
use crate::taint::FuncTaintSummary;

// ---------------------------------------------------------------------------
// Public semantic model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContractKind {
    Contract,
    Abstract,
    Interface,
    Library,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FunctionVisibility {
    Public,
    External,
    Internal,
    Private,
}

impl FunctionVisibility {
    pub fn is_exposed(self) -> bool {
        matches!(self, Self::Public | Self::External)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateMutability {
    Pure,
    View,
    Payable,
    NonPayable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VariableVisibility {
    Public,
    Internal,
    Private,
}

#[derive(Debug, Clone)]
pub struct ContractInfo {
    pub name: String,
    pub kind: ContractKind,
    pub loc: Loc,
    pub bases: Vec<String>,
    pub state_variables: Vec<usize>,
    pub functions: Vec<usize>,
}

#[derive(Debug, Clone)]
pub struct StateVariableInfo {
    pub contract_index: usize,
    pub contract_name: String,
    pub name: String,
    pub type_name: String,
    pub visibility: VariableVisibility,
    pub is_constant: bool,
    pub is_immutable: bool,
    /// False for `constant` and `immutable` variables.
    pub is_mutable: bool,
    pub loc: Loc,
}

#[derive(Debug, Clone)]
pub struct ParameterInfo {
    pub name: Option<String>,
    pub type_name: String,
    pub loc: Loc,
}

#[derive(Debug, Clone)]
pub struct StateAccess {
    pub name: String,
    pub loc: Loc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalCallKind {
    LowLevel,
    DelegateCall,
    StaticCall,
    Send,
    Transfer,
    ContractCall,
}

/// Human-readable pseudo-name for a storage write performed by `sstore`.
pub const ASSEMBLY_STORAGE_MARKER: &str = "<assembly sstore>";
/// Human-readable pseudo-name for a transient write performed by `tstore`.
pub const ASSEMBLY_TRANSIENT_MARKER: &str = "<assembly tstore>";

#[derive(Debug, Clone)]
pub struct ExternalCallInfo {
    pub method: String,
    pub loc: Loc,
    pub kind: ExternalCallKind,
    pub transfers_eth: bool,
    /// Root identifier of the receiver expression, when resolvable.
    pub target: Option<String>,
    pub target_is_parameter: bool,
    pub target_is_mutable_state: bool,
    pub target_is_caller: bool,
    /// True for a call that compiles to STATICCALL or targets a known
    /// view/pure interface function. Such a call cannot change state itself.
    pub is_read_only_call: bool,
    /// True when a Yul call targets a precompile address (0x01..0x0a).
    pub yul_target_is_precompile: bool,
    /// True when the call was found inside inline assembly.
    pub yul: bool,
    /// Yul calls only: the return value was discarded (`call(...)` statement or
    /// `pop(call(...))`). Solidity expression statements are checked by the
    /// SOL-104 AST pass.
    pub result_ignored: bool,
    /// Yul calls only: the call was wrapped in an explicit `pop(...)`.
    pub yul_result_popped: bool,
}

impl ExternalCallInfo {
    pub fn is_delegatecall(&self) -> bool {
        self.kind == ExternalCallKind::DelegateCall
    }

    /// `staticcall` and known view/pure interface calls cannot perform the
    /// state changes that make a classic reentrancy possible.
    pub fn can_reenter_state(&self) -> bool {
        self.kind != ExternalCallKind::StaticCall && !self.is_read_only_call
    }
}

#[derive(Debug, Clone)]
pub struct InternalCallInfo {
    pub name: String,
    pub loc: Loc,
    pub arg_count: usize,
    /// Index into [`AnalysisContext::functions`] when the callee was resolved
    /// inside the same contract.
    pub target: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct SelfdestructInfo {
    pub loc: Loc,
    pub target: Option<String>,
    pub target_is_parameter: bool,
    pub target_is_mutable_state: bool,
    pub target_is_caller: bool,
    pub yul: bool,
}

#[derive(Debug, Clone)]
pub struct LoopUse {
    pub loop_loc: Loc,
    pub value_loc: Loc,
}

#[derive(Debug, Clone)]
pub struct LoopCall {
    pub loop_loc: Loc,
    pub call: InternalCallInfo,
}

#[derive(Debug, Clone)]
pub struct FunctionInfo {
    pub contract_index: Option<usize>,
    pub contract_name: Option<String>,
    /// Declared name, or a synthetic name for fallback/receive/constructor.
    pub name: String,
    /// `Contract.function` (or just `function` for free functions).
    pub display_name: String,
    pub kind: FunctionTy,
    pub visibility: FunctionVisibility,
    pub mutability: StateMutability,
    pub modifiers: Vec<String>,
    pub params: Vec<ParameterInfo>,
    pub loc: Loc,
    pub definition: FunctionDefinition,
    /// True for a base-contract function or modifier pulled into this child
    /// context. Detectors do not use inherited functions as finding roots, but
    /// the call graph and transitive writes do use them.
    pub inherited: bool,

    pub reads_state: BTreeSet<String>,
    pub writes_state: BTreeSet<String>,
    pub state_reads: Vec<StateAccess>,
    pub state_writes: Vec<StateAccess>,
    pub external_calls: Vec<ExternalCallInfo>,
    pub internal_calls: Vec<InternalCallInfo>,
    pub selfdestruct_calls: Vec<SelfdestructInfo>,
    /// Calls resolved to a concrete function in another contract by the
    /// project-wide [`WorkspaceIndex`].
    pub cross_contract_calls: Vec<CrossContractCall>,
    /// Lightweight interprocedural taint summary.
    pub taint_summary: FuncTaintSummary,

    pub has_auth_check: bool,
    pub auth_check_locs: Vec<Loc>,
    pub has_non_reentrant: bool,
    /// True for a custom storage lock/unlock guard (`require(lock == X)`,
    /// `lock = Y`, external interaction, `lock = X`), including modifiers.
    pub has_storage_reentrancy_guard: bool,

    pub uses_msg_value: bool,
    pub msg_value_locs: Vec<Loc>,
    pub msg_value_in_loops: Vec<LoopUse>,
    pub loop_internal_calls: Vec<LoopCall>,
    /// Storage writes performed by Yul `sstore(...)`.
    pub yul_sstore_locs: Vec<Loc>,
    /// Transient writes performed by Yul `tstore(...)`.
    pub yul_tstore_locs: Vec<Loc>,
    /// Transient reads performed by Yul `tload(...)`.
    pub yul_tload_locs: Vec<Loc>,

    /// State variables written by this function or any transitively reachable
    /// internal callee.
    pub transitive_writes: BTreeSet<String>,
    pub transitive_write_sites: Vec<StateAccess>,
    pub transitive_msg_value: bool,
    pub transitive_msg_value_sites: Vec<Loc>,
    pub transitive_yul_sstore_locs: Vec<Loc>,
    pub transitive_yul_tstore_locs: Vec<Loc>,
}

impl FunctionInfo {
    pub fn body(&self) -> Option<&Statement> {
        self.definition.body.as_ref()
    }

    pub fn is_view_or_pure(&self) -> bool {
        matches!(
            self.mutability,
            StateMutability::View | StateMutability::Pure
        )
    }

    pub fn is_exposed(&self) -> bool {
        self.visibility.is_exposed()
    }

    pub fn has_modifier(&self, expected: &str) -> bool {
        self.modifiers
            .iter()
            .any(|modifier| modifier.eq_ignore_ascii_case(expected))
    }

    fn apply_semantics(&mut self, semantics: FunctionSemantics) {
        self.reads_state = semantics.reads_state;
        self.writes_state = semantics.writes_state;
        self.state_reads = semantics.state_reads;
        self.state_writes = semantics.state_writes;
        self.external_calls = semantics.external_calls;
        self.internal_calls = semantics.internal_calls;
        self.selfdestruct_calls = semantics.selfdestruct_calls;
        self.has_auth_check |= semantics.has_auth_check;
        self.auth_check_locs = semantics.auth_check_locs;
        self.has_storage_reentrancy_guard = semantics.has_storage_reentrancy_guard;
        self.uses_msg_value = semantics.uses_msg_value;
        self.msg_value_locs = semantics.msg_value_locs;
        self.msg_value_in_loops = semantics.msg_value_in_loops;
        self.loop_internal_calls = semantics.loop_internal_calls;
        self.yul_sstore_locs = semantics.yul_sstore_locs;
        self.yul_tstore_locs = semantics.yul_tstore_locs;
        self.yul_tload_locs = semantics.yul_tload_locs;
    }
}

#[derive(Debug, Clone, Default)]
pub struct CallGraph {
    pub edges: Vec<Vec<usize>>,
    pub reverse_edges: Vec<Vec<usize>>,
}

impl CallGraph {
    pub fn callees(&self, function: usize) -> &[usize] {
        self.edges.get(function).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn callers(&self, function: usize) -> &[usize] {
        self.reverse_edges
            .get(function)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

// ---------------------------------------------------------------------------
// Workspace-wide cross-contract index
// ---------------------------------------------------------------------------

pub type ContractId = usize;
pub type FuncId = usize;

/// How a receiver was resolved to a concrete workspace contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrossContractResolution {
    /// The receiver has a concrete contract type, or was cast to one.
    DirectType,
    /// The receiver is an interface/abstract type with exactly one concrete
    /// implementor in the reportable workspace.
    UniqueImplementor,
    /// The receiver came from `new Vault(...)`.
    Factory,
}

/// One resolved `receiver.fn(...)` call that crosses a contract boundary.
#[derive(Debug, Clone)]
pub struct CrossContractCall {
    pub method: String,
    pub loc: Loc,
    pub target_contract: String,
    pub target_contract_id: ContractId,
    pub target_function: String,
    pub target_function_id: FuncId,
    pub target_file: PathBuf,
    pub target_line: usize,
    pub resolution: CrossContractResolution,
}

#[derive(Debug, Clone)]
pub struct IndexedContract {
    pub id: ContractId,
    pub name: String,
    pub file: PathBuf,
    pub kind: ContractKind,
    pub loc: Loc,
    pub bases: Vec<String>,
    pub ancestors: Vec<ContractId>,
    pub functions: Vec<FuncId>,
    /// `(state variable name, rendered type)` including inherited variables.
    pub state_variables: Vec<(String, String)>,
    /// First non-constant, non-immutable state variable (the slot-0 candidate).
    pub first_mutable_state: Option<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct IndexedFunction {
    pub id: FuncId,
    pub contract: ContractId,
    pub name: String,
    pub display_name: String,
    pub file: PathBuf,
    pub loc: Loc,
    pub line: usize,
    pub param_count: usize,
    pub direct_writes: BTreeSet<String>,
    pub direct_external_calls: usize,
    pub definition: FunctionDefinition,
    pub state_names: HashSet<String>,
    pub exposed: bool,
    pub cross_calls: Vec<CrossContractCall>,
    pub taint_summary: FuncTaintSummary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphEdgeKind {
    Internal,
    CrossContract,
    External,
}

#[derive(Debug, Clone)]
pub struct IndexedEdge {
    pub from: FuncId,
    pub to: FuncId,
    pub kind: GraphEdgeKind,
    pub method: Option<String>,
    pub resolution: Option<CrossContractResolution>,
}

#[derive(Debug, Clone, Default)]
pub struct TransitiveEffects {
    pub writes: BTreeSet<String>,
    pub external_calls: usize,
}

/// Project-wide contract/function index built once before detectors run.
#[derive(Debug, Clone, Default)]
pub struct WorkspaceIndex {
    /// Concrete, non-interface, non-abstract contracts by name.
    pub contracts: HashMap<String, ContractId>,
    /// Interface/abstract/base name -> transitive concrete implementors.
    pub implementors: HashMap<String, Vec<ContractId>>,
    pub indexed_contracts: Vec<IndexedContract>,
    pub indexed_functions: Vec<IndexedFunction>,
    pub edges: Vec<IndexedEdge>,
    /// `(contract, function name, parameter count)` -> function id.
    pub(crate) function_lookup: HashMap<(ContractId, String, usize), FuncId>,
    /// Source file + function definition start -> resolved calls.
    edges_by_source: HashMap<(PathBuf, usize), Vec<CrossContractCall>>,
}

impl WorkspaceIndex {
    pub fn contract(&self, id: ContractId) -> Option<&IndexedContract> {
        self.indexed_contracts.get(id)
    }

    pub fn function(&self, id: FuncId) -> Option<&IndexedFunction> {
        self.indexed_functions.get(id)
    }

    pub fn edges_for(&self, file: &Path, function: Loc) -> &[CrossContractCall] {
        let Some((start, _)) = source::loc_span(function) else {
            return &[];
        };
        self.edges_by_source
            .get(&(file.to_path_buf(), start))
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn summary_for(&self, file: &Path, function: Loc) -> Option<FuncTaintSummary> {
        let start = source::loc_span(function)?.0;
        self.indexed_functions
            .iter()
            .find(|indexed| {
                indexed.file == file
                    && source::loc_span(indexed.loc).map(|(start, _)| start) == Some(start)
            })
            .map(|indexed| indexed.taint_summary.clone())
    }

    pub fn register_edge(
        &mut self,
        file: &Path,
        function: Loc,
        call: CrossContractCall,
        indexed: IndexedEdge,
    ) {
        let Some((start, _)) = source::loc_span(function) else {
            return;
        };
        let entry = self
            .edges_by_source
            .entry((file.to_path_buf(), start))
            .or_default();
        if entry.iter().any(|existing| {
            existing.method == call.method
                && existing.target_function_id == call.target_function_id
                && source::loc_span(existing.loc).map(|(start, _)| start)
                    == source::loc_span(call.loc).map(|(start, _)| start)
        }) {
            return;
        }
        entry.push(call.clone());
        let from = indexed.from;
        self.edges.push(indexed);
        if let Some(function) = self.indexed_functions.get_mut(from) {
            function.cross_calls.push(call);
        }
    }

    /// Cycle-safe transitive effects. `visited` is keyed by
    /// `(ContractId, FuncId)` so Pool -> Hook -> Pool terminates.
    pub fn transitive_effects(&self, start: FuncId) -> TransitiveEffects {
        let mut effects = TransitiveEffects::default();
        let mut visited = HashSet::new();
        let mut stack = vec![start];

        while let Some(function_id) = stack.pop() {
            let Some(function) = self.function(function_id) else {
                continue;
            };
            if !visited.insert((function.contract, function_id)) {
                continue;
            }
            effects
                .writes
                .extend(function.direct_writes.iter().cloned());
            effects.external_calls += function.direct_external_calls;
            for edge in self.edges.iter().filter(|edge| edge.from == function_id) {
                if edge.kind != GraphEdgeKind::External {
                    stack.push(edge.to);
                }
            }
        }

        effects
    }
}

/// Declarations pulled from a base contract, potentially from another file.
#[derive(Debug, Clone, Default)]
pub struct InheritedContract {
    pub state_variables: Vec<VariableDefinition>,
    pub functions: Vec<InheritedFunction>,
}

#[derive(Debug, Clone)]
pub struct InheritedFunction {
    pub definition: FunctionDefinition,
    pub origin_contract: String,
}

/// Workspace-level knowledge used to avoid treating pure library member calls
/// as external interactions, while keeping effectful helpers such as
/// `SafeERC20.safeTransfer` external.
#[derive(Debug, Clone, Default)]
pub struct ExternalCallEnvironment {
    pub libraries: HashSet<String>,
    pub using_methods: HashMap<String, bool>,
    /// Library functions whose first parameter is a storage pointer and that
    /// are not `view`/`pure`. Calls to these mutate the pointed-to state.
    pub storage_methods: HashSet<String>,
    /// Functions declared `view` or `pure` anywhere in the parsed workspace.
    pub read_only_methods: HashSet<String>,
}

impl ExternalCallEnvironment {
    pub fn from_source_units<'a>(units: impl IntoIterator<Item = &'a SourceUnit>) -> Self {
        let mut library_functions = HashMap::<String, Vec<String>>::new();
        let mut using_directives = Vec::<UsingList>::new();
        let mut read_only_methods = HashSet::new();
        let mut storage_methods = HashSet::new();

        for unit in units {
            for part in &unit.0 {
                match part {
                    SourceUnitPart::ContractDefinition(contract) => {
                        if matches!(contract.ty, ContractTy::Library(_)) {
                            if let Some(name) = &contract.name {
                                let mut functions = Vec::new();
                                for part in &contract.parts {
                                    let ContractPart::FunctionDefinition(function) = part else {
                                        continue;
                                    };
                                    let Some(function_name) = &function.name else {
                                        continue;
                                    };
                                    functions.push(function_name.name.clone());
                                    let first_is_storage = function
                                        .params
                                        .first()
                                        .and_then(|(_, parameter)| parameter.as_ref())
                                        .is_some_and(|parameter| {
                                            matches!(
                                                parameter.storage,
                                                Some(StorageLocation::Storage(_))
                                            )
                                        });
                                    if first_is_storage
                                        && !matches!(
                                            function_mutability(function),
                                            StateMutability::View | StateMutability::Pure
                                        )
                                    {
                                        storage_methods.insert(function_name.name.clone());
                                    }
                                }
                                library_functions.insert(name.name.clone(), functions);
                            }
                        }
                        for contract_part in &contract.parts {
                            match contract_part {
                                ContractPart::Using(using) => {
                                    using_directives.push(using.list.clone())
                                }
                                ContractPart::FunctionDefinition(function) => {
                                    if matches!(
                                        function_mutability(function),
                                        StateMutability::View | StateMutability::Pure
                                    ) {
                                        if let Some(name) = &function.name {
                                            read_only_methods.insert(name.name.clone());
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    SourceUnitPart::FunctionDefinition(function) => {
                        if matches!(
                            function_mutability(function),
                            StateMutability::View | StateMutability::Pure
                        ) {
                            if let Some(name) = &function.name {
                                read_only_methods.insert(name.name.clone());
                            }
                        }
                    }
                    SourceUnitPart::Using(using) => {
                        using_directives.push(using.list.clone());
                    }
                    _ => {}
                }
            }
        }

        let mut environment = Self {
            libraries: library_functions.keys().cloned().collect(),
            using_methods: HashMap::new(),
            storage_methods,
            read_only_methods,
        };

        for directive in using_directives {
            match directive {
                UsingList::Library(path) => {
                    if let Some(library) = path.identifiers.last() {
                        if let Some(functions) = library_functions.get(&library.name) {
                            for function in functions {
                                environment
                                    .using_methods
                                    .entry(function.clone())
                                    .or_insert_with(|| is_effectful_library_method(function));
                            }
                        }
                    }
                }
                UsingList::Functions(functions) => {
                    for function in functions {
                        if let Some(method) = function.path.identifiers.last() {
                            environment
                                .using_methods
                                .entry(method.name.clone())
                                .or_insert_with(|| is_effectful_library_method(&method.name));
                        }
                    }
                }
                UsingList::Error => {}
            }
        }

        environment
    }

    fn merge(&mut self, other: Self) {
        self.libraries.extend(other.libraries);
        self.storage_methods.extend(other.storage_methods);
        self.read_only_methods.extend(other.read_only_methods);
        for (method, effectful) in other.using_methods {
            self.using_methods
                .entry(method)
                .and_modify(|current| *current |= effectful)
                .or_insert(effectful);
        }
    }
}

#[derive(Debug, Clone)]
struct Suppression {
    line: usize,
    rules: Option<BTreeSet<String>>,
}

/// Everything the detectors need to know about one analyzed file.
pub struct AnalysisContext {
    pub path: PathBuf,
    pub source: String,
    pub source_unit: SourceUnit,
    pub contracts: Vec<ContractInfo>,
    pub state_variables: Vec<StateVariableInfo>,
    pub functions: Vec<FunctionInfo>,
    pub call_graph: CallGraph,
    pub workspace_index: Option<Arc<WorkspaceIndex>>,
    suppressions: Vec<Suppression>,
    external_env: ExternalCallEnvironment,
}

impl AnalysisContext {
    /// Builds the complete semantic model in four passes:
    /// declarations, function bodies, call graph, transitive properties.
    pub fn new(
        path: PathBuf,
        source: String,
        source_unit: SourceUnit,
        comments: Vec<Comment>,
    ) -> Self {
        Self::new_with_inheritance(path, source, source_unit, comments, HashMap::new())
    }

    /// Builds the model with base-contract declarations resolved by the
    /// workspace layer. Inherited state variables/modifiers participate in
    /// analysis, and inherited functions are available to the call graph.
    pub fn new_with_inheritance(
        path: PathBuf,
        source: String,
        source_unit: SourceUnit,
        comments: Vec<Comment>,
        inherited: HashMap<String, InheritedContract>,
    ) -> Self {
        Self::new_with_environment(
            path,
            source,
            source_unit,
            comments,
            inherited,
            ExternalCallEnvironment::default(),
            None,
        )
    }

    /// Full workspace constructor: inheritance plus cross-file library/using
    /// information and the project-wide cross-contract index.
    pub fn new_with_environment(
        path: PathBuf,
        source: String,
        source_unit: SourceUnit,
        comments: Vec<Comment>,
        inherited: HashMap<String, InheritedContract>,
        workspace_env: ExternalCallEnvironment,
        workspace_index: Option<Arc<WorkspaceIndex>>,
    ) -> Self {
        let suppressions = collect_suppressions(&source, &comments);
        let mut external_env =
            ExternalCallEnvironment::from_source_units(std::iter::once(&source_unit));
        external_env.merge(workspace_env);
        let mut context = Self {
            path,
            source,
            source_unit,
            contracts: Vec::new(),
            state_variables: Vec::new(),
            functions: Vec::new(),
            call_graph: CallGraph::default(),
            workspace_index,
            suppressions,
            external_env,
        };

        context.collect_declarations(&inherited);
        context.attach_cross_contract_calls();
        context.analyze_function_bodies();
        context.attribute_storage_pointer_writes();
        if context.workspace_index.is_none() {
            context.compute_local_taint_summaries();
        }
        context.apply_modifier_effects();
        context.build_call_graph();
        context.compute_transitive_semantics();
        context
    }

    /// Builds a finding and fills the file path from this context.
    pub fn finding(
        &self,
        rule_id: &'static str,
        title: impl Into<String>,
        severity: Severity,
        description: impl Into<String>,
        recommendation: impl Into<String>,
        loc: Loc,
    ) -> Finding {
        Finding::new(
            rule_id,
            title,
            severity,
            description,
            recommendation,
            loc,
            &self.source,
        )
        .with_file(&self.path)
    }

    /// Builds a secondary span in this file.
    pub fn related(&self, loc: Loc, message: impl Into<String>) -> RelatedSpan {
        let (byte_offset, byte_end) = source::loc_span(loc).unwrap_or((0, 0));
        let (line, column) = source::line_column(&self.source, byte_offset);
        let (end_line, end_column) = source::line_column(&self.source, byte_end);
        RelatedSpan {
            message: message.into(),
            line,
            column,
            end_line,
            end_column,
            byte_offset,
            byte_end,
        }
    }

    /// Returns true when the finding's line is covered by a
    /// `solguard-disable-next-line` comment. A directive without rule ids
    /// suppresses every rule; otherwise only the listed ids are suppressed.
    pub fn is_suppressed(&self, finding: &Finding) -> bool {
        let rule = finding.rule_id.to_ascii_uppercase();
        self.suppressions.iter().any(|suppression| {
            suppression.line == finding.line
                && suppression
                    .rules
                    .as_ref()
                    .map_or(true, |rules| rules.contains(&rule))
        })
    }

    pub fn contract(&self, index: usize) -> Option<&ContractInfo> {
        self.contracts.get(index)
    }

    pub fn state_variable(&self, contract: usize, name: &str) -> Option<&StateVariableInfo> {
        self.contracts
            .get(contract)?
            .state_variables
            .iter()
            .filter_map(|index| self.state_variables.get(*index))
            .find(|variable| variable.name == name)
    }

    pub fn function(&self, index: usize) -> Option<&FunctionInfo> {
        self.functions.get(index)
    }

    // -----------------------------------------------------------------------
    // Pass 1: declarations
    // -----------------------------------------------------------------------

    fn collect_declarations(&mut self, inherited: &HashMap<String, InheritedContract>) {
        let mut contracts = Vec::new();
        let mut state_variables = Vec::new();
        let mut functions = Vec::new();

        for part in &self.source_unit.0 {
            match part {
                SourceUnitPart::ContractDefinition(definition) => {
                    let contract_index = contracts.len();
                    let name = definition
                        .name
                        .as_ref()
                        .map(|identifier| identifier.name.clone())
                        .unwrap_or_else(|| format!("<anonymous_{contract_index}>"));
                    let kind = match definition.ty {
                        ContractTy::Contract(_) => ContractKind::Contract,
                        ContractTy::Abstract(_) => ContractKind::Abstract,
                        ContractTy::Interface(_) => ContractKind::Interface,
                        ContractTy::Library(_) => ContractKind::Library,
                    };
                    let bases = definition
                        .base
                        .iter()
                        .map(base_name)
                        .filter(|name| !name.is_empty())
                        .collect::<Vec<_>>();

                    let mut contract = ContractInfo {
                        name: name.clone(),
                        kind,
                        loc: definition.loc,
                        bases,
                        state_variables: Vec::new(),
                        functions: Vec::new(),
                    };
                    let mut state_names = HashSet::new();
                    let mut function_signatures = HashSet::new();

                    for contract_part in &definition.parts {
                        match contract_part {
                            ContractPart::VariableDefinition(variable) => {
                                if let Some(info) =
                                    state_variable_info(contract_index, &name, variable)
                                {
                                    if state_names.insert(info.name.clone()) {
                                        contract.state_variables.push(state_variables.len());
                                        state_variables.push(info);
                                    }
                                }
                            }
                            ContractPart::FunctionDefinition(function) => {
                                let index = functions.len();
                                let info = function_info(
                                    function,
                                    Some(contract_index),
                                    Some(name.clone()),
                                    false,
                                );
                                function_signatures.insert((info.name.clone(), info.params.len()));
                                functions.push(info);
                                contract.functions.push(index);
                            }
                            _ => {}
                        }
                    }

                    // Pull base-contract declarations resolved by the
                    // workspace. Local declarations always win on a name clash.
                    if let Some(bundle) = inherited.get(&name) {
                        for variable in &bundle.state_variables {
                            if let Some(info) = state_variable_info(contract_index, &name, variable)
                            {
                                if state_names.insert(info.name.clone()) {
                                    contract.state_variables.push(state_variables.len());
                                    state_variables.push(info);
                                }
                            }
                        }

                        for inherited_function in &bundle.functions {
                            if inherited_function.definition.ty == FunctionTy::Constructor {
                                continue;
                            }
                            let signature = (
                                inherited_function
                                    .definition
                                    .name
                                    .as_ref()
                                    .map(|identifier| identifier.name.clone())
                                    .unwrap_or_default(),
                                inherited_function.definition.params.len(),
                            );
                            if !function_signatures.insert(signature) {
                                continue;
                            }

                            let index = functions.len();
                            functions.push(function_info(
                                &inherited_function.definition,
                                Some(contract_index),
                                Some(inherited_function.origin_contract.clone()),
                                true,
                            ));
                            contract.functions.push(index);
                        }
                    }

                    contracts.push(contract);
                }
                SourceUnitPart::FunctionDefinition(function) => {
                    functions.push(function_info(function, None, None, false));
                }
                _ => {}
            }
        }

        self.contracts = contracts;
        self.state_variables = state_variables;
        self.functions = functions;
    }

    // -----------------------------------------------------------------------
    // Pass 2: per-function body semantics
    // -----------------------------------------------------------------------

    fn attach_cross_contract_calls(&mut self) {
        let Some(index) = self.workspace_index.clone() else {
            return;
        };
        for function in &mut self.functions {
            if function.inherited {
                continue;
            }
            function.cross_contract_calls = index.edges_for(&self.path, function.loc).to_vec();
            function.taint_summary = index
                .summary_for(&self.path, function.loc)
                .unwrap_or_default();
        }
    }

    fn compute_local_taint_summaries(&mut self) {
        let state_names = self
            .state_variables
            .iter()
            .map(|variable| variable.name.clone())
            .collect::<HashSet<_>>();
        let mut local = WorkspaceIndex::default();
        for function in &self.functions {
            let function_id = local.indexed_functions.len();
            let contract = function.contract_index.unwrap_or(0);
            local.indexed_functions.push(IndexedFunction {
                id: function_id,
                contract,
                name: function.name.clone(),
                display_name: function.display_name.clone(),
                file: self.path.clone(),
                loc: function.loc,
                line: source::loc_span(function.loc)
                    .map(|(start, _)| source::line_column(&self.source, start).0)
                    .unwrap_or(0),
                param_count: function.params.len(),
                direct_writes: function.writes_state.clone(),
                direct_external_calls: function.external_calls.len(),
                definition: function.definition.clone(),
                state_names: state_names.clone(),
                exposed: function.is_exposed(),
                cross_calls: Vec::new(),
                taint_summary: FuncTaintSummary::default(),
            });
            local.function_lookup.insert(
                (contract, function.name.clone(), function.params.len()),
                function_id,
            );
        }
        crate::taint::summarize_workspace(&mut local);
        for (function, indexed) in self.functions.iter_mut().zip(local.indexed_functions) {
            function.taint_summary = indexed.taint_summary;
        }
    }

    /// Adds writes performed through `storage` locals and library calls that
    /// take a storage pointer (e.g. `Pool.initialize(_getPool(id), ...)`).
    fn attribute_storage_pointer_writes(&mut self) {
        let discovered = self.storage_pointer_writes();
        for (index, writes) in discovered {
            let Some(function) = self.functions.get_mut(index) else {
                continue;
            };
            for (name, loc) in writes {
                function.writes_state.insert(name.clone());
                function.state_writes.push(StateAccess { name, loc });
            }
            function.state_writes.sort_by_key(|access| {
                source::loc_span(access.loc)
                    .map(|(start, _)| start)
                    .unwrap_or(usize::MAX)
            });
            function.state_writes.dedup_by(|left, right| {
                left.name == right.name && source::loc_span(left.loc) == source::loc_span(right.loc)
            });
        }
    }

    fn state_names_for(&self, contract: Option<usize>) -> HashSet<String> {
        self.state_variables
            .iter()
            .filter(|variable| Some(variable.contract_index) == contract)
            .map(|variable| variable.name.clone())
            .collect()
    }

    fn storage_pointer_writes(&self) -> HashMap<usize, Vec<(String, Loc)>> {
        let mut returning = HashMap::<(Option<usize>, String, usize), String>::new();
        for function in &self.functions {
            let Some(body) = function.body() else {
                continue;
            };
            let returns_storage = function.definition.returns.iter().any(|(_, parameter)| {
                parameter.as_ref().is_some_and(|parameter| {
                    matches!(parameter.storage, Some(StorageLocation::Storage(_)))
                })
            });
            if !returns_storage {
                continue;
            }
            let state_names = self.state_names_for(function.contract_index);
            let mut found = None;
            ast::for_each_statement(body, &mut |statement| {
                if let Statement::Return(_, Some(expression)) = statement {
                    if let Some(name) = storage_root(
                        expression,
                        &HashMap::new(),
                        &state_names,
                        &HashMap::new(),
                        function.contract_index,
                    ) {
                        found = Some(name);
                    }
                }
            });
            if let Some(name) = found {
                returning.insert(
                    (
                        function.contract_index,
                        function.name.clone(),
                        function.params.len(),
                    ),
                    name,
                );
            }
        }

        let mut storage_parameters = HashMap::<(Option<usize>, String, usize), Vec<usize>>::new();
        for function in &self.functions {
            if function.is_view_or_pure() {
                continue;
            }
            let indices = function
                .definition
                .params
                .iter()
                .enumerate()
                .filter_map(|(index, (_, parameter))| {
                    parameter
                        .as_ref()
                        .is_some_and(|parameter| {
                            matches!(parameter.storage, Some(StorageLocation::Storage(_)))
                        })
                        .then_some(index)
                })
                .collect::<Vec<_>>();
            if !indices.is_empty() {
                storage_parameters.insert(
                    (
                        function.contract_index,
                        function.name.clone(),
                        function.params.len(),
                    ),
                    indices,
                );
            }
        }

        let mut result = HashMap::new();
        for (index, function) in self.functions.iter().enumerate() {
            if function.is_view_or_pure() {
                continue;
            }
            let Some(body) = function.body() else {
                continue;
            };
            let state_names = self.state_names_for(function.contract_index);
            if state_names.is_empty() {
                continue;
            }
            let mut aliases = HashMap::<String, String>::new();
            // Two passes resolve storage aliases that point at other aliases.
            for _ in 0..2 {
                ast::for_each_statement(body, &mut |statement| match statement {
                    Statement::VariableDefinition(_, declaration, Some(initializer)) => {
                        if matches!(declaration.storage, Some(StorageLocation::Storage(_))) {
                            if let Some(name) =
                                declaration.name.as_ref().map(|name| name.name.clone())
                            {
                                if let Some(root) = storage_root(
                                    initializer,
                                    &aliases,
                                    &state_names,
                                    &returning,
                                    function.contract_index,
                                ) {
                                    aliases.insert(name, root);
                                }
                            }
                        }
                    }
                    Statement::Expression(_, Expression::Assign(_, left, right)) => {
                        if let Expression::Variable(identifier) = left.as_ref() {
                            if let Some(root) = storage_root(
                                right,
                                &aliases,
                                &state_names,
                                &returning,
                                function.contract_index,
                            ) {
                                aliases.insert(identifier.name.clone(), root);
                            }
                        }
                    }
                    _ => {}
                });
            }

            let mut writes = Vec::new();
            ast::for_each_statement(body, &mut |statement| {
                ast::for_each_statement_expression(statement, &mut |expression| {
                    collect_storage_writes(
                        expression,
                        &aliases,
                        &state_names,
                        &returning,
                        function.contract_index,
                        &self.external_env,
                        &storage_parameters,
                        &mut writes,
                    );
                });
            });
            if !writes.is_empty() {
                result.insert(index, writes);
            }
        }
        result
    }

    fn analyze_function_bodies(&mut self) {
        let signatures = self
            .functions
            .iter()
            .enumerate()
            .map(|(index, function)| FunctionSignature {
                index,
                contract_index: function.contract_index,
                name: function.name.clone(),
                param_count: function.params.len(),
                inherited: function.inherited,
            })
            .collect::<Vec<_>>();

        let mut state_maps = vec![HashMap::<String, bool>::new(); self.contracts.len()];
        for variable in &self.state_variables {
            state_maps[variable.contract_index].insert(variable.name.clone(), variable.is_mutable);
        }
        let free_state = HashMap::new();
        let external_env = self.external_env.clone();

        for index in 0..self.functions.len() {
            let definition = self.functions[index].definition.clone();
            let contract_index = self.functions[index].contract_index;
            let states = match contract_index {
                Some(contract_index) => &state_maps[contract_index],
                None => &free_state,
            };
            let locals = collect_local_names(&definition);
            let params = collect_params_only(&definition);

            let mut analyzer = FunctionAnalyzer {
                contract_index,
                states,
                params: &params,
                locals: &locals,
                signatures: &signatures,
                external_env: &external_env,
                semantics: FunctionSemantics::default(),
                loop_stack: Vec::new(),
                write_sites: HashSet::new(),
                auth_sites: HashSet::new(),
                msg_value_sites: HashSet::new(),
                in_yul_pop: false,
            };

            if let Some(body) = &definition.body {
                analyzer.statement(body);
            }

            self.functions[index].apply_semantics(analyzer.finish());
        }
    }

    /// Inherited/custom modifiers are not call-graph edges. Evaluate modifier
    /// bodies once, then apply their effects to every function that uses them.
    fn apply_modifier_effects(&mut self) {
        let mut effects = HashMap::<String, (bool, bool, bool)>::new();

        for function in &self.functions {
            if function.kind != FunctionTy::Modifier {
                continue;
            }
            let normalized = function.name.to_ascii_lowercase().replace(['_', '-'], "");
            let is_non_reentrant = function.has_non_reentrant
                || normalized.contains("nonreentrant")
                || normalized.contains("reentrancyguard");
            let is_auth = function.has_auth_check || looks_like_auth_name(&function.name);

            let entry = effects
                .entry(function.name.clone())
                .or_insert((false, false, false));
            entry.0 |= is_auth;
            entry.1 |= is_non_reentrant;
            entry.2 |= function.has_storage_reentrancy_guard;
        }

        for function in &mut self.functions {
            if function.kind == FunctionTy::Modifier {
                continue;
            }
            for modifier in &function.modifiers {
                if let Some((is_auth, is_non_reentrant, has_storage_guard)) = effects.get(modifier)
                {
                    function.has_auth_check |= *is_auth;
                    function.has_non_reentrant |= *is_non_reentrant;
                    function.has_storage_reentrancy_guard |= *has_storage_guard;
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Pass 3: call graph
    // -----------------------------------------------------------------------

    fn build_call_graph(&mut self) {
        let mut edges = vec![Vec::new(); self.functions.len()];
        for (caller, function) in self.functions.iter().enumerate() {
            for call in &function.internal_calls {
                if let Some(target) = call.target {
                    if !edges[caller].contains(&target) {
                        edges[caller].push(target);
                    }
                }
            }
        }

        let mut reverse_edges = vec![Vec::new(); self.functions.len()];
        for (caller, callees) in edges.iter().enumerate() {
            for callee in callees {
                if !reverse_edges[*callee].contains(&caller) {
                    reverse_edges[*callee].push(caller);
                }
            }
        }

        self.call_graph = CallGraph {
            edges,
            reverse_edges,
        };
    }

    // -----------------------------------------------------------------------
    // Pass 4: transitive writes, transitive msg.value, transitively reachable
    // authorization guards
    // -----------------------------------------------------------------------

    fn compute_transitive_semantics(&mut self) {
        let edges = self.call_graph.edges.clone();
        let direct_writes = self
            .functions
            .iter()
            .map(|function| (function.writes_state.clone(), function.state_writes.clone()))
            .collect::<Vec<_>>();
        let direct_msg = self
            .functions
            .iter()
            .map(|function| (function.uses_msg_value, function.msg_value_locs.clone()))
            .collect::<Vec<_>>();
        let direct_auth = self
            .functions
            .iter()
            .map(|function| function.has_auth_check)
            .collect::<Vec<_>>();
        let direct_yul_sstore = self
            .functions
            .iter()
            .map(|function| function.yul_sstore_locs.clone())
            .collect::<Vec<_>>();
        let direct_yul_tstore = self
            .functions
            .iter()
            .map(|function| function.yul_tstore_locs.clone())
            .collect::<Vec<_>>();

        for index in 0..self.functions.len() {
            let mut reachable = BTreeSet::new();
            let mut stack = vec![index];
            while let Some(function) = stack.pop() {
                if !reachable.insert(function) {
                    continue;
                }
                stack.extend(edges[function].iter().copied());
            }

            let mut writes = BTreeSet::new();
            let mut write_sites = Vec::new();
            let mut seen_write_sites = HashSet::new();
            let mut uses_msg_value = false;
            let mut msg_value_sites = Vec::new();
            let mut yul_sstore_locs = Vec::new();
            let mut yul_tstore_locs = Vec::new();
            let mut has_auth = direct_auth[index];

            for function in &reachable {
                let (function_writes, function_write_sites) = &direct_writes[*function];
                writes.extend(function_writes.iter().cloned());
                for access in function_write_sites {
                    let key = source::loc_span(access.loc)
                        .map(|(start, _)| start)
                        .unwrap_or(0);
                    if seen_write_sites.insert((access.name.clone(), key)) {
                        write_sites.push(access.clone());
                    }
                }

                let (function_msg, function_msg_sites) = &direct_msg[*function];
                uses_msg_value |= *function_msg;
                msg_value_sites.extend(function_msg_sites.iter().copied());
                yul_sstore_locs.extend(direct_yul_sstore[*function].iter().copied());
                yul_tstore_locs.extend(direct_yul_tstore[*function].iter().copied());

                if *function != index && direct_auth[*function] {
                    has_auth = true;
                }
            }

            write_sites.sort_by_key(|access| {
                source::loc_span(access.loc)
                    .map(|(start, _)| start)
                    .unwrap_or(usize::MAX)
            });
            msg_value_sites.sort_by_key(|loc| {
                source::loc_span(*loc)
                    .map(|(start, _)| start)
                    .unwrap_or(usize::MAX)
            });
            msg_value_sites.dedup();
            yul_sstore_locs.sort_by_key(|loc| {
                source::loc_span(*loc)
                    .map(|(start, _)| start)
                    .unwrap_or(usize::MAX)
            });
            yul_sstore_locs.dedup();
            yul_tstore_locs.sort_by_key(|loc| {
                source::loc_span(*loc)
                    .map(|(start, _)| start)
                    .unwrap_or(usize::MAX)
            });
            yul_tstore_locs.dedup();

            // Cross-contract effects are merged with the same cycle-safe
            // visited set used by the index traversal.
            if let Some(workspace) = &self.workspace_index {
                for call in &self.functions[index].cross_contract_calls {
                    let effects = workspace.transitive_effects(call.target_function_id);
                    writes.extend(effects.writes);
                }
            }

            let function = &mut self.functions[index];
            function.transitive_writes = writes;
            function.transitive_write_sites = write_sites;
            function.transitive_msg_value = uses_msg_value;
            function.transitive_msg_value_sites = msg_value_sites;
            function.transitive_yul_sstore_locs = yul_sstore_locs;
            function.transitive_yul_tstore_locs = yul_tstore_locs;
            function.has_auth_check = has_auth;
        }
    }
}

// ---------------------------------------------------------------------------
// Semantic extraction types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct FunctionSemantics {
    reads_state: BTreeSet<String>,
    writes_state: BTreeSet<String>,
    state_reads: Vec<StateAccess>,
    state_writes: Vec<StateAccess>,
    external_calls: Vec<ExternalCallInfo>,
    internal_calls: Vec<InternalCallInfo>,
    selfdestruct_calls: Vec<SelfdestructInfo>,
    has_auth_check: bool,
    auth_check_locs: Vec<Loc>,
    uses_msg_value: bool,
    msg_value_locs: Vec<Loc>,
    msg_value_in_loops: Vec<LoopUse>,
    loop_internal_calls: Vec<LoopCall>,
    yul_sstore_locs: Vec<Loc>,
    yul_tstore_locs: Vec<Loc>,
    yul_tload_locs: Vec<Loc>,
    has_storage_reentrancy_guard: bool,
}

struct FunctionSignature {
    index: usize,
    contract_index: Option<usize>,
    name: String,
    param_count: usize,
    inherited: bool,
}

// ---------------------------------------------------------------------------
// Function body analyzer
// ---------------------------------------------------------------------------

struct FunctionAnalyzer<'a> {
    contract_index: Option<usize>,
    states: &'a HashMap<String, bool>,
    params: &'a HashSet<String>,
    locals: &'a HashSet<String>,
    signatures: &'a [FunctionSignature],
    external_env: &'a ExternalCallEnvironment,
    semantics: FunctionSemantics,
    loop_stack: Vec<Loc>,
    write_sites: HashSet<(String, usize)>,
    auth_sites: HashSet<usize>,
    msg_value_sites: HashSet<usize>,
    in_yul_pop: bool,
}

impl FunctionAnalyzer<'_> {
    fn statement(&mut self, statement: &Statement) {
        match statement {
            Statement::Block { statements, .. } => {
                for statement in statements {
                    self.statement(statement);
                }
            }

            Statement::Assembly { block, .. } => {
                self.yul_block(block);
            }

            Statement::Args(_, args) => {
                for arg in args {
                    self.expression(&arg.expr);
                }
            }

            Statement::If(_, condition, then_branch, else_branch) => {
                self.note_auth_condition(condition);
                self.expression(condition);
                self.statement(then_branch);
                if let Some(else_branch) = else_branch {
                    self.statement(else_branch);
                }
            }

            Statement::While(_, condition, body) => {
                let loop_loc = condition.loc();
                self.loop_stack.push(loop_loc);
                self.note_auth_condition(condition);
                self.expression(condition);
                self.statement(body);
                self.loop_stack.pop();
            }

            Statement::DoWhile(_, body, condition) => {
                let loop_loc = condition.loc();
                self.loop_stack.push(loop_loc);
                self.statement(body);
                self.note_auth_condition(condition);
                self.expression(condition);
                self.loop_stack.pop();
            }

            Statement::For(_, init, condition, next, body) => {
                let loop_loc = condition
                    .as_deref()
                    .map(|condition| condition.loc())
                    .or_else(|| next.as_deref().map(|next| next.loc()))
                    .or_else(|| init.as_deref().map(|init| init.loc()))
                    .unwrap_or_else(|| statement.loc());
                self.loop_stack.push(loop_loc);
                if let Some(init) = init {
                    self.statement(init);
                }
                if let Some(condition) = condition {
                    self.note_auth_condition(condition);
                    self.expression(condition);
                }
                if let Some(next) = next {
                    self.expression(next);
                }
                if let Some(body) = body {
                    self.statement(body);
                }
                self.loop_stack.pop();
            }

            Statement::Expression(_, expression) => self.expression(expression),

            Statement::VariableDefinition(_, _, Some(initializer)) => {
                self.expression(initializer);
            }

            Statement::Return(_, Some(expression)) => self.expression(expression),

            Statement::Revert(_, _, args) => {
                for arg in args {
                    self.expression(arg);
                }
            }

            Statement::RevertNamedArgs(_, _, args) => {
                for arg in args {
                    self.expression(&arg.expr);
                }
            }

            Statement::Emit(_, expression) => self.expression(expression),

            Statement::Try(_, expression, returns, catches) => {
                self.expression(expression);
                if let Some((_, body)) = returns {
                    self.statement(body);
                }
                for catch in catches {
                    match catch {
                        CatchClause::Simple(_, _, body) | CatchClause::Named(_, _, _, body) => {
                            self.statement(body);
                        }
                    }
                }
            }

            Statement::VariableDefinition(_, _, None)
            | Statement::Return(_, None)
            | Statement::Continue(_)
            | Statement::Break(_)
            | Statement::Error(_) => {}
        }
    }

    // -----------------------------------------------------------------------
    // Yul / inline assembly
    // -----------------------------------------------------------------------

    fn yul_block(&mut self, block: &YulBlock) {
        for statement in &block.statements {
            self.yul_statement(statement);
        }
    }

    fn yul_statement(&mut self, statement: &YulStatement) {
        match statement {
            YulStatement::Assign(_, _, value) => self.yul_expression(value, false),
            YulStatement::VariableDeclaration(_, _, Some(value)) => {
                self.yul_expression(value, false);
            }
            YulStatement::If(_, condition, block) => {
                self.yul_expression(condition, false);
                self.yul_block(block);
            }
            YulStatement::For(yul_for) => {
                self.loop_stack.push(yul_for.loc);
                self.yul_block(&yul_for.init_block);
                self.yul_expression(&yul_for.condition, false);
                self.yul_block(&yul_for.post_block);
                self.yul_block(&yul_for.execution_block);
                self.loop_stack.pop();
            }
            YulStatement::Switch(yul_switch) => {
                self.yul_expression(&yul_switch.condition, false);
                for case in &yul_switch.cases {
                    match case {
                        YulSwitchOptions::Case(_, value, block) => {
                            self.yul_expression(value, false);
                            self.yul_block(block);
                        }
                        YulSwitchOptions::Default(_, block) => self.yul_block(block),
                    }
                }
                if let Some(YulSwitchOptions::Default(_, block)) = &yul_switch.default {
                    self.yul_block(block);
                }
            }
            YulStatement::Block(block) => self.yul_block(block),
            YulStatement::FunctionDefinition(function) => self.yul_block(&function.body),
            YulStatement::FunctionCall(call) => {
                self.yul_call(call, true);
            }
            YulStatement::VariableDeclaration(_, _, None)
            | YulStatement::Leave(_)
            | YulStatement::Break(_)
            | YulStatement::Continue(_)
            | YulStatement::Error(_) => {}
        }
    }

    fn yul_expression(&mut self, expression: &YulExpression, result_ignored: bool) {
        match expression {
            YulExpression::FunctionCall(call) => self.yul_call(call, result_ignored),
            YulExpression::SuffixAccess(_, base, _) => self.yul_expression(base, false),
            _ => {}
        }
    }

    fn yul_call(&mut self, call: &YulFunctionCall, result_ignored: bool) {
        let name = call.id.name.as_str();

        if name == "pop" {
            if let Some(first) = call.arguments.first() {
                let previous = self.in_yul_pop;
                self.in_yul_pop = true;
                self.yul_expression(first, true);
                self.in_yul_pop = previous;
            }
            return;
        }

        match name {
            "call" | "callcode" | "delegatecall" | "staticcall" => {
                let kind = external_call_kind(name);
                let (target, is_parameter, is_mutable_state, is_caller) = call
                    .arguments
                    .get(1)
                    .map(|argument| self.yul_target_info(argument))
                    .unwrap_or_default();
                let transfers_eth = name == "call"
                    && call
                        .arguments
                        .get(2)
                        .is_some_and(|value| !is_yul_zero(value));

                self.semantics.external_calls.push(ExternalCallInfo {
                    method: name.to_owned(),
                    loc: call.loc,
                    kind,
                    transfers_eth,
                    target,
                    target_is_parameter: is_parameter,
                    target_is_mutable_state: is_mutable_state,
                    target_is_caller: is_caller,
                    is_read_only_call: name == "staticcall",
                    yul_target_is_precompile: name == "staticcall"
                        && call.arguments.get(1).is_some_and(is_yul_precompile_address),
                    yul: true,
                    result_ignored,
                    yul_result_popped: self.in_yul_pop,
                });
            }
            "selfdestruct" => {
                let (target, is_parameter, is_mutable_state, is_caller) = call
                    .arguments
                    .first()
                    .map(|argument| self.yul_target_info(argument))
                    .unwrap_or_default();
                self.semantics.selfdestruct_calls.push(SelfdestructInfo {
                    loc: call.loc,
                    target,
                    target_is_parameter: is_parameter,
                    target_is_mutable_state: is_mutable_state,
                    target_is_caller: is_caller,
                    yul: true,
                });
            }
            "callvalue" => self.record_msg_value(call.loc),
            "sstore" => self.semantics.yul_sstore_locs.push(call.loc),
            "tstore" => self.semantics.yul_tstore_locs.push(call.loc),
            "tload" => self.semantics.yul_tload_locs.push(call.loc),
            _ => {}
        }

        for argument in &call.arguments {
            self.yul_expression(argument, false);
        }
    }

    fn yul_target_info(&self, expression: &YulExpression) -> (Option<String>, bool, bool, bool) {
        let name = yul_root_identifier(expression);
        let is_parameter = name
            .as_deref()
            .is_some_and(|name| self.params.contains(name));
        let is_mutable_state = name
            .as_deref()
            .is_some_and(|name| self.states.get(name).is_some_and(|is_mutable| *is_mutable));
        (
            yul_expression_label(expression),
            is_parameter,
            is_mutable_state,
            yul_contains_call(expression, "caller"),
        )
    }

    fn expression(&mut self, expression: &Expression) {
        if is_msg_value(expression) {
            self.record_msg_value(expression.loc());
        }
        match expression {
            Expression::Assign(_, left, right) => {
                self.write_target(left);
                self.expression(right);
            }

            Expression::AssignOr(_, left, right)
            | Expression::AssignAnd(_, left, right)
            | Expression::AssignXor(_, left, right)
            | Expression::AssignShiftLeft(_, left, right)
            | Expression::AssignShiftRight(_, left, right)
            | Expression::AssignAdd(_, left, right)
            | Expression::AssignSubtract(_, left, right)
            | Expression::AssignMultiply(_, left, right)
            | Expression::AssignDivide(_, left, right)
            | Expression::AssignModulo(_, left, right) => {
                self.write_target(left);
                self.expression(left);
                self.expression(right);
            }

            Expression::PreIncrement(_, inner)
            | Expression::PreDecrement(_, inner)
            | Expression::PostIncrement(_, inner)
            | Expression::PostDecrement(_, inner) => {
                self.write_target(inner);
                self.expression(inner);
            }

            Expression::Delete(_, inner) => self.write_target(inner),

            Expression::MemberAccess(_, base, member) if is_this(base) => {
                if self.is_state_name(&member.name) {
                    self.add_read(&member.name, expression.loc());
                }
            }

            Expression::FunctionCall(loc, callee, args) => {
                self.call(*loc, callee, args);
            }

            Expression::FunctionCallBlock(_, callee, block) => {
                self.expression(callee);
                if let Statement::Args(_, args) = block.as_ref() {
                    for arg in args {
                        self.expression(&arg.expr);
                    }
                }
            }

            Expression::NamedFunctionCall(_, callee, args) => {
                self.expression(callee);
                for arg in args {
                    self.expression(&arg.expr);
                }
            }

            Expression::Variable(identifier) => {
                if self.is_state_name(&identifier.name) {
                    self.add_read(&identifier.name, expression.loc());
                }
            }

            _ => {
                ast::for_each_expr_child(expression, &mut |child| self.expression(child));
            }
        }
    }

    fn call(&mut self, loc: Loc, callee: &Expression, args: &[Expression]) {
        let shape = call_shape(callee);

        if let (Some(base), Some(member)) = (shape.base, shape.member) {
            let method = member.name.as_str();

            if method == "push" || method == "pop" {
                self.write_target(base);
            } else if is_variable_named(base, "super") {
                if let Some(target) = self.resolve_super(method, args.len()) {
                    let call = InternalCallInfo {
                        name: method.to_owned(),
                        loc,
                        arg_count: args.len(),
                        target: Some(target),
                    };
                    if let Some(loop_loc) = self.loop_stack.first().copied() {
                        self.semantics.loop_internal_calls.push(LoopCall {
                            loop_loc,
                            call: call.clone(),
                        });
                    }
                    self.semantics.internal_calls.push(call);
                }
            } else {
                let library_effect = self.library_call_effect(base, method);
                let is_external =
                    library_effect.unwrap_or_else(|| !is_builtin_member_call(base, method));

                if is_external {
                    let target = self.classify_target(base);
                    let kind = external_call_kind(method);
                    let transfers_eth = kind == ExternalCallKind::Send
                        || kind == ExternalCallKind::Transfer
                        || shape.options.is_some_and(call_options_transfer_value);

                    self.semantics.external_calls.push(ExternalCallInfo {
                        method: method.to_owned(),
                        loc,
                        kind,
                        transfers_eth,
                        target: target.label,
                        target_is_parameter: target.is_parameter,
                        target_is_mutable_state: target.is_mutable_state,
                        target_is_caller: target.is_caller,
                        is_read_only_call: kind == ExternalCallKind::StaticCall
                            || self.external_env.read_only_methods.contains(method)
                            || is_known_read_only_method(method),
                        yul_target_is_precompile: false,
                        yul: false,
                        result_ignored: false,
                        yul_result_popped: false,
                    });
                }

                self.expression(base);
            }
        } else if let Some(identifier) = shape.simple {
            match identifier.name.as_str() {
                "require" | "assert" => {
                    if let Some(condition) = args.first() {
                        self.note_auth_condition(condition);
                    }
                }
                "selfdestruct" | "suicide" => {
                    let target = args
                        .first()
                        .map(|arg| self.classify_target(arg))
                        .unwrap_or_default();
                    self.semantics.selfdestruct_calls.push(SelfdestructInfo {
                        loc,
                        target: target.label,
                        target_is_parameter: target.is_parameter,
                        target_is_mutable_state: target.is_mutable_state,
                        target_is_caller: target.is_caller,
                        yul: false,
                    });
                }
                name => {
                    if let Some(target) = self.resolve_internal(name, args.len()) {
                        let call = InternalCallInfo {
                            name: name.to_owned(),
                            loc,
                            arg_count: args.len(),
                            target: Some(target),
                        };
                        if let Some(loop_loc) = self.loop_stack.first().copied() {
                            self.semantics.loop_internal_calls.push(LoopCall {
                                loop_loc,
                                call: call.clone(),
                            });
                        }
                        self.semantics.internal_calls.push(call);
                    } else if looks_like_auth_name(name) {
                        self.note_auth(loc);
                    }
                }
            }
        } else {
            // Dynamic callee (conditional expression, function pointer, ...).
            self.expression(callee);
        }

        for arg in args {
            self.expression(arg);
        }
        if let Some(options) = shape.options {
            for option in options {
                self.expression(&option.expr);
            }
        }
    }

    fn write_target(&mut self, expression: &Expression) {
        match expression {
            Expression::Parenthesis(_, inner) => self.write_target(inner),
            Expression::List(_, parameters) => {
                for (_, parameter) in parameters {
                    if let Some(parameter) = parameter {
                        self.write_target(&parameter.ty);
                    }
                }
            }
            Expression::Variable(identifier) => {
                if self.is_state_name(&identifier.name) {
                    self.add_write(&identifier.name, expression.loc());
                }
            }
            Expression::ArraySubscript(_, base, index) => {
                if self.is_state_lvalue(expression) {
                    self.add_write_from_lvalue(expression);
                } else {
                    self.expression(base);
                }
                self.visit_indexes(base);
                if let Some(index) = index {
                    self.expression(index);
                }
            }
            Expression::ArraySlice(_, base, start, end) => {
                if self.is_state_lvalue(expression) {
                    self.add_write_from_lvalue(expression);
                } else {
                    self.expression(base);
                }
                self.visit_indexes(base);
                if let Some(start) = start {
                    self.expression(start);
                }
                if let Some(end) = end {
                    self.expression(end);
                }
            }
            Expression::MemberAccess(_, base, _) => {
                if self.is_state_lvalue(expression) {
                    self.add_write_from_lvalue(expression);
                    self.visit_indexes(base);
                } else {
                    self.expression(expression);
                }
            }
            _ => {
                if self.is_state_lvalue(expression) {
                    self.add_write_from_lvalue(expression);
                } else {
                    self.expression(expression);
                }
            }
        }
    }

    fn visit_indexes(&mut self, expression: &Expression) {
        match expression {
            Expression::ArraySubscript(_, base, index) => {
                self.visit_indexes(base);
                if let Some(index) = index {
                    self.expression(index);
                }
            }
            Expression::ArraySlice(_, base, start, end) => {
                self.visit_indexes(base);
                if let Some(start) = start {
                    self.expression(start);
                }
                if let Some(end) = end {
                    self.expression(end);
                }
            }
            Expression::MemberAccess(_, base, _) => self.visit_indexes(base),
            Expression::Parenthesis(_, inner) => self.visit_indexes(inner),
            _ => {}
        }
    }

    fn is_state_lvalue(&self, expression: &Expression) -> bool {
        self.state_lvalue_name(expression).is_some()
    }

    fn state_lvalue_name(&self, expression: &Expression) -> Option<String> {
        match expression {
            Expression::Variable(identifier) => self
                .is_state_name(&identifier.name)
                .then(|| identifier.name.clone()),
            Expression::MemberAccess(_, base, member) => {
                if is_this(base) {
                    self.is_state_name(&member.name)
                        .then(|| member.name.clone())
                } else {
                    self.state_lvalue_name(base)
                }
            }
            Expression::ArraySubscript(_, base, _)
            | Expression::ArraySlice(_, base, _, _)
            | Expression::Parenthesis(_, base) => self.state_lvalue_name(base),
            _ => None,
        }
    }

    fn add_write_from_lvalue(&mut self, expression: &Expression) {
        if let Some(name) = self.state_lvalue_name(expression) {
            self.add_write(&name, expression.loc());
        }
    }

    fn add_write(&mut self, name: &str, loc: Loc) {
        // `constant` and `immutable` variables are not mutable state. The
        // compiler rejects writes to them, but keeping them out here makes the
        // semantic model honest even for malformed/in-development sources.
        if !self.states.get(name).copied().unwrap_or(false) {
            return;
        }
        self.semantics.writes_state.insert(name.to_owned());
        let key = source::loc_span(loc).map(|(start, _)| start).unwrap_or(0);
        if self.write_sites.insert((name.to_owned(), key)) {
            self.semantics.state_writes.push(StateAccess {
                name: name.to_owned(),
                loc,
            });
        }
    }

    fn add_read(&mut self, name: &str, loc: Loc) {
        self.semantics.reads_state.insert(name.to_owned());
        self.semantics.state_reads.push(StateAccess {
            name: name.to_owned(),
            loc,
        });
    }

    fn is_state_name(&self, name: &str) -> bool {
        self.states.contains_key(name) && !self.locals.contains(name)
    }

    fn library_call_effect(&self, base: &Expression, method: &str) -> Option<bool> {
        if let Some(effectful) = self.external_env.using_methods.get(method) {
            return Some(*effectful);
        }

        let root = root_identifier(base)?;
        if self.external_env.libraries.contains(&root) {
            return Some(is_effectful_library_method(method));
        }

        // A bare upper-case receiver such as `ECDSA.recover` or `Math.min`
        // is a library/type-level call. If the vendored library source was not
        // parsed (missing remapping, generated dependency, ...), still do not
        // report it as an external interaction. Known effectful helpers such
        // as `SafeERC20.safeTransfer` remain external.
        if root
            .chars()
            .next()
            .is_some_and(|character| character.is_ascii_uppercase())
            && !self.params.contains(&root)
            && !self.locals.contains(&root)
            && !self.states.contains_key(&root)
        {
            return Some(is_effectful_library_method(method));
        }

        None
    }

    fn note_auth_condition(&mut self, condition: &Expression) {
        if condition_has_auth(condition) {
            self.note_auth(condition.loc());
        }
    }

    fn note_auth(&mut self, loc: Loc) {
        self.semantics.has_auth_check = true;
        let key = source::loc_span(loc).map(|(start, _)| start).unwrap_or(0);
        if self.auth_sites.insert(key) {
            self.semantics.auth_check_locs.push(loc);
        }
    }

    fn record_msg_value(&mut self, loc: Loc) {
        self.semantics.uses_msg_value = true;
        let key = source::loc_span(loc).map(|(start, _)| start).unwrap_or(0);
        if self.msg_value_sites.insert(key) {
            self.semantics.msg_value_locs.push(loc);
        }
        if let Some(loop_loc) = self.loop_stack.first().copied() {
            self.semantics.msg_value_in_loops.push(LoopUse {
                loop_loc,
                value_loc: loc,
            });
        }
    }

    fn resolve_internal(&self, name: &str, arg_count: usize) -> Option<usize> {
        let mut fallback = None;
        for signature in self.signatures {
            if signature.contract_index == self.contract_index && signature.name == name {
                if signature.param_count == arg_count {
                    return Some(signature.index);
                }
                fallback.get_or_insert(signature.index);
            }
        }
        fallback
    }

    fn resolve_super(&self, name: &str, arg_count: usize) -> Option<usize> {
        let mut fallback = None;
        for signature in self.signatures {
            if signature.contract_index != self.contract_index
                || !signature.inherited
                || signature.name != name
            {
                continue;
            }
            if signature.param_count == arg_count {
                return Some(signature.index);
            }
            fallback.get_or_insert(signature.index);
        }
        fallback
    }

    fn classify_target(&self, target: &Expression) -> TargetInfo {
        let name = root_identifier(target);
        let label = target_label(target).or_else(|| name.clone());
        let is_parameter = name
            .as_deref()
            .is_some_and(|name| self.params.contains(name));
        let is_mutable_state = name
            .as_deref()
            .is_some_and(|name| self.states.get(name).is_some_and(|is_mutable| *is_mutable));
        TargetInfo {
            label,
            is_parameter,
            is_mutable_state,
            is_caller: contains_msg_sender(target),
        }
    }

    fn finish(mut self) -> FunctionSemantics {
        self.semantics.has_storage_reentrancy_guard = storage_reentrancy_guard(&self.semantics);
        self.semantics
    }
}

#[derive(Debug, Default)]
struct TargetInfo {
    /// Full human-readable target (`msg.sender`, `impls[...]`, ...).
    label: Option<String>,
    is_parameter: bool,
    is_mutable_state: bool,
    is_caller: bool,
}

/// Recognizes a storage-based reentrancy guard in a function/modifier body:
/// a lock variable is read before the first write, written before an external
/// interaction, and written again afterwards. Modifier bodies have no direct
/// external call, so the two writes plus the guard read are sufficient.
fn storage_reentrancy_guard(semantics: &FunctionSemantics) -> bool {
    let mut writes = HashMap::<&str, Vec<usize>>::new();
    for access in &semantics.state_writes {
        if let Some((start, _)) = source::loc_span(access.loc) {
            writes.entry(access.name.as_str()).or_default().push(start);
        }
    }
    let calls = semantics
        .external_calls
        .iter()
        .filter_map(|call| source::loc_span(call.loc).map(|(start, _)| start))
        .collect::<Vec<_>>();

    for (name, starts) in writes {
        if starts.len() < 2 {
            continue;
        }
        let first = *starts.iter().min().unwrap_or(&0);
        let guarded = semantics
            .state_reads
            .iter()
            .filter(|read| read.name == name)
            .filter_map(|read| source::loc_span(read.loc).map(|(start, _)| start))
            .any(|start| start < first);
        if !guarded {
            continue;
        }
        if calls.is_empty() {
            return true;
        }
        for call in &calls {
            if starts.iter().any(|start| start < call) && starts.iter().any(|start| start > call) {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Declaration helpers
// ---------------------------------------------------------------------------

fn function_info(
    definition: &FunctionDefinition,
    contract_index: Option<usize>,
    contract_name: Option<String>,
    inherited: bool,
) -> FunctionInfo {
    let modifiers = definition
        .attributes
        .iter()
        .filter_map(|attribute| match attribute {
            FunctionAttribute::BaseOrModifier(_, base) => Some(base_name(base)),
            _ => None,
        })
        .filter(|name| !name.is_empty())
        .collect::<Vec<_>>();

    let name = definition
        .name
        .as_ref()
        .map(|identifier| identifier.name.clone())
        .unwrap_or_else(|| match definition.ty {
            FunctionTy::Constructor => "constructor".to_owned(),
            FunctionTy::Fallback => "fallback".to_owned(),
            FunctionTy::Receive => "receive".to_owned(),
            FunctionTy::Modifier => "modifier".to_owned(),
            FunctionTy::Function => "function".to_owned(),
        });
    let display_name = match &contract_name {
        Some(contract) => format!("{contract}.{name}"),
        None => name.clone(),
    };

    let params = definition
        .params
        .iter()
        .filter_map(|(_, parameter)| parameter.as_ref())
        .map(parameter_info)
        .collect::<Vec<_>>();

    let has_non_reentrant = modifiers.iter().any(|modifier| {
        let normalized = modifier.to_ascii_lowercase().replace(['_', '-'], "");
        normalized.contains("nonreentrant") || normalized.contains("reentrancyguard")
    });
    let has_auth_modifier = modifiers
        .iter()
        .any(|modifier| looks_like_auth_name(modifier));

    FunctionInfo {
        contract_index,
        contract_name,
        name,
        display_name,
        kind: definition.ty,
        visibility: function_visibility(definition),
        mutability: function_mutability(definition),
        modifiers,
        params,
        loc: definition.loc,
        definition: definition.clone(),
        inherited,
        reads_state: BTreeSet::new(),
        writes_state: BTreeSet::new(),
        state_reads: Vec::new(),
        state_writes: Vec::new(),
        external_calls: Vec::new(),
        internal_calls: Vec::new(),
        selfdestruct_calls: Vec::new(),
        cross_contract_calls: Vec::new(),
        taint_summary: FuncTaintSummary::default(),
        has_auth_check: has_auth_modifier,
        auth_check_locs: Vec::new(),
        has_non_reentrant,
        has_storage_reentrancy_guard: false,
        uses_msg_value: false,
        msg_value_locs: Vec::new(),
        msg_value_in_loops: Vec::new(),
        loop_internal_calls: Vec::new(),
        yul_sstore_locs: Vec::new(),
        yul_tstore_locs: Vec::new(),
        yul_tload_locs: Vec::new(),
        transitive_writes: BTreeSet::new(),
        transitive_write_sites: Vec::new(),
        transitive_msg_value: false,
        transitive_msg_value_sites: Vec::new(),
        transitive_yul_sstore_locs: Vec::new(),
        transitive_yul_tstore_locs: Vec::new(),
    }
}

fn state_variable_info(
    contract_index: usize,
    contract_name: &str,
    variable: &VariableDefinition,
) -> Option<StateVariableInfo> {
    let name = variable.name.as_ref()?.name.clone();
    let mut visibility = VariableVisibility::Internal;
    let mut is_constant = false;
    let mut is_immutable = false;

    for attribute in &variable.attrs {
        match attribute {
            VariableAttribute::Visibility(value) => {
                visibility = match value {
                    Visibility::Public(_) | Visibility::External(_) => VariableVisibility::Public,
                    Visibility::Private(_) => VariableVisibility::Private,
                    Visibility::Internal(_) => VariableVisibility::Internal,
                };
            }
            VariableAttribute::Constant(_) => is_constant = true,
            VariableAttribute::Immutable(_) => is_immutable = true,
            _ => {}
        }
    }

    Some(StateVariableInfo {
        contract_index,
        contract_name: contract_name.to_owned(),
        name,
        type_name: render_type(&variable.ty),
        visibility,
        is_constant,
        is_immutable,
        is_mutable: !is_constant && !is_immutable,
        loc: variable.loc,
    })
}

fn parameter_info(parameter: &Parameter) -> ParameterInfo {
    ParameterInfo {
        name: parameter
            .name
            .as_ref()
            .map(|identifier| identifier.name.clone()),
        type_name: render_type(&parameter.ty),
        loc: parameter.loc,
    }
}

fn function_visibility(function: &FunctionDefinition) -> FunctionVisibility {
    for attribute in &function.attributes {
        if let FunctionAttribute::Visibility(visibility) = attribute {
            return match visibility {
                Visibility::Public(_) => FunctionVisibility::Public,
                Visibility::External(_) => FunctionVisibility::External,
                Visibility::Internal(_) => FunctionVisibility::Internal,
                Visibility::Private(_) => FunctionVisibility::Private,
            };
        }
    }
    FunctionVisibility::Public
}

fn function_mutability(function: &FunctionDefinition) -> StateMutability {
    for attribute in &function.attributes {
        if let FunctionAttribute::Mutability(mutability) = attribute {
            return match mutability {
                Mutability::Pure(_) => StateMutability::Pure,
                Mutability::View(_) | Mutability::Constant(_) => StateMutability::View,
                Mutability::Payable(_) => StateMutability::Payable,
            };
        }
    }
    StateMutability::NonPayable
}

fn base_name(base: &Base) -> String {
    base.name
        .identifiers
        .last()
        .map(|identifier| identifier.name.clone())
        .unwrap_or_default()
}

fn collect_params_only(function: &FunctionDefinition) -> HashSet<String> {
    let mut names = HashSet::new();
    for (_, parameter) in &function.params {
        if let Some(parameter) = parameter {
            if let Some(identifier) = &parameter.name {
                names.insert(identifier.name.clone());
            }
        }
    }
    names
}

fn collect_local_names(function: &FunctionDefinition) -> HashSet<String> {
    let mut names = HashSet::new();
    for (_, parameter) in function.params.iter().chain(function.returns.iter()) {
        if let Some(parameter) = parameter {
            if let Some(identifier) = &parameter.name {
                names.insert(identifier.name.clone());
            }
        }
    }
    if let Some(body) = &function.body {
        ast::for_each_statement(body, &mut |statement| {
            match statement {
                Statement::VariableDefinition(_, declaration, _) => {
                    if let Some(identifier) = &declaration.name {
                        names.insert(identifier.name.clone());
                    }
                }
                Statement::Try(_, _, Some((returns, _)), catches) => {
                    for (_, parameter) in returns {
                        if let Some(parameter) = parameter {
                            if let Some(identifier) = &parameter.name {
                                names.insert(identifier.name.clone());
                            }
                        }
                    }
                    for catch in catches {
                        match catch {
                            CatchClause::Simple(_, Some(parameter), _)
                            | CatchClause::Named(_, _, parameter, _) => {
                                if let Some(identifier) = &parameter.name {
                                    names.insert(identifier.name.clone());
                                }
                            }
                            CatchClause::Simple(_, None, _) => {}
                        }
                    }
                }
                _ => {}
            }
            collect_tuple_names(statement, &mut names);
        });
    }
    names
}

fn collect_tuple_names(statement: &Statement, names: &mut HashSet<String>) {
    let mut visit = |expression: &Expression| collect_tuple_names_expr(expression, names);
    match statement {
        Statement::If(_, condition, _, _) => visit(condition),
        Statement::While(_, condition, _) => visit(condition),
        Statement::DoWhile(_, _, condition) => visit(condition),
        Statement::For(_, _, condition, next, _) => {
            if let Some(condition) = condition {
                visit(condition);
            }
            if let Some(next) = next {
                visit(next);
            }
        }
        Statement::Expression(_, expression) => visit(expression),
        Statement::VariableDefinition(_, _, Some(initializer)) => visit(initializer),
        Statement::Return(_, Some(expression)) => visit(expression),
        Statement::Revert(_, _, args) => {
            for arg in args {
                visit(arg);
            }
        }
        Statement::RevertNamedArgs(_, _, args) => {
            for arg in args {
                visit(&arg.expr);
            }
        }
        Statement::Emit(_, expression) => visit(expression),
        Statement::Try(_, expression, _, _) => visit(expression),
        Statement::Args(_, args) => {
            for arg in args {
                visit(&arg.expr);
            }
        }
        _ => {}
    }
}

fn collect_tuple_names_expr(expression: &Expression, names: &mut HashSet<String>) {
    if let Expression::List(_, parameters) = expression {
        for (_, parameter) in parameters {
            if let Some(parameter) = parameter {
                if let Some(identifier) = &parameter.name {
                    names.insert(identifier.name.clone());
                }
            }
        }
    }
    ast::for_each_expr_child(expression, &mut |child| {
        collect_tuple_names_expr(child, names)
    });
}

// ---------------------------------------------------------------------------
// Expression helpers
// ---------------------------------------------------------------------------

struct CallShape<'a> {
    base: Option<&'a Expression>,
    member: Option<&'a Identifier>,
    options: Option<&'a [solang_parser::pt::NamedArgument]>,
    simple: Option<&'a Identifier>,
}

fn call_shape(expression: &Expression) -> CallShape<'_> {
    match expression {
        Expression::MemberAccess(_, base, member) => CallShape {
            base: Some(base),
            member: Some(member),
            options: None,
            simple: None,
        },
        Expression::FunctionCallBlock(_, inner, block) => {
            let mut shape = call_shape(inner);
            if let Statement::Args(_, args) = block.as_ref() {
                shape.options = Some(args);
            }
            shape
        }
        Expression::Parenthesis(_, inner) => call_shape(inner),
        Expression::Variable(identifier) => CallShape {
            base: None,
            member: None,
            options: None,
            simple: Some(identifier),
        },
        _ => CallShape {
            base: None,
            member: None,
            options: None,
            simple: None,
        },
    }
}

fn call_options_transfer_value(options: &[solang_parser::pt::NamedArgument]) -> bool {
    options.iter().any(|option| option.name.name == "value")
}

fn external_call_kind(method: &str) -> ExternalCallKind {
    match method {
        "delegatecall" => ExternalCallKind::DelegateCall,
        "staticcall" => ExternalCallKind::StaticCall,
        "send" => ExternalCallKind::Send,
        "transfer" => ExternalCallKind::Transfer,
        "call" | "callcode" => ExternalCallKind::LowLevel,
        _ => ExternalCallKind::ContractCall,
    }
}

fn is_builtin_member_call(base: &Expression, method: &str) -> bool {
    if matches!(method, "push" | "pop" | "wrap" | "unwrap") {
        return true;
    }
    match base {
        Expression::Variable(identifier) => matches!(
            identifier.name.as_str(),
            "abi" | "type" | "string" | "bytes" | "super"
        ),
        Expression::Parenthesis(_, inner) => is_builtin_member_call(inner, method),
        _ => false,
    }
}

fn root_identifier(expression: &Expression) -> Option<String> {
    match expression {
        Expression::Variable(identifier) => Some(identifier.name.clone()),
        Expression::Parenthesis(_, inner) | Expression::ArraySubscript(_, inner, _) => {
            root_identifier(inner)
        }
        Expression::ArraySlice(_, inner, _, _) => root_identifier(inner),
        Expression::MemberAccess(_, base, _) => {
            if is_this(base) {
                None
            } else {
                root_identifier(base)
            }
        }
        Expression::FunctionCall(_, callee, args)
            if args.len() == 1 && is_address_cast_callee(callee) =>
        {
            root_identifier(&args[0])
        }
        _ => None,
    }
}

/// Full receiver text for diagnostics, e.g. `msg.sender` or `implementations[0]`.
fn target_label(expression: &Expression) -> Option<String> {
    match expression {
        Expression::Variable(identifier) => Some(identifier.name.clone()),
        Expression::Parenthesis(_, inner) => target_label(inner),
        Expression::ArraySubscript(_, base, _) => Some(format!("{}[...]", target_label(base)?)),
        Expression::ArraySlice(_, base, _, _) => Some(format!("{}[...]", target_label(base)?)),
        Expression::MemberAccess(_, base, member) => {
            Some(format!("{}.{}", target_label(base)?, member.name))
        }
        Expression::FunctionCall(_, callee, args)
            if args.len() == 1 && is_address_cast_callee(callee) =>
        {
            target_label(&args[0])
        }
        _ => None,
    }
}

fn is_this(expression: &Expression) -> bool {
    is_variable_named(expression, "this")
}

fn is_address_cast_callee(expression: &Expression) -> bool {
    match expression {
        Expression::Variable(identifier) => {
            matches!(identifier.name.as_str(), "address" | "payable")
        }
        Expression::Type(_, ty) => {
            matches!(ty, Type::Address | Type::AddressPayable | Type::Payable)
        }
        Expression::Parenthesis(_, inner) => is_address_cast_callee(inner),
        _ => false,
    }
}

fn is_variable_named(expression: &Expression, expected: &str) -> bool {
    match expression {
        Expression::Variable(identifier) => identifier.name == expected,
        Expression::Parenthesis(_, inner) => is_variable_named(inner, expected),
        _ => false,
    }
}

fn is_msg_value(expression: &Expression) -> bool {
    match expression {
        Expression::MemberAccess(_, base, member) if member.name == "value" => {
            matches!(base.as_ref(), Expression::Variable(identifier) if identifier.name == "msg")
        }
        Expression::Parenthesis(_, inner) => is_msg_value(inner),
        _ => false,
    }
}

fn yul_root_identifier(expression: &YulExpression) -> Option<String> {
    match expression {
        YulExpression::Variable(identifier) => Some(identifier.name.clone()),
        YulExpression::SuffixAccess(_, base, _) => yul_root_identifier(base),
        _ => None,
    }
}

fn yul_expression_label(expression: &YulExpression) -> Option<String> {
    match expression {
        YulExpression::Variable(identifier) => Some(identifier.name.clone()),
        YulExpression::SuffixAccess(_, base, member) => {
            Some(format!("{}.{}", yul_expression_label(base)?, member.name))
        }
        YulExpression::FunctionCall(call) => Some(format!("{}()", call.id.name)),
        _ => None,
    }
}

fn yul_contains_call(expression: &YulExpression, expected: &str) -> bool {
    match expression {
        YulExpression::FunctionCall(call) => {
            call.id.name == expected
                || call
                    .arguments
                    .iter()
                    .any(|argument| yul_contains_call(argument, expected))
        }
        YulExpression::SuffixAccess(_, base, _) => yul_contains_call(base, expected),
        _ => false,
    }
}

fn is_yul_precompile_address(expression: &YulExpression) -> bool {
    match expression {
        YulExpression::NumberLiteral(_, value, _, _) => value
            .trim()
            .parse::<u64>()
            .is_ok_and(|value| (1..=0x0a).contains(&value)),
        YulExpression::HexNumberLiteral(_, value, _) => {
            let value = value.trim();
            let Some(value) = value
                .strip_prefix("0x")
                .or_else(|| value.strip_prefix("0X"))
            else {
                return false;
            };
            u64::from_str_radix(value, 16).is_ok_and(|value| (1..=0x0a).contains(&value))
        }
        _ => false,
    }
}

fn is_yul_zero(expression: &YulExpression) -> bool {
    match expression {
        YulExpression::NumberLiteral(_, value, _, _) => {
            let normalized = value.trim_start_matches('0');
            normalized.is_empty()
        }
        YulExpression::HexNumberLiteral(_, value, _) => {
            let normalized = value
                .trim_start_matches("0x")
                .trim_start_matches("0X")
                .trim_start_matches('0');
            normalized.is_empty()
        }
        _ => false,
    }
}

fn is_zero_address(expression: &Expression) -> bool {
    match expression {
        Expression::NumberLiteral(_, value, _, _) => value == "0",
        Expression::AddressLiteral(_, value) => {
            let normalized = value.to_ascii_lowercase();
            normalized == "0x0000000000000000000000000000000000000000"
        }
        Expression::FunctionCall(_, callee, args) if args.len() == 1 => {
            is_address_cast_callee(callee) && is_zero_address(&args[0])
        }
        Expression::Parenthesis(_, inner) => is_zero_address(inner),
        _ => false,
    }
}

fn contains_msg_sender(expression: &Expression) -> bool {
    match expression {
        Expression::MemberAccess(_, base, member)
            if member.name == "sender"
                && matches!(base.as_ref(), Expression::Variable(identifier) if identifier.name == "msg") =>
        {
            true
        }
        Expression::FunctionCall(_, callee, _)
            if matches!(
                callee.as_ref(),
                Expression::Variable(identifier)
                    if matches!(identifier.name.as_str(), "_msgSender" | "msgSender")
            ) =>
        {
            true
        }
        _ => {
            let mut found = false;
            ast::for_each_expr_child(expression, &mut |child| {
                if contains_msg_sender(child) {
                    found = true;
                }
            });
            found
        }
    }
}

fn condition_has_auth(expression: &Expression) -> bool {
    match expression {
        Expression::Equal(_, left, right) | Expression::NotEqual(_, left, right) => {
            (contains_msg_sender(left) && !is_zero_address(right) && !contains_msg_sender(right))
                || (contains_msg_sender(right)
                    && !is_zero_address(left)
                    && !contains_msg_sender(left))
        }
        Expression::Not(_, inner) => condition_has_auth(inner),
        Expression::And(_, left, right) | Expression::Or(_, left, right) => {
            condition_has_auth(left) || condition_has_auth(right)
        }
        Expression::FunctionCall(_, callee, _) => match callee.as_ref() {
            Expression::Variable(identifier) if looks_like_auth_name(&identifier.name) => true,
            Expression::MemberAccess(_, _, member) if looks_like_auth_name(&member.name) => true,
            _ => false,
        },
        Expression::ArraySubscript(_, base, _) => {
            contains_msg_sender(expression)
                && root_identifier(base).is_some_and(|name| looks_like_auth_name(&name))
        }
        Expression::Parenthesis(_, inner) => condition_has_auth(inner),
        _ => false,
    }
}

fn is_known_read_only_method(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    matches!(
        name.as_str(),
        "balanceof"
            | "ownerof"
            | "totalsupply"
            | "totalassets"
            | "allowance"
            | "decimals"
            | "name"
            | "symbol"
            | "getapproved"
            | "isapprovedforall"
            | "supportsinterface"
            | "positions"
            | "slot0"
            | "getslot0"
            | "getsqrttickatprice"
            | "getsqrtpriceattick"
            | "gettickatsqrtprice"
            | "getreserves"
            | "getmindelay"
            | "getschedule"
            | "hashoperation"
            | "isconsumingscheduledop"
            | "computeaddress"
            | "toint256"
            | "touint256"
            | "verify"
            | "isvalidsignature"
            | "latestrounddata"
            | "latestanswer"
            | "getrounddata"
            | "getprice"
            | "price"
            | "getpool"
            | "getpoolandpositioninfo"
            | "protocolfees"
            | "liquidity"
            | "ticks"
            | "observe"
            | "snapshotcumulativesinside"
            | "checkupkeep"
            | "getamountsout"
            | "getamountsin"
            | "getamountout"
            | "getamountin"
            | "quote"
            | "converttoshares"
            | "converttoassets"
            | "previewdeposit"
            | "previewmint"
            | "previewwithdraw"
            | "previewredeem"
            | "asset"
    )
}

fn storage_root(
    expression: &Expression,
    aliases: &HashMap<String, String>,
    state_names: &HashSet<String>,
    returning: &HashMap<(Option<usize>, String, usize), String>,
    contract: Option<usize>,
) -> Option<String> {
    match expression {
        Expression::Variable(identifier) => aliases.get(&identifier.name).cloned().or_else(|| {
            state_names
                .contains(&identifier.name)
                .then(|| identifier.name.clone())
        }),
        Expression::Parenthesis(_, inner) => {
            storage_root(inner, aliases, state_names, returning, contract)
        }
        Expression::ArraySubscript(_, base, _)
        | Expression::ArraySlice(_, base, _, _)
        | Expression::MemberAccess(_, base, _) => {
            storage_root(base, aliases, state_names, returning, contract)
        }
        Expression::FunctionCall(_, callee, args) => {
            let Expression::Variable(identifier) = callee.as_ref() else {
                return None;
            };
            returning
                .get(&(contract, identifier.name.clone(), args.len()))
                .cloned()
        }
        _ => None,
    }
}

fn storage_instance_root(
    expression: &Expression,
    aliases: &HashMap<String, String>,
    state_names: &HashSet<String>,
    returning: &HashMap<(Option<usize>, String, usize), String>,
    contract: Option<usize>,
) -> Option<String> {
    if let Expression::Variable(identifier) = expression {
        // A plain state-variable receiver is a contract instance; only an
        // explicit storage alias is a pointer into another state variable.
        return aliases.get(&identifier.name).cloned();
    }
    storage_root(expression, aliases, state_names, returning, contract)
}

#[allow(clippy::too_many_arguments)] // explicit storage-walk context
fn collect_storage_writes(
    expression: &Expression,
    aliases: &HashMap<String, String>,
    state_names: &HashSet<String>,
    returning: &HashMap<(Option<usize>, String, usize), String>,
    contract: Option<usize>,
    environment: &ExternalCallEnvironment,
    storage_parameters: &HashMap<(Option<usize>, String, usize), Vec<usize>>,
    writes: &mut Vec<(String, Loc)>,
) {
    match expression {
        Expression::Assign(_, left, _)
        | Expression::AssignOr(_, left, _)
        | Expression::AssignAnd(_, left, _)
        | Expression::AssignXor(_, left, _)
        | Expression::AssignShiftLeft(_, left, _)
        | Expression::AssignShiftRight(_, left, _)
        | Expression::AssignAdd(_, left, _)
        | Expression::AssignSubtract(_, left, _)
        | Expression::AssignMultiply(_, left, _)
        | Expression::AssignDivide(_, left, _)
        | Expression::AssignModulo(_, left, _) => {
            if let Some(name) = storage_root(left, aliases, state_names, returning, contract) {
                writes.push((name, expression.loc()));
            }
        }
        Expression::Delete(_, inner)
        | Expression::PreIncrement(_, inner)
        | Expression::PreDecrement(_, inner)
        | Expression::PostIncrement(_, inner)
        | Expression::PostDecrement(_, inner) => {
            if let Some(name) = storage_root(inner, aliases, state_names, returning, contract) {
                writes.push((name, expression.loc()));
            }
        }
        Expression::FunctionCall(_, callee, args) => {
            if let Expression::Variable(identifier) = callee.as_ref() {
                if let Some(indices) =
                    storage_parameters.get(&(contract, identifier.name.clone(), args.len()))
                {
                    for index in indices {
                        if let Some(argument) = args.get(*index) {
                            if let Some(name) =
                                storage_root(argument, aliases, state_names, returning, contract)
                            {
                                writes.push((name, expression.loc()));
                            }
                        }
                    }
                }
            }
            if let Expression::MemberAccess(_, base, member) = callee.as_ref() {
                if environment.storage_methods.contains(member.name.as_str()) {
                    if let Expression::Variable(identifier) = base.as_ref() {
                        if environment.libraries.contains(&identifier.name) {
                            if let Some(first) = args.first() {
                                if let Some(name) =
                                    storage_root(first, aliases, state_names, returning, contract)
                                {
                                    writes.push((name, expression.loc()));
                                }
                            }
                        } else if let Some(name) =
                            storage_instance_root(base, aliases, state_names, returning, contract)
                        {
                            writes.push((name, expression.loc()));
                        }
                    } else if let Some(name) =
                        storage_instance_root(base, aliases, state_names, returning, contract)
                    {
                        writes.push((name, expression.loc()));
                    }
                }
            }
        }
        _ => {}
    }

    ast::for_each_expr_child(expression, &mut |child| {
        collect_storage_writes(
            child,
            aliases,
            state_names,
            returning,
            contract,
            environment,
            storage_parameters,
            writes,
        );
    });
}

fn is_effectful_library_method(name: &str) -> bool {
    let normalized = name.to_ascii_lowercase();
    // Underscore-prefixed functions are internal helpers by convention, even
    // when a base contract calls them as `Base._transfer(...)`.
    if normalized.starts_with('_') {
        return false;
    }
    matches!(
        normalized.as_str(),
        "safetransfer"
            | "safetransferfrom"
            | "safeapprove"
            | "forceapprove"
            | "safeincreaseallowance"
            | "safedecreaseallowance"
            | "safepermit"
            | "sendvalue"
    ) || normalized.contains("transfer")
        || normalized.starts_with("functioncall")
}

pub(crate) fn looks_like_auth_name(name: &str) -> bool {
    let normalized = name.to_ascii_lowercase();
    if normalized.contains("nonreentrant")
        || normalized.contains("initializ")
        || normalized.contains("paused")
        || normalized.contains("reentrancy")
    {
        return false;
    }

    normalized.starts_with("only")
        || [
            "owner",
            "auth",
            "admin",
            "role",
            "permission",
            "allow",
            "whitelist",
            "govern",
            "guardian",
            "minter",
            "restricted",
        ]
        .iter()
        .any(|needle| normalized.contains(needle))
}

pub(crate) fn render_type(expression: &Expression) -> String {
    match expression {
        Expression::Type(_, ty) => render_type_kind(ty),
        Expression::Variable(identifier) => identifier.name.clone(),
        Expression::MemberAccess(_, base, member) => {
            format!("{}.{}", render_type(base), member.name)
        }
        Expression::ArraySubscript(_, base, index) => {
            let base = render_type(base);
            match index.as_deref() {
                Some(Expression::NumberLiteral(_, value, _, None)) => {
                    format!("{base}[{value}]")
                }
                Some(Expression::Variable(identifier)) => {
                    format!("{base}[{}]", identifier.name)
                }
                _ => format!("{base}[]"),
            }
        }
        Expression::ArraySlice(_, base, _, _) => format!("{}[]", render_type(base)),
        Expression::FunctionCall(_, callee, _) => format!("{}(...)", render_type(callee)),
        _ => "unknown".to_owned(),
    }
}

fn render_type_kind(ty: &Type) -> String {
    match ty {
        Type::Address => "address".to_owned(),
        Type::AddressPayable => "address payable".to_owned(),
        Type::Payable => "payable".to_owned(),
        Type::Bool => "bool".to_owned(),
        Type::String => "string".to_owned(),
        Type::Int(size) => format!("int{size}"),
        Type::Uint(size) => format!("uint{size}"),
        Type::Bytes(size) => format!("bytes{size}"),
        Type::Rational => "fixed".to_owned(),
        Type::DynamicBytes => "bytes".to_owned(),
        Type::Mapping { key, value, .. } => {
            format!("mapping({} => {})", render_type(key), render_type(value))
        }
        Type::Function { .. } => "function".to_owned(),
    }
}

// ---------------------------------------------------------------------------
// Suppressions
// ---------------------------------------------------------------------------

fn collect_suppressions(source: &str, comments: &[Comment]) -> Vec<Suppression> {
    let mut suppressions = Vec::new();

    for comment in comments {
        let text = comment.value().trim_start();
        let Some(text) = text.strip_prefix("//") else {
            continue;
        };
        let text = text.trim_start_matches('/').trim();
        let Some(rest) = text.strip_prefix("solguard-disable-next-line") else {
            continue;
        };

        let rest = rest.trim_start_matches(':').trim();
        let rules = if rest.is_empty() {
            None
        } else {
            let rules = rest
                .split(|character: char| character.is_whitespace() || character == ',')
                .filter(|rule| !rule.is_empty())
                .map(|rule| rule.to_ascii_uppercase())
                .collect::<BTreeSet<_>>();
            (!rules.is_empty()).then_some(rules)
        };

        let (line, _) = source::line_column(source, comment.loc().start());
        suppressions.push(Suppression {
            line: line + 1,
            rules,
        });
    }

    suppressions
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use solang_parser::parse;

    use super::AnalysisContext;

    fn analyze(source: &str) -> AnalysisContext {
        let (unit, comments) = parse(source, 0).expect("source must parse");
        AnalysisContext::new(PathBuf::from("test.sol"), source.to_owned(), unit, comments)
    }

    #[test]
    fn treats_bare_uppercase_member_calls_as_library_calls() {
        let source = r#"
            pragma solidity ^0.8.20;
            library L {
                function f(uint256 value) internal pure returns (uint256) {
                    return value;
                }
            }
            library SafeERC20 {
                function safeTransfer(address token, address to, uint256 amount) internal {}
            }
            contract Base {
                function _transfer(address from, address to, uint256 amount) internal {}
            }
            contract Consumer is Base {
                uint256 public stored;
                function useLibrary(uint256 value) external {
                    stored = L.f(value);
                }
                function transferToken(address token, address to, uint256 amount) external {
                    SafeERC20.safeTransfer(token, to, amount);
                }
                function move(address to, uint256 amount) external {
                    Base._transfer(address(this), to, amount);
                }
            }
        "#;

        let context = analyze(source);
        let library_call = context
            .functions
            .iter()
            .find(|function| function.name == "useLibrary")
            .expect("useLibrary exists");
        assert!(
            library_call.external_calls.is_empty(),
            "pure library calls must not be external: {:?}",
            library_call.external_calls
        );

        let transfer = context
            .functions
            .iter()
            .find(|function| function.name == "transferToken")
            .expect("transferToken exists");
        assert_eq!(transfer.external_calls.len(), 1);
        assert_eq!(transfer.external_calls[0].method, "safeTransfer");

        let internal = context
            .functions
            .iter()
            .find(|function| function.name == "move")
            .expect("move exists");
        assert!(
            internal.external_calls.is_empty(),
            "base-qualified internal calls must not be external: {:?}",
            internal.external_calls
        );
    }

    #[test]
    fn tracks_transient_storage_yul_instructions() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Transient {
                function guard() external {
                    assembly {
                        tstore(0, 1)
                        let value := tload(0)
                        sstore(0, value)
                    }
                }
            }
        "#;

        let context = analyze(source);
        let function = context
            .functions
            .iter()
            .find(|function| function.name == "guard")
            .expect("guard exists");
        assert_eq!(function.yul_tstore_locs.len(), 1);
        assert_eq!(function.yul_tload_locs.len(), 1);
        assert_eq!(function.yul_sstore_locs.len(), 1);
        assert_eq!(function.transitive_yul_tstore_locs.len(), 1);
    }

    #[test]
    fn extracts_contracts_state_and_function_context() {
        let source = r#"
            pragma solidity ^0.8.20;

            contract Vault {
                address public owner;
                mapping(address => uint256) public balances;
                uint256 private constant FEE = 10;
                bytes32 internal immutable SALT = keccak256("salt");

                modifier onlyOwner() { require(msg.sender == owner); _; }

                function withdraw() external onlyOwner {
                    (bool ok, ) = msg.sender.call{value: balances[msg.sender]}("");
                    require(ok);
                    _updateAccounting();
                }

                function _updateAccounting() internal {
                    balances[msg.sender] = 0;
                }
            }
        "#;

        let context = analyze(source);
        assert_eq!(context.contracts.len(), 1);
        assert_eq!(context.contracts[0].state_variables.len(), 4);
        assert_eq!(
            context.contracts[0]
                .functions
                .iter()
                .filter(|index| context.functions[**index].name.starts_with("_")
                    || context.functions[**index].name == "withdraw")
                .count(),
            2
        );

        let fee = context.state_variable(0, "FEE").expect("constant exists");
        assert!(!fee.is_mutable);
        let salt = context.state_variable(0, "SALT").expect("immutable exists");
        assert!(!salt.is_mutable);
        let balances = context
            .state_variable(0, "balances")
            .expect("mapping exists");
        assert!(balances.is_mutable);

        let withdraw = context
            .functions
            .iter()
            .find(|function| function.name == "withdraw")
            .expect("withdraw exists");
        let update = context
            .functions
            .iter()
            .find(|function| function.name == "_updateAccounting")
            .expect("_updateAccounting exists");
        let withdraw_index = context
            .functions
            .iter()
            .position(|function| std::ptr::eq(function, withdraw))
            .expect("withdraw index");
        let update_index = context
            .functions
            .iter()
            .position(|function| std::ptr::eq(function, update))
            .expect("update index");

        assert_eq!(withdraw.external_calls.len(), 1);
        assert_eq!(withdraw.internal_calls.len(), 1);
        assert!(withdraw.writes_state.is_empty());
        assert!(withdraw.transitive_writes.contains("balances"));
        assert!(withdraw.has_auth_check);
        assert!(!withdraw.has_non_reentrant);
        assert!(update.writes_state.contains("balances"));
        assert!(context
            .call_graph
            .callees(withdraw_index)
            .contains(&update_index));
        assert!(context
            .call_graph
            .callers(update_index)
            .contains(&withdraw_index));
    }

    #[test]
    fn extracts_non_reentrant_and_suppressions() {
        let source = r#"
            pragma solidity ^0.8.20;
            contract Guarded {
                modifier nonReentrant() { _; }
                function f(address payable to) external nonReentrant {
                    // solguard-disable-next-line SOL-104
                    to.send(1);
                    to.send(1);
                }
            }
        "#;

        let context = analyze(source);
        let function = context
            .functions
            .iter()
            .find(|function| function.name == "f")
            .expect("f exists");
        assert!(function.has_non_reentrant);
        assert_eq!(function.external_calls.len(), 2);

        let suppressed = context.finding(
            "SOL-104",
            "test",
            crate::detector::Severity::High,
            "test",
            "test",
            function.external_calls[0].loc,
        );
        let reported = context.finding(
            "SOL-104",
            "test",
            crate::detector::Severity::High,
            "test",
            "test",
            function.external_calls[1].loc,
        );
        assert!(context.is_suppressed(&suppressed));
        assert!(!context.is_suppressed(&reported));
    }
}
