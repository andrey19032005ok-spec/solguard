//! Cross-version storage and authorization comparison for upgradeable contracts.
//!
//! The checker is intentionally independent from the detector registry: it
//! compares two concrete revisions of one contract and reports layout or
//! protection regressions that a normal single-version scan cannot see.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, Context, Result};
use serde::Serialize;
use solang_parser::pt::{
    CodeLocation, ContractPart, Expression, FunctionTy, SourceUnitPart, VariableAttribute,
};

use crate::git;
use crate::sema::{
    AnalysisContext, ContractId, ContractKind, FunctionInfo, FunctionVisibility, IndexedContract,
    StateMutability, WorkspaceIndex,
};
use crate::source;
use crate::workspace::Workspace;

const STORAGE_COLLISION: &str = "STORAGE_COLLISION";
const GAP_MISMATCH: &str = "GAP_MISMATCH";
const AUTH_REMOVED: &str = "AUTH_REMOVED";
const SEVERITY_CRITICAL: &str = "critical";
const SEVERITY_HIGH: &str = "high";

static NEXT_WORKTREE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize)]
pub struct UpgradeReport {
    pub contract: String,
    pub old: SideInfo,
    pub new: SideInfo,
    pub compatible: bool,
    pub summary: UpgradeSummary,
    pub findings: Vec<UpgradeFinding>,
    pub storage: StorageSection,
    pub new_public_functions: Vec<FunctionSummary>,
    pub new_external_calls: Vec<ExternalCallSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SideInfo {
    pub input: String,
    pub file: String,
    pub contract: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpgradeSummary {
    pub findings: usize,
    pub storage_collisions: usize,
    pub gap_mismatches: usize,
    pub auth_removed: usize,
    pub new_public_functions: usize,
    pub new_external_calls: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpgradeFinding {
    pub kind: &'static str,
    pub severity: &'static str,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variable: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_slot: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_slot: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_protection: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_protection: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lost: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_gap: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_gap: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_gap: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StorageSection {
    pub old: Vec<StorageVar>,
    pub new: Vec<StorageVar>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StorageVar {
    pub name: String,
    pub type_name: String,
    pub contract: String,
    pub layer: usize,
    pub inherited: bool,
    pub slot: u64,
    pub offset: u64,
    pub slots: u64,
    pub gap: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gap_size: Option<u64>,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct FunctionSummary {
    pub contract: String,
    pub name: String,
    pub signature: String,
    pub visibility: String,
    pub mutability: String,
    pub line: usize,
    pub inherited: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExternalCallSummary {
    pub function: String,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub kind: String,
    pub line: usize,
    pub transfers_eth: bool,
    pub read_only: bool,
}

/// Compares two files or git `revision:path` specifications.
///
/// Relative file paths and git commands are resolved from `base_dir`.
pub fn compare_specs(
    old_spec: &str,
    new_spec: &str,
    contract: Option<&str>,
    base_dir: &Path,
) -> Result<UpgradeReport> {
    let old = load_side(old_spec, base_dir)?;
    let new = load_side(new_spec, base_dir)?;
    compare_sides(&old, &new, contract)
}

struct Side {
    workspace: Workspace,
    file: PathBuf,
    input: String,
    display_file: String,
}

struct Worktree {
    repo: PathBuf,
    dir: PathBuf,
}

impl Drop for Worktree {
    fn drop(&mut self) {
        let _ = Command::new("git")
            .arg("-C")
            .arg(&self.repo)
            .args(["worktree", "remove", "--force"])
            .arg(&self.dir)
            .status();
        let _ = fs::remove_dir_all(&self.dir);
        let _ = Command::new("git")
            .arg("-C")
            .arg(&self.repo)
            .args(["worktree", "prune"])
            .status();
    }
}

fn load_side(spec: &str, base_dir: &Path) -> Result<Side> {
    let direct = if Path::new(spec).is_absolute() {
        PathBuf::from(spec)
    } else {
        base_dir.join(spec)
    };
    if direct.is_file() {
        let workspace = Workspace::discover(&direct, false, false)?;
        return Ok(Side {
            workspace,
            file: direct,
            input: spec.to_owned(),
            display_file: spec.to_owned(),
        });
    }

    let Some((revision, relative)) = parse_git_spec(spec) else {
        bail!(
            "'{spec}' is neither an existing Solidity file nor a `revision:path` git specification"
        );
    };
    let repo = repository_root(base_dir)?;
    let (file, guard) = materialize_worktree(&repo, revision, relative)?;
    let workspace = Workspace::discover(&file, false, false)?;
    drop(guard);
    Ok(Side {
        workspace,
        file,
        input: spec.to_owned(),
        display_file: spec.to_owned(),
    })
}

fn parse_git_spec(spec: &str) -> Option<(&str, &str)> {
    let (revision, path) = spec.split_once(':')?;
    if revision.is_empty()
        || path.is_empty()
        || revision.contains("://")
        || (revision.len() == 1
            && revision
                .chars()
                .next()
                .is_some_and(|character| character.is_ascii_alphabetic()))
    {
        return None;
    }
    Some((revision, path))
}

fn repository_root(base_dir: &Path) -> Result<PathBuf> {
    let start = if base_dir.is_file() {
        base_dir.parent().unwrap_or(base_dir)
    } else {
        base_dir
    };
    let root = git::git_output(start, &["rev-parse", "--show-toplevel"]).with_context(|| {
        format!(
            "'{}' is not inside a git repository (required by revision:path)",
            start.display()
        )
    })?;
    let root = root.trim();
    if root.is_empty() {
        bail!("git rev-parse returned an empty repository root");
    }
    Ok(PathBuf::from(root))
}

fn materialize_worktree(
    repo: &Path,
    revision: &str,
    relative: &str,
) -> Result<(PathBuf, Worktree)> {
    let relative_path = Path::new(relative);
    if relative_path.is_absolute()
        || relative_path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        bail!("git path '{relative}' must be relative to the repository root");
    }
    let revision = git::git_output(repo, &["rev-parse", &format!("{revision}^{{commit}}")])
        .with_context(|| format!("cannot resolve git revision '{revision}'"))?;
    let revision = revision.trim();
    if revision.is_empty() {
        bail!("git rev-parse returned an empty commit");
    }

    let id = NEXT_WORKTREE.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("solguard-upgrade-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["worktree", "add", "--detach", "--force"])
        .arg(&dir)
        .arg(revision)
        .output()
        .context("failed to run `git worktree`; install git")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let _ = fs::remove_dir_all(&dir);
        bail!("git worktree add failed: {}", stderr.trim());
    }
    let guard = Worktree {
        repo: repo.to_path_buf(),
        dir,
    };
    let file = guard.dir.join(relative);
    if !file.is_file() {
        bail!(
            "file '{}' does not exist at revision '{}'",
            relative,
            revision
        );
    }
    Ok((file, guard))
}

fn compare_sides(old: &Side, new: &Side, requested: Option<&str>) -> Result<UpgradeReport> {
    let old_id = contract_for(old, requested)?;
    let new_id = contract_for(new, requested)?;
    let old_contract = old
        .workspace
        .index
        .contract(old_id)
        .context("old contract disappeared from the workspace index")?;
    let new_contract = new
        .workspace
        .index
        .contract(new_id)
        .context("new contract disappeared from the workspace index")?;

    let old_layout = storage_layout(&old.workspace, old_contract)?;
    let new_layout = storage_layout(&new.workspace, new_contract)?;
    let old_functions = function_map(&old.workspace, old_contract)?;
    let new_functions = function_map(&new.workspace, new_contract)?;

    let mut findings = Vec::new();
    compare_linearization(&old_layout, &new_layout, &mut findings);
    compare_storage(&old_layout, &new_layout, &mut findings);
    compare_gaps(&old_layout, &new_layout, &mut findings);
    let new_public_functions = compare_functions(&old_functions, &new_functions, &mut findings);
    let new_external_calls = compare_external_calls(&old_functions, &new_functions);

    let storage_collisions = findings
        .iter()
        .filter(|finding| finding.kind == STORAGE_COLLISION)
        .count();
    let gap_mismatches = findings
        .iter()
        .filter(|finding| finding.kind == GAP_MISMATCH)
        .count();
    let auth_removed = findings
        .iter()
        .filter(|finding| finding.kind == AUTH_REMOVED)
        .count();
    let compatible = findings.is_empty();

    Ok(UpgradeReport {
        contract: new_contract.name.clone(),
        old: SideInfo {
            input: old.input.clone(),
            file: old.display_file.clone(),
            contract: old_contract.name.clone(),
        },
        new: SideInfo {
            input: new.input.clone(),
            file: new.display_file.clone(),
            contract: new_contract.name.clone(),
        },
        compatible,
        summary: UpgradeSummary {
            findings: findings.len(),
            storage_collisions,
            gap_mismatches,
            auth_removed,
            new_public_functions: new_public_functions.len(),
            new_external_calls: new_external_calls.len(),
        },
        findings,
        storage: StorageSection {
            old: old_layout.vars,
            new: new_layout.vars,
        },
        new_public_functions,
        new_external_calls,
    })
}

fn contract_for(side: &Side, requested: Option<&str>) -> Result<ContractId> {
    let context = side.workspace.context_for(&side.file)?;
    let target_file = context.path.clone();
    let index = side.workspace.index.as_ref();
    let mut candidates = index
        .indexed_contracts
        .iter()
        .filter(|contract| contract.file == target_file && contract.kind == ContractKind::Contract)
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        candidates = index
            .indexed_contracts
            .iter()
            .filter(|contract| contract.file == target_file)
            .collect::<Vec<_>>();
    }

    if let Some(requested) = requested {
        if let Some(contract) = candidates
            .iter()
            .find(|contract| contract.name == requested)
            .copied()
            .or_else(|| {
                candidates
                    .iter()
                    .find(|contract| contract.name.eq_ignore_ascii_case(requested))
                    .copied()
            })
            .or_else(|| {
                index
                    .indexed_contracts
                    .iter()
                    .find(|contract| contract.name == requested)
            })
        {
            return Ok(contract.id);
        }
        bail!(
            "contract '{requested}' not found in '{}'; available: {}",
            side.display_file,
            available_contracts(&candidates)
        );
    }

    if candidates.len() == 1 {
        return Ok(candidates[0].id);
    }
    if candidates.is_empty() {
        bail!("no concrete contract found in '{}'", side.display_file);
    }
    bail!(
        "multiple concrete contracts found in '{}' ({}); pass --contract <NAME>",
        side.display_file,
        available_contracts(&candidates)
    );
}

fn available_contracts(contracts: &[&IndexedContract]) -> String {
    let names = contracts
        .iter()
        .map(|contract| contract.name.as_str())
        .collect::<Vec<_>>();
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
}

fn contract_by_name<'a>(index: &'a WorkspaceIndex, name: &str) -> Option<&'a IndexedContract> {
    index
        .indexed_contracts
        .iter()
        .find(|contract| contract.name == name)
        .or_else(|| {
            index
                .indexed_contracts
                .iter()
                .find(|contract| contract.name.eq_ignore_ascii_case(name))
        })
}

fn linearize(index: &WorkspaceIndex, contract: ContractId) -> Vec<ContractId> {
    fn visit(
        index: &WorkspaceIndex,
        contract: ContractId,
        memo: &mut HashMap<ContractId, Vec<ContractId>>,
        visiting: &mut HashSet<ContractId>,
    ) -> Vec<ContractId> {
        if let Some(cached) = memo.get(&contract) {
            return cached.clone();
        }
        if !visiting.insert(contract) {
            return vec![contract];
        }
        let Some(declaration) = index.contract(contract) else {
            visiting.remove(&contract);
            return vec![contract];
        };
        let mut bases = declaration
            .bases
            .iter()
            .filter_map(|name| contract_by_name(index, name).map(|base| base.id))
            .collect::<Vec<_>>();
        bases.reverse();
        let mut sequences = bases
            .iter()
            .map(|base| visit(index, *base, memo, visiting))
            .collect::<Vec<_>>();
        sequences.push(bases);
        let mut result = vec![contract];
        loop {
            let candidate = sequences.iter().find_map(|sequence| {
                let head = *sequence.first()?;
                let in_tail = sequences
                    .iter()
                    .any(|other| other.iter().skip(1).any(|item| *item == head));
                (!in_tail).then_some(head)
            });
            let Some(candidate) = candidate else {
                break;
            };
            result.push(candidate);
            for sequence in &mut sequences {
                sequence.retain(|item| *item != candidate);
            }
        }
        for sequence in sequences {
            for item in sequence {
                if !result.contains(&item) {
                    result.push(item);
                }
            }
        }
        visiting.remove(&contract);
        memo.insert(contract, result.clone());
        result
    }

    let mut memo = HashMap::new();
    let mut visiting = HashSet::new();
    visit(index, contract, &mut memo, &mut visiting)
}

struct Layout {
    layer_names: Vec<String>,
    vars: Vec<StorageVar>,
}

fn storage_layout(workspace: &Workspace, contract: &IndexedContract) -> Result<Layout> {
    let index = workspace.index.as_ref();
    let mut storage_order = linearize(index, contract.id);
    storage_order.reverse();
    let target_layer = storage_order.len().saturating_sub(1);
    let mut layer_names = Vec::new();
    let mut vars = Vec::new();
    let mut cursor = Cursor::default();

    for (layer, contract_id) in storage_order.iter().enumerate() {
        let Some(declaration) = index.contract(*contract_id) else {
            continue;
        };
        layer_names.push(declaration.name.clone());
        let context = workspace.context_for(&declaration.file)?;
        for variable in own_state_variables(&context, declaration)? {
            if variable.mutability != "mutable" {
                continue;
            }
            let (slot, offset, slots) = if variable.name == "__gap" {
                let size = variable.gap_size.unwrap_or(1).saturating_mul(32);
                cursor.allocate_whole(size)
            } else {
                cursor.allocate(storage_size(&variable.type_name))
            };
            let gap = variable.name == "__gap";
            vars.push(StorageVar {
                name: variable.name,
                type_name: variable.type_name,
                contract: declaration.name.clone(),
                layer,
                inherited: layer != target_layer,
                slot,
                offset,
                slots,
                gap,
                gap_size: variable.gap_size,
                line: variable.line,
            });
        }
    }
    Ok(Layout { layer_names, vars })
}

#[derive(Default)]
struct Cursor {
    slot: u64,
    offset: u64,
}

impl Cursor {
    fn allocate(&mut self, size: u64) -> (u64, u64, u64) {
        let size = size.max(1);
        if size >= 32 {
            return self.allocate_whole(size);
        }
        if self.offset + size > 32 {
            self.slot += 1;
            self.offset = 0;
        }
        let slot = self.slot;
        let offset = self.offset;
        self.offset += size;
        if self.offset == 32 {
            self.slot += 1;
            self.offset = 0;
        }
        (slot, offset, 1)
    }

    fn allocate_whole(&mut self, size: u64) -> (u64, u64, u64) {
        if size == 0 {
            return (self.slot, 0, 0);
        }
        if self.offset != 0 {
            self.slot += 1;
            self.offset = 0;
        }
        let slot = self.slot;
        let slots = size.div_ceil(32);
        self.slot += slots;
        (slot, 0, slots)
    }
}

fn storage_size(type_name: &str) -> u64 {
    let trimmed = type_name.trim();
    let lower = trimmed.to_ascii_lowercase();
    if let Some((base, count)) = fixed_array_shape(trimmed) {
        return storage_size(base).saturating_mul(count);
    }
    if lower.ends_with("[]")
        || lower == "bytes"
        || lower == "string"
        || lower.starts_with("mapping")
    {
        return 32;
    }
    match lower.as_str() {
        "address" | "address payable" => 20,
        "bool" => 1,
        _ if lower.starts_with("uint") || lower.starts_with("int") => lower
            .chars()
            .skip(4)
            .collect::<String>()
            .parse::<u64>()
            .map(|bits| (bits / 8).max(1))
            .unwrap_or(32),
        _ if lower.starts_with("bytes") => lower[5..]
            .parse::<u64>()
            .map(|bytes| bytes.max(1))
            .unwrap_or(32),
        _ => 32,
    }
}

fn fixed_array_shape(type_name: &str) -> Option<(&str, u64)> {
    let trimmed = type_name.trim();
    if !trimmed.ends_with(']') {
        return None;
    }
    let start = trimmed.rfind('[')?;
    let size = &trimmed[start + 1..trimmed.len() - 1];
    if size.is_empty() {
        return None;
    }
    let count = size.replace('_', "").parse::<u64>().ok()?;
    Some((trimmed[..start].trim(), count))
}

struct OwnVariable {
    name: String,
    type_name: String,
    mutability: &'static str,
    line: usize,
    gap_size: Option<u64>,
}

fn own_state_variables(
    context: &AnalysisContext,
    contract: &IndexedContract,
) -> Result<Vec<OwnVariable>> {
    let target_start = source::loc_span(contract.loc).map(|(start, _)| start);
    let declaration = context.source_unit.0.iter().find_map(|part| {
        let SourceUnitPart::ContractDefinition(declaration) = part else {
            return None;
        };
        if declaration.name.as_ref().map(|name| name.name.as_str()) != Some(contract.name.as_str())
        {
            return None;
        }
        if target_start.is_some()
            && source::loc_span(declaration.loc).map(|(start, _)| start) != target_start
        {
            return None;
        }
        Some(declaration)
    });
    let Some(declaration) = declaration else {
        return Ok(Vec::new());
    };

    let mut variables = Vec::new();
    for part in &declaration.parts {
        let ContractPart::VariableDefinition(variable) = part else {
            continue;
        };
        let Some(name) = variable.name.as_ref().map(|name| name.name.clone()) else {
            continue;
        };
        let constant = variable
            .attrs
            .iter()
            .any(|attribute| matches!(attribute, VariableAttribute::Constant(_)));
        let immutable = variable
            .attrs
            .iter()
            .any(|attribute| matches!(attribute, VariableAttribute::Immutable(_)));
        let mutability = if constant {
            "constant"
        } else if immutable {
            "immutable"
        } else {
            "mutable"
        };
        let line = source::loc_span(variable.loc)
            .map(|(start, _)| source::line_column(&context.source, start).0)
            .unwrap_or(0);
        let gap_size = if name == "__gap" {
            array_size(&variable.ty)
        } else {
            None
        };
        variables.push(OwnVariable {
            name,
            type_name: render_storage_type(context, &variable.ty),
            mutability,
            line,
            gap_size,
        });
    }
    Ok(variables)
}

fn render_storage_type(context: &AnalysisContext, expression: &Expression) -> String {
    match expression {
        Expression::ArraySubscript(_, base, Some(size)) => {
            let size = source::loc_span(size.loc())
                .and_then(|(start, end)| context.source.get(start..end))
                .map(str::trim)
                .unwrap_or("?");
            format!("{}[{size}]", render_storage_type(context, base))
        }
        Expression::ArraySubscript(_, base, None) => {
            format!("{}[]", render_storage_type(context, base))
        }
        _ => crate::sema::render_type(expression),
    }
}

fn array_size(expression: &Expression) -> Option<u64> {
    let Expression::ArraySubscript(_, _, Some(size)) = expression else {
        return None;
    };
    let Expression::NumberLiteral(_, value, _, _) = size.as_ref() else {
        return None;
    };
    value.replace('_', "").parse().ok()
}

fn compare_linearization(old: &Layout, new: &Layout, findings: &mut Vec<UpgradeFinding>) {
    let old_layers = old.layer_names.iter().cloned().collect::<BTreeSet<_>>();
    let new_layers = new.layer_names.iter().cloned().collect::<BTreeSet<_>>();
    if old_layers != new_layers || old.layer_names == new.layer_names {
        return;
    }
    findings.push(UpgradeFinding {
        kind: STORAGE_COLLISION,
        severity: SEVERITY_CRITICAL,
        message: format!(
            "C3 storage linearization order changed: [{}] -> [{}]",
            old.layer_names.join(", "),
            new.layer_names.join(", ")
        ),
        contract: Some(new.layer_names.last().cloned().unwrap_or_default()),
        variable: None,
        function: None,
        slot: None,
        old_slot: None,
        new_slot: None,
        old_type: None,
        new_type: None,
        old_protection: None,
        new_protection: None,
        lost: None,
        old_gap: None,
        new_gap: None,
        expected_gap: None,
    });
}

fn compare_storage(old: &Layout, new: &Layout, findings: &mut Vec<UpgradeFinding>) {
    let old_map = old
        .vars
        .iter()
        .filter(|variable| !variable.gap)
        .map(|variable| ((variable.contract.clone(), variable.name.clone()), variable))
        .collect::<BTreeMap<_, _>>();
    let new_map = new
        .vars
        .iter()
        .filter(|variable| !variable.gap)
        .map(|variable| ((variable.contract.clone(), variable.name.clone()), variable))
        .collect::<BTreeMap<_, _>>();

    for (key, old_var) in &old_map {
        let Some(new_var) = new_map.get(key) else {
            findings.push(UpgradeFinding {
                kind: STORAGE_COLLISION,
                severity: SEVERITY_CRITICAL,
                message: format!(
                    "storage variable `{}` was removed from {} (slot {})",
                    old_var.name, old_var.contract, old_var.slot
                ),
                contract: Some(old_var.contract.clone()),
                variable: Some(old_var.name.clone()),
                function: None,
                slot: Some(old_var.slot),
                old_slot: Some(old_var.slot),
                new_slot: None,
                old_type: Some(old_var.type_name.clone()),
                new_type: None,
                old_protection: None,
                new_protection: None,
                lost: None,
                old_gap: None,
                new_gap: None,
                expected_gap: None,
            });
            continue;
        };
        if old_var.type_name != new_var.type_name || old_var.slot != new_var.slot {
            let mut message = format!(
                "storage variable `{}` changed in {}",
                old_var.name, old_var.contract
            );
            if old_var.type_name != new_var.type_name {
                let _ = write!(
                    message,
                    ": type {} -> {}",
                    old_var.type_name, new_var.type_name
                );
            }
            if old_var.slot != new_var.slot {
                let _ = write!(message, ": slot {} -> {}", old_var.slot, new_var.slot);
            }
            findings.push(UpgradeFinding {
                kind: STORAGE_COLLISION,
                severity: SEVERITY_CRITICAL,
                message,
                contract: Some(new_var.contract.clone()),
                variable: Some(old_var.name.clone()),
                function: None,
                slot: Some(old_var.slot),
                old_slot: Some(old_var.slot),
                new_slot: Some(new_var.slot),
                old_type: Some(old_var.type_name.clone()),
                new_type: Some(new_var.type_name.clone()),
                old_protection: None,
                new_protection: None,
                lost: None,
                old_gap: None,
                new_gap: None,
                expected_gap: None,
            });
        }
    }
}

fn new_layer_name(layout: &Layout, layer: usize) -> String {
    layout
        .layer_names
        .get(layer)
        .cloned()
        .unwrap_or_else(|| format!("layer{layer}"))
}

fn compare_gaps(old: &Layout, new: &Layout, findings: &mut Vec<UpgradeFinding>) {
    let layers = old.layer_names.len().max(new.layer_names.len());
    for layer in 0..layers {
        let old_gap = layer_gap(old, layer);
        let new_gap = layer_gap(new, layer);
        let Some(old_gap) = old_gap else {
            continue;
        };
        let Some(new_gap) = new_gap else {
            findings.push(UpgradeFinding {
                kind: GAP_MISMATCH,
                severity: SEVERITY_HIGH,
                message: format!(
                    "`__gap` was removed from {} (old size {})",
                    new_layer_name(new, layer),
                    old_gap.gap_size.unwrap_or(0)
                ),
                contract: Some(new_layer_name(new, layer)),
                variable: Some("__gap".to_owned()),
                function: None,
                slot: Some(old_gap.slot),
                old_slot: Some(old_gap.slot),
                new_slot: None,
                old_type: Some(old_gap.type_name.clone()),
                new_type: None,
                old_protection: None,
                new_protection: None,
                lost: None,
                old_gap: old_gap.gap_size,
                new_gap: None,
                expected_gap: None,
            });
            continue;
        };

        let old_gap_size = old_gap.gap_size.unwrap_or(0);
        let new_gap_size = new_gap.gap_size.unwrap_or(0);
        let old_names = old
            .vars
            .iter()
            .filter(|variable| variable.layer == layer && !variable.gap)
            .map(|variable| variable.name.as_str())
            .collect::<HashSet<_>>();
        let new_vars = new
            .vars
            .iter()
            .filter(|variable| variable.layer == layer && !variable.gap)
            .collect::<Vec<_>>();
        let new_names = new_vars
            .iter()
            .map(|variable| variable.name.as_str())
            .collect::<HashSet<_>>();
        let added = new_vars
            .iter()
            .filter(|variable| !old_names.contains(variable.name.as_str()))
            .collect::<Vec<_>>();
        let added_after_gap = added
            .iter()
            .filter(|variable| variable.slot >= new_gap.slot)
            .count();
        let growth = new_gap.slot.saturating_sub(old_gap.slot);
        let expected_gap = old_gap_size.saturating_sub(growth);
        let removed = old
            .vars
            .iter()
            .filter(|variable| variable.layer == layer && !variable.gap)
            .filter(|variable| !new_names.contains(variable.name.as_str()))
            .count();
        let mismatch = new_gap_size != expected_gap || added_after_gap > 0;
        if !mismatch {
            continue;
        }

        let mut message = format!(
            "`__gap` in {} is {} but expected {} after storage before the gap grew by {} slot(s)",
            new_layer_name(new, layer),
            new_gap_size,
            expected_gap,
            growth
        );
        if added_after_gap > 0 {
            let _ = write!(
                message,
                "; {added_after_gap} new field(s) are after `__gap`"
            );
        }
        if removed > 0 {
            let _ = write!(message, "; {removed} old field(s) were removed");
        }
        findings.push(UpgradeFinding {
            kind: GAP_MISMATCH,
            severity: SEVERITY_HIGH,
            message,
            contract: Some(new_layer_name(new, layer)),
            variable: Some("__gap".to_owned()),
            function: None,
            slot: Some(new_gap.slot),
            old_slot: Some(old_gap.slot),
            new_slot: Some(new_gap.slot),
            old_type: Some(old_gap.type_name.clone()),
            new_type: Some(new_gap.type_name.clone()),
            old_protection: None,
            new_protection: None,
            lost: None,
            old_gap: Some(old_gap_size),
            new_gap: Some(new_gap_size),
            expected_gap: Some(expected_gap),
        });
    }
}

fn layer_gap(layout: &Layout, layer: usize) -> Option<&StorageVar> {
    layout
        .vars
        .iter()
        .find(|variable| variable.layer == layer && variable.gap)
}

struct FunctionSet {
    by_signature: BTreeMap<String, FunctionEntry>,
}

#[derive(Clone)]
struct FunctionEntry {
    contract: String,
    name: String,
    signature: String,
    visibility: String,
    mutability: String,
    line: usize,
    inherited: bool,
    exposed: bool,
    protection: Protection,
    external_calls: Vec<CallInfo>,
}

#[derive(Clone)]
struct CallInfo {
    key: CallKey,
    line: usize,
    transfers_eth: bool,
    read_only: bool,
}

#[derive(Default, Clone)]
struct Protection {
    labels: Vec<String>,
    auth: bool,
    reentrancy: bool,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CallKey {
    method: String,
    target: Option<String>,
    kind: String,
}

fn function_map(workspace: &Workspace, contract: &IndexedContract) -> Result<FunctionSet> {
    let context = workspace.context_for(&contract.file)?;
    let target = context
        .contracts
        .iter()
        .position(|candidate| {
            candidate.name == contract.name && candidate.kind == ContractKind::Contract
        })
        .and_then(|index| context.contracts.get(index))
        .with_context(|| {
            format!(
                "contract '{}' was not found in its analysis context",
                contract.name
            )
        })?;
    let mut by_signature: BTreeMap<String, FunctionEntry> = BTreeMap::new();
    for function_index in &target.functions {
        let Some(function) = context.function(*function_index) else {
            continue;
        };
        if function.kind != FunctionTy::Function {
            continue;
        }
        let signature = function_signature(function);
        let entry = FunctionEntry {
            contract: function.contract_name.clone().unwrap_or_default(),
            name: function.name.clone(),
            signature: signature.clone(),
            visibility: visibility_name(function.visibility),
            mutability: mutability_name(function.mutability),
            line: source::loc_span(function.loc)
                .map(|(start, _)| source::line_column(&context.source, start).0)
                .unwrap_or(0),
            inherited: function.inherited,
            exposed: function.is_exposed(),
            protection: protection_of(function),
            external_calls: function
                .external_calls
                .iter()
                .map(|call| CallInfo {
                    key: CallKey {
                        method: call.method.clone(),
                        target: call.target.clone(),
                        kind: call_kind_name(call.kind),
                    },
                    line: source::loc_span(call.loc)
                        .map(|(start, _)| source::line_column(&context.source, start).0)
                        .unwrap_or_else(|| {
                            source::loc_span(function.loc)
                                .map(|(start, _)| source::line_column(&context.source, start).0)
                                .unwrap_or(0)
                        }),
                    transfers_eth: call.transfers_eth,
                    read_only: call.is_read_only_call,
                })
                .collect(),
        };
        match by_signature.get(&signature) {
            Some(existing) if !existing.inherited && entry.inherited => {}
            _ => {
                by_signature.insert(signature, entry);
            }
        }
    }
    Ok(FunctionSet { by_signature })
}

fn function_signature(function: &FunctionInfo) -> String {
    let params = function
        .params
        .iter()
        .map(|parameter| parameter.type_name.as_str())
        .collect::<Vec<_>>()
        .join(",");
    format!("{}({params})", function.name)
}

fn visibility_name(visibility: FunctionVisibility) -> String {
    match visibility {
        FunctionVisibility::Public => "public",
        FunctionVisibility::External => "external",
        FunctionVisibility::Internal => "internal",
        FunctionVisibility::Private => "private",
    }
    .to_owned()
}

fn mutability_name(mutability: StateMutability) -> String {
    match mutability {
        StateMutability::Pure => "pure",
        StateMutability::View => "view",
        StateMutability::Payable => "payable",
        StateMutability::NonPayable => "nonpayable",
    }
    .to_owned()
}

fn protection_of(function: &FunctionInfo) -> Protection {
    let mut labels = Vec::new();
    let mut auth = function.has_auth_check;
    let mut reentrancy = function.has_non_reentrant || function.has_storage_reentrancy_guard;
    for modifier in &function.modifiers {
        let lower = modifier.to_ascii_lowercase();
        if role_modifier(&lower) {
            auth = true;
            push_unique(&mut labels, modifier.clone());
        } else if lower.contains("nonreentrant")
            || lower.contains("non_reentrant")
            || lower.contains("non-reentrant")
        {
            reentrancy = true;
            push_unique(&mut labels, modifier.clone());
        }
    }
    if function.has_non_reentrant {
        push_unique(&mut labels, "nonReentrant".to_owned());
    }
    if function.has_storage_reentrancy_guard {
        reentrancy = true;
        push_unique(&mut labels, "storage-guard".to_owned());
    }
    if auth && labels.is_empty() {
        push_unique(&mut labels, "auth-check".to_owned());
    }
    Protection {
        labels,
        auth,
        reentrancy,
    }
}

fn role_modifier(lower: &str) -> bool {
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

fn push_unique(labels: &mut Vec<String>, label: String) {
    if !labels.iter().any(|existing| existing == &label) {
        labels.push(label);
    }
}

fn call_kind_name(kind: crate::sema::ExternalCallKind) -> String {
    match kind {
        crate::sema::ExternalCallKind::LowLevel => "low_level",
        crate::sema::ExternalCallKind::DelegateCall => "delegatecall",
        crate::sema::ExternalCallKind::StaticCall => "staticcall",
        crate::sema::ExternalCallKind::Send => "send",
        crate::sema::ExternalCallKind::Transfer => "transfer",
        crate::sema::ExternalCallKind::ContractCall => "contract_call",
    }
    .to_owned()
}

fn compare_functions(
    old: &FunctionSet,
    new: &FunctionSet,
    findings: &mut Vec<UpgradeFinding>,
) -> Vec<FunctionSummary> {
    let mut new_public = Vec::new();
    for (signature, entry) in &new.by_signature {
        if !entry.exposed {
            continue;
        }
        let was_public = old
            .by_signature
            .get(signature)
            .is_some_and(|old_entry| old_entry.exposed);
        if !was_public {
            new_public.push(FunctionSummary {
                contract: entry.contract.clone(),
                name: entry.name.clone(),
                signature: entry.signature.clone(),
                visibility: entry.visibility.clone(),
                mutability: entry.mutability.clone(),
                line: entry.line,
                inherited: entry.inherited,
            });
        }
    }

    for (signature, old_entry) in &old.by_signature {
        let Some(new_entry) = new.by_signature.get(signature) else {
            continue;
        };
        if !old_entry.exposed && !new_entry.exposed {
            continue;
        }
        let auth_lost = old_entry.protection.auth && !new_entry.protection.auth;
        let reentrancy_lost = old_entry.protection.reentrancy && !new_entry.protection.reentrancy;
        if !auth_lost && !reentrancy_lost {
            continue;
        }
        let lost = old_entry
            .protection
            .labels
            .iter()
            .filter(|label| {
                let lower = label.to_ascii_lowercase();
                (auth_lost && role_label(&lower))
                    || (reentrancy_lost
                        && (lower.contains("reentrant") || lower.contains("storage-guard")))
            })
            .cloned()
            .collect::<Vec<_>>();
        findings.push(UpgradeFinding {
            kind: AUTH_REMOVED,
            severity: SEVERITY_HIGH,
            message: format!(
                "{} lost protection: {} -> {}",
                old_entry.signature,
                labels_or_none(&old_entry.protection.labels),
                labels_or_none(&new_entry.protection.labels)
            ),
            contract: Some(new_entry.contract.clone()),
            variable: None,
            function: Some(old_entry.signature.clone()),
            slot: None,
            old_slot: None,
            new_slot: None,
            old_type: None,
            new_type: None,
            old_protection: Some(old_entry.protection.labels.clone()),
            new_protection: Some(new_entry.protection.labels.clone()),
            lost: Some(lost),
            old_gap: None,
            new_gap: None,
            expected_gap: None,
        });
    }
    new_public.sort_by(|left, right| left.signature.cmp(&right.signature));
    new_public
}

fn role_label(lower: &str) -> bool {
    role_modifier(lower) || lower == "auth-check"
}

fn labels_or_none(labels: &[String]) -> String {
    if labels.is_empty() {
        "none".to_owned()
    } else {
        labels.join(", ")
    }
}

fn compare_external_calls(old: &FunctionSet, new: &FunctionSet) -> Vec<ExternalCallSummary> {
    let mut old_calls = BTreeSet::new();
    for (signature, entry) in &old.by_signature {
        for call in &entry.external_calls {
            old_calls.insert((
                signature.clone(),
                call.key.method.clone(),
                call.key.target.clone(),
                call.key.kind.clone(),
            ));
        }
    }

    let mut calls = BTreeMap::new();
    for (signature, entry) in &new.by_signature {
        for call in &entry.external_calls {
            let key = (
                signature.clone(),
                call.key.method.clone(),
                call.key.target.clone(),
                call.key.kind.clone(),
            );
            if old_calls.contains(&key) {
                continue;
            }
            calls.insert(
                key,
                ExternalCallSummary {
                    function: signature.clone(),
                    method: call.key.method.clone(),
                    target: call.key.target.clone(),
                    kind: call.key.kind.clone(),
                    line: call.line,
                    transfers_eth: call.transfers_eth,
                    read_only: call.read_only,
                },
            );
        }
    }
    calls.into_values().collect()
}

/// Renders a compact human-readable report.
pub fn format_pretty(report: &UpgradeReport) -> String {
    let mut output = String::new();
    let _ = writeln!(
        output,
        "Upgrade check: {} ({} -> {})",
        report.contract, report.old.input, report.new.input
    );
    let _ = writeln!(
        output,
        "  compatible: {}  findings: {}",
        if report.compatible { "YES" } else { "NO" },
        report.findings.len()
    );
    for finding in &report.findings {
        let _ = writeln!(
            output,
            "  [{}] {} {}",
            finding.severity.to_ascii_uppercase(),
            finding.kind,
            finding.message
        );
    }
    if !report.new_public_functions.is_empty() {
        let _ = writeln!(output, "  new public functions:");
        for function in &report.new_public_functions {
            let _ = writeln!(
                output,
                "    - {}.{} ({} {})",
                function.contract, function.signature, function.visibility, function.mutability
            );
        }
    }
    if !report.new_external_calls.is_empty() {
        let _ = writeln!(output, "  new external calls:");
        for call in &report.new_external_calls {
            let _ = writeln!(
                output,
                "    - {}: {} {}{}",
                call.function,
                call.kind,
                call.target
                    .as_deref()
                    .map(|target| format!("{target}."))
                    .unwrap_or_default(),
                call.method
            );
        }
    }
    output
}

/// Renders a Markdown table suitable for an audit report.
pub fn format_markdown(report: &UpgradeReport) -> String {
    let mut output = String::new();
    let _ = writeln!(output, "# Upgrade check: {}", report.contract);
    let _ = writeln!(output);
    let _ = writeln!(
        output,
        "**Compatible:** {}",
        if report.compatible { "yes" } else { "no" }
    );
    let _ = writeln!(output);
    if report.findings.is_empty() {
        let _ = writeln!(
            output,
            "No storage, gap or authorization regressions detected."
        );
    } else {
        let _ = writeln!(output, "| Severity | Kind | Message |");
        let _ = writeln!(output, "| --- | --- | --- |");
        for finding in &report.findings {
            let _ = writeln!(
                output,
                "| {} | {} | {} |",
                finding.severity, finding.kind, finding.message
            );
        }
    }
    if !report.new_public_functions.is_empty() {
        let _ = writeln!(output);
        let _ = writeln!(output, "## New public functions");
        for function in &report.new_public_functions {
            let _ = writeln!(
                output,
                "- `{}.{}` — {} {}",
                function.contract, function.signature, function.visibility, function.mutability
            );
        }
    }
    if !report.new_external_calls.is_empty() {
        let _ = writeln!(output);
        let _ = writeln!(output, "## New external calls");
        for call in &report.new_external_calls {
            let _ = writeln!(
                output,
                "- `{}`: `{}` `{}`",
                call.function, call.kind, call.method
            );
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_PROJECT: AtomicU64 = AtomicU64::new(0);

    fn project(name: &str, old: &str, new: &str) -> PathBuf {
        let id = NEXT_PROJECT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "solguard-upgrade-unit-{name}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).expect("src");
        fs::write(
            dir.join("foundry.toml"),
            "[profile.default]\nsrc = \"src\"\ntest = \"test\"\nlibs = [\"lib\"]\n",
        )
        .expect("foundry.toml");
        fs::write(dir.join("src/VaultV1.sol"), old).expect("old source");
        fs::write(dir.join("src/VaultV2.sol"), new).expect("new source");
        dir
    }

    fn compare(dir: &Path) -> UpgradeReport {
        compare_specs(
            &dir.join("src/VaultV1.sol").display().to_string(),
            &dir.join("src/VaultV2.sol").display().to_string(),
            Some("Vault"),
            dir,
        )
        .expect("compare")
    }

    #[test]
    fn detects_storage_shift_and_type_change() {
        let old = r#"
            pragma solidity ^0.8.20;
            contract Vault {
                address public owner;
                uint256 public total;
                uint256 public height;
                uint256[47] private __gap;
            }
        "#;
        let new = r#"
            pragma solidity ^0.8.20;
            contract Vault {
                uint256 public inserted;
                address public owner;
                uint128 public total;
                uint256 public height;
                uint256[46] private __gap;
            }
        "#;
        let dir = project("storage", old, new);
        let report = compare(&dir);
        assert!(!report.compatible);
        assert_eq!(report.summary.storage_collisions, 3);
        assert!(report.findings.iter().any(|finding| {
            finding.kind == STORAGE_COLLISION
                && finding.variable.as_deref() == Some("owner")
                && finding.old_slot == Some(0)
                && finding.new_slot == Some(1)
        }));
        assert!(report.findings.iter().any(|finding| {
            finding.kind == STORAGE_COLLISION
                && finding.variable.as_deref() == Some("total")
                && finding.old_type.as_deref() == Some("uint256")
                && finding.new_type.as_deref() == Some("uint128")
        }));
        assert_eq!(report.summary.gap_mismatches, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_unchanged_gap_after_new_field() {
        let old = r#"
            pragma solidity ^0.8.20;
            contract Vault {
                uint256 public a;
                uint256[49] private __gap;
            }
        "#;
        let new = r#"
            pragma solidity ^0.8.20;
            contract Vault {
                uint256 public a;
                uint256 public b;
                uint256[49] private __gap;
            }
        "#;
        let dir = project("gap", old, new);
        let report = compare(&dir);
        assert!(!report.compatible);
        assert_eq!(report.summary.gap_mismatches, 1);
        let gap = report
            .findings
            .iter()
            .find(|finding| finding.kind == GAP_MISMATCH)
            .expect("gap finding");
        assert_eq!(gap.old_gap, Some(49));
        assert_eq!(gap.new_gap, Some(49));
        assert_eq!(gap.expected_gap, Some(48));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn accepts_correct_gap_shrink() {
        let old = r#"
            pragma solidity ^0.8.20;
            contract Vault {
                uint256 public a;
                uint256[49] private __gap;
            }
        "#;
        let new = r#"
            pragma solidity ^0.8.20;
            contract Vault {
                uint256 public a;
                uint256 public b;
                uint256[48] private __gap;
            }
        "#;
        let dir = project("gap-ok", old, new);
        let report = compare(&dir);
        assert!(report.compatible, "{:?}", report.findings);
        assert_eq!(report.summary.gap_mismatches, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn handles_c3_inheritance_and_base_gap() {
        let old = r#"
            pragma solidity ^0.8.20;
            contract Base {
                uint256 public baseValue;
                uint256[49] private __gap;
            }
            contract Vault is Base {
                uint256 public childValue;
            }
        "#;
        let new = r#"
            pragma solidity ^0.8.20;
            contract Base {
                uint256 public baseValue;
                uint256 public baseExtra;
                uint256[48] private __gap;
            }
            contract Vault is Base {
                uint256 public childValue;
            }
        "#;
        let dir = project("c3", old, new);
        let report = compare(&dir);
        assert!(report.compatible, "{:?}", report.findings);
        let child = report
            .storage
            .new
            .iter()
            .find(|variable| variable.name == "childValue")
            .expect("child storage");
        assert_eq!(child.slot, 50);
        assert!(!child.inherited);
        let base = report
            .storage
            .new
            .iter()
            .find(|variable| variable.name == "baseExtra")
            .expect("base extra");
        assert_eq!(base.slot, 1);
        assert!(base.inherited);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_auth_removed_and_lists_new_api_surface() {
        let old = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function transfer(address to, uint256 amount) external returns (bool);
            }
            contract Vault {
                address public owner;
                IERC20 public token;
                modifier onlyOwner() {
                    require(msg.sender == owner, "not owner");
                    _;
                }
                modifier nonReentrant() { _; }
                function withdraw() external onlyOwner nonReentrant {}
            }
        "#;
        let new = r#"
            pragma solidity ^0.8.20;
            interface IERC20 {
                function transfer(address to, uint256 amount) external returns (bool);
            }
            contract Vault {
                address public owner;
                IERC20 public token;
                function withdraw() external {}
                function sweep() external {
                    token.transfer(msg.sender, 1);
                }
            }
        "#;
        let dir = project("auth", old, new);
        let report = compare(&dir);
        assert!(!report.compatible);
        let auth = report
            .findings
            .iter()
            .find(|finding| finding.kind == AUTH_REMOVED)
            .expect("auth finding");
        assert_eq!(auth.function.as_deref(), Some("withdraw()"));
        assert_eq!(
            auth.lost.as_deref(),
            Some(["onlyOwner".to_owned(), "nonReentrant".to_owned()].as_slice())
        );
        assert!(report
            .new_public_functions
            .iter()
            .any(|function| function.signature == "sweep()"));
        assert!(report
            .new_external_calls
            .iter()
            .any(|call| call.function == "sweep()" && call.method == "transfer"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_removed_variable_and_removed_gap() {
        let old = r#"
            pragma solidity ^0.8.20;
            contract Vault {
                uint256 public a;
                uint256 public b;
                uint256[48] private __gap;
            }
        "#;
        let new = r#"
            pragma solidity ^0.8.20;
            contract Vault {
                uint256 public a;
            }
        "#;
        let dir = project("removed", old, new);
        let report = compare(&dir);
        assert!(!report.compatible);
        assert!(report.findings.iter().any(|finding| {
            finding.kind == STORAGE_COLLISION && finding.variable.as_deref() == Some("b")
        }));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.kind == GAP_MISMATCH));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_c3_base_order_change() {
        let old = r#"
            pragma solidity ^0.8.20;
            contract A { uint256 public a; }
            contract B { uint256 public b; }
            contract Vault is A, B {
                uint256 public value;
            }
        "#;
        let new = r#"
            pragma solidity ^0.8.20;
            contract A { uint256 public a; }
            contract B { uint256 public b; }
            contract Vault is B, A {
                uint256 public value;
            }
        "#;
        let dir = project("reorder", old, new);
        let report = compare(&dir);
        assert!(!report.compatible);
        assert!(report.findings.iter().any(|finding| finding
            .message
            .contains("C3 storage linearization order changed")));
        assert!(report.findings.iter().any(|finding| {
            finding.kind == STORAGE_COLLISION
                && finding.variable.as_deref() == Some("a")
                && finding.old_slot == Some(0)
                && finding.new_slot == Some(1)
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_mapping_type_change() {
        let old = r#"
            pragma solidity ^0.8.20;
            contract Vault {
                mapping(address => uint256) public balances;
            }
        "#;
        let new = r#"
            pragma solidity ^0.8.20;
            contract Vault {
                mapping(address => uint128) public balances;
            }
        "#;
        let dir = project("mapping-type", old, new);
        let report = compare(&dir);
        assert!(!report.compatible);
        assert!(report.findings.iter().any(|finding| {
            finding.kind == STORAGE_COLLISION
                && finding.variable.as_deref() == Some("balances")
                && finding.old_type.as_deref() == Some("mapping(address => uint256)")
                && finding.new_type.as_deref() == Some("mapping(address => uint128)")
        }));
        let _ = fs::remove_dir_all(&dir);
    }
}
