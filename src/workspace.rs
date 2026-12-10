//! Foundry/Hardhat workspace discovery and cross-file inheritance.
//!
//! The workspace layer parses report files plus every transitively imported
//! Solidity file, resolves remappings, computes contract ancestors, and builds
//! inheritance bundles for [`AnalysisContext`]. Imported `lib/`/`node_modules/`
//! files participate in semantics even when they are excluded from reporting.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use solang_parser::pt::{
    Comment, ContractPart, Expression, FunctionAttribute, FunctionDefinition, FunctionTy, Import,
    Loc, SourceUnit, SourceUnitPart, Statement, VariableAttribute, VariableDefinition, Visibility,
};
use walkdir::WalkDir;

use crate::ast::{for_each_expr_child, for_each_statement, for_each_statement_expression};

use crate::sema::{
    render_type, AnalysisContext, ContractId, ContractKind, CrossContractCall,
    CrossContractResolution, ExternalCallEnvironment, FuncId, GraphEdgeKind, IndexedContract,
    IndexedEdge, IndexedFunction, InheritedContract, InheritedFunction, WorkspaceIndex,
};
use crate::source;

const ALWAYS_SKIP_DIRS: &[&str] = &[".git", "target"];
const LIBRARY_DIRS: &[&str] = &["lib", "node_modules"];
const TEST_DIRS: &[&str] = &["test", "tests", "script"];
const MOCK_DIRS: &[&str] = &["mock", "mocks"];

#[derive(Debug, Clone)]
pub struct WorkspaceFile {
    pub source: String,
    pub source_unit: SourceUnit,
    pub comments: Vec<Comment>,
    pub imports: Vec<PathBuf>,
    pub import_aliases: HashMap<String, String>,
}

/// Unsaved editor buffers, keyed by normalized absolute path.
///
/// The LSP layer fills this map on `didOpen`/`didChange`; import resolution
/// checks the overlay before touching the filesystem.
pub type SourceOverlay = HashMap<PathBuf, String>;

/// Parsed AST cache shared by all LSP analyses in one session.
///
/// Global/library files are parsed once (either during the startup warm-up or
/// on first import) and reused by every subsequent rebuild. The active buffer
/// is always parsed fresh from the overlay.
#[derive(Debug, Default)]
pub struct AstCache {
    files: HashMap<PathBuf, WorkspaceFile>,
}

impl AstCache {
    pub fn clear(&mut self) {
        self.files.clear();
    }

    pub fn invalidate(&mut self, path: &Path) {
        self.files.remove(&normalize_path(path));
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// Parses every Solidity file under `<root>/lib` and
    /// `<root>/node_modules` once, so imports resolve from memory later.
    pub fn warm_libraries(&mut self, root: &Path) -> usize {
        let mut loaded = 0;
        for directory in LIBRARY_DIRS {
            let library_root = root.join(directory);
            if !library_root.is_dir() {
                continue;
            }
            for entry in WalkDir::new(&library_root)
                .follow_links(false)
                .into_iter()
                .filter_map(Result::ok)
            {
                if !entry.file_type().is_file() || !is_solidity(entry.path()) {
                    continue;
                }
                let path = normalize_path(entry.path());
                if self.files.contains_key(&path) {
                    continue;
                }
                if let Ok(file) = parse_workspace_file(&path) {
                    self.files.insert(path, file);
                    loaded += 1;
                }
            }
        }
        loaded
    }
}

pub struct Workspace {
    /// Detected Foundry/Hardhat project root.
    #[allow(dead_code)]
    pub root: PathBuf,
    pub report_files: Vec<PathBuf>,
    files: HashMap<PathBuf, WorkspaceFile>,
    inherited: InheritanceMap,
    external_env: ExternalCallEnvironment,
    pub index: Arc<WorkspaceIndex>,
    /// Per-file parser/import warnings.  A broken file is skipped instead of
    /// aborting the whole surface pass.
    pub warnings: Vec<String>,
}

type InheritanceMap = HashMap<PathBuf, HashMap<String, InheritedContract>>;

impl Workspace {
    #[allow(dead_code)]
    pub fn discover(input: &Path, include_libs: bool, include_tests: bool) -> Result<Self> {
        Self::discover_with_options(input, include_libs, include_tests, &[], &[])
    }

    pub fn discover_with_options(
        input: &Path,
        include_libs: bool,
        include_tests: bool,
        extra_remappings: &[String],
        exclude_paths: &[String],
    ) -> Result<Self> {
        Self::discover_impl(
            input,
            include_libs,
            include_tests,
            extra_remappings,
            exclude_paths,
            None,
        )
    }

    /// Discover a workspace while filtering the report list before parsing.
    ///
    /// Strict contest scope must be applied here, not after the AST pass: an
    /// out-of-scope file with a parser edge must never be parsed at all.
    pub fn discover_with_scope(
        input: &Path,
        include_libs: bool,
        include_tests: bool,
        extra_remappings: &[String],
        exclude_paths: &[String],
        scope: Option<&crate::scope::Scope>,
    ) -> Result<Self> {
        Self::discover_impl(
            input,
            include_libs,
            include_tests,
            extra_remappings,
            exclude_paths,
            scope,
        )
    }

    fn discover_impl(
        input: &Path,
        include_libs: bool,
        include_tests: bool,
        extra_remappings: &[String],
        exclude_paths: &[String],
        scope: Option<&crate::scope::Scope>,
    ) -> Result<Self> {
        if !input.exists() {
            bail!("path '{}' does not exist", input.display());
        }

        let input = normalize_path(input);
        let root = find_project_root(&input);
        let remappings = load_remappings(&root, extra_remappings)?;

        let mut report_files = if input.is_file() {
            if !is_solidity(&input) {
                bail!("'{}' is not a .sol file", input.display());
            }
            vec![input]
        } else if input.is_dir() {
            collect_report_files(&input, &root, include_libs, include_tests, exclude_paths)?
        } else {
            bail!(
                "path '{}' is neither a file nor a directory",
                input.display()
            );
        };
        if let Some(scope) = scope {
            report_files.retain(|path| scope.contains(path));
        }

        let mut queue = VecDeque::from(report_files.clone());
        let mut files = HashMap::new();
        let mut file_order = Vec::new();
        let mut warnings = Vec::new();

        let parsed = report_files
            .par_iter()
            .map(|path| parse_workspace_file_with_imports(path, &root, &remappings))
            .collect::<Vec<_>>();
        for item in parsed {
            match item {
                Ok((path, file, imports)) => {
                    for import in imports {
                        queue.push_back(import);
                    }
                    file_order.push(path.clone());
                    files.insert(path, file);
                }
                Err(error) => warnings.push(format!("{error:#}")),
            }
        }

        while !queue.is_empty() {
            let mut batch = Vec::new();
            while let Some(path) = queue.pop_front() {
                let path = normalize_path(&path);
                if !files.contains_key(&path) && !batch.contains(&path) {
                    batch.push(path);
                }
            }
            if batch.is_empty() {
                break;
            }

            let parsed = batch
                .par_iter()
                .map(|path| parse_workspace_file_with_imports(path, &root, &remappings))
                .collect::<Vec<_>>();
            for item in parsed {
                match item {
                    Ok((path, file, imports)) => {
                        for import in imports {
                            queue.push_back(import);
                        }
                        file_order.push(path.clone());
                        files.insert(path, file);
                    }
                    Err(error) => warnings.push(format!("{error:#}")),
                }
            }
        }

        let (inherited, external_env, index) = build_inheritance(&files, &file_order)?;

        Ok(Self {
            root,
            report_files,
            files,
            inherited,
            external_env,
            index: Arc::new(index),
            warnings,
        })
    }

    /// Builds the workspace reachable from one active editor buffer.
    ///
    /// Only the active file and its transitive imports are parsed; open buffers
    /// are read from `overlay` first, and already parsed imports come from
    /// `cache`. This keeps LSP re-analysis proportional to the affected chain
    /// instead of the whole project.
    pub fn discover_for_lsp(
        root: &Path,
        active: &Path,
        overlay: &SourceOverlay,
        cache: &mut AstCache,
        extra_remappings: &[String],
    ) -> Result<Self> {
        let root = normalize_path(root);
        let active = normalize_path(active);
        let remappings = load_remappings(&root, extra_remappings)?;

        let mut files = HashMap::new();
        let mut file_order = Vec::new();
        let mut queue = VecDeque::from([active.clone()]);

        while let Some(path) = queue.pop_front() {
            let path = normalize_path(&path);
            if files.contains_key(&path) {
                continue;
            }
            let file = load_workspace_file(&path, &root, &remappings, overlay, cache)?;
            for import in &file.imports {
                queue.push_back(import.clone());
            }
            file_order.push(path.clone());
            files.insert(path, file);
        }

        let (inherited, external_env, index) = build_inheritance(&files, &file_order)?;

        Ok(Self {
            root,
            report_files: vec![active],
            files,
            inherited,
            external_env,
            index: Arc::new(index),
            warnings: Vec::new(),
        })
    }

    /// Files participating in the last analysis (active buffer + imports).
    pub fn file_paths(&self) -> impl Iterator<Item = &PathBuf> {
        self.files.keys()
    }

    /// Builds the full semantic context for one report file, including
    /// cross-file base contracts and library metadata.
    pub fn context_for(&self, path: &Path) -> Result<AnalysisContext> {
        let path = normalize_path(path);
        let file = self
            .files
            .get(&path)
            .with_context(|| format!("workspace file '{}' was not parsed", path.display()))?;
        let inherited = self.inherited.get(&path).cloned().unwrap_or_default();

        Ok(AnalysisContext::new_with_environment(
            path,
            file.source.clone(),
            file.source_unit.clone(),
            file.comments.clone(),
            inherited,
            self.external_env.clone(),
            Some(self.index.clone()),
        ))
    }
}

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

fn find_project_root(input: &Path) -> PathBuf {
    let start = if input.is_dir() {
        input
    } else {
        input.parent().unwrap_or(input)
    };

    // Prefer explicit project configuration. `src/lib` is a common source
    // directory and must not be mistaken for a Foundry dependency root.
    for ancestor in start.ancestors() {
        if ancestor.parent().is_none() {
            break;
        }
        if ancestor.join("foundry.toml").is_file()
            || ancestor.join("remappings.txt").is_file()
            || ancestor.join("solguard.toml").is_file()
        {
            return ancestor.to_path_buf();
        }
    }

    // Fall back to dependency-directory markers only when no config file was
    // found in any ancestor.
    for ancestor in start.ancestors() {
        if ancestor.parent().is_none() {
            break;
        }
        if ancestor.join("node_modules").is_dir() || ancestor.join("lib").is_dir() {
            return ancestor.to_path_buf();
        }
    }

    start.to_path_buf()
}

/// Public project-root discovery used by config/baseline and workspace scans.
pub fn project_root(input: &Path) -> PathBuf {
    let absolute = normalize_path(input);
    find_project_root(&absolute)
}

fn collect_report_files(
    input: &Path,
    root: &Path,
    include_libs: bool,
    include_tests: bool,
    exclude_paths: &[String],
) -> Result<Vec<PathBuf>> {
    let excluded = exclude_paths
        .iter()
        .map(|path| path.trim().trim_start_matches("./").replace('\\', "/"))
        .filter(|path| !path.is_empty())
        .collect::<Vec<_>>();
    let mut files = Vec::new();

    for entry in WalkDir::new(input).follow_links(false) {
        let entry = entry.with_context(|| format!("failed to walk '{}'", input.display()))?;

        if !entry.file_type().is_file() || !is_solidity(entry.path()) {
            continue;
        }

        let relative = entry.path().strip_prefix(input).unwrap_or(entry.path());
        let relative_to_root = entry.path().strip_prefix(root).unwrap_or(relative);
        let relative_text = relative_to_root.to_string_lossy().replace('\\', "/");
        if excluded
            .iter()
            .any(|path| relative_text == *path || relative_text.starts_with(&format!("{path}/")))
        {
            continue;
        }
        if relative.components().any(|component| {
            component
                .as_os_str()
                .to_str()
                .is_some_and(|name| ALWAYS_SKIP_DIRS.contains(&name))
        }) {
            continue;
        }
        if !include_libs
            && relative.components().any(|component| {
                component
                    .as_os_str()
                    .to_str()
                    .is_some_and(|name| LIBRARY_DIRS.contains(&name))
            })
        {
            continue;
        }
        if !include_tests
            && (relative.components().any(|component| {
                component
                    .as_os_str()
                    .to_str()
                    .is_some_and(|name| TEST_DIRS.contains(&name))
            }) || is_test_file(entry.path())
                || is_mock_or_external_test_path(relative))
        {
            continue;
        }

        files.push(normalize_path(entry.path()));
    }

    files.sort();
    files.dedup();

    if files.is_empty() {
        bail!("no Solidity report files found under '{}'", input.display());
    }

    Ok(files)
}

fn is_solidity(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("sol"))
}

fn is_test_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(".t.sol") || name.ends_with(".s.sol"))
}

fn is_mock_or_external_test_path(path: &Path) -> bool {
    let components = path
        .components()
        .filter_map(|component| component.as_os_str().to_str())
        .map(|component| component.to_ascii_lowercase())
        .collect::<Vec<_>>();

    if components
        .iter()
        .any(|component| MOCK_DIRS.contains(&component.as_str()))
    {
        return true;
    }
    if components
        .windows(2)
        .any(|pair| pair[0] == "ext" && pair[1] == "wake")
    {
        return true;
    }

    path.file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.to_ascii_lowercase())
        .is_some_and(|name| name.ends_with("mock.sol") || name.ends_with("mocks.sol"))
}

// ---------------------------------------------------------------------------
// Remappings
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Remapping {
    prefix: String,
    target: PathBuf,
}

fn load_remappings(root: &Path, extra: &[String]) -> Result<Vec<Remapping>> {
    let mut remappings = Vec::new();

    for line in extra {
        if let Some(remapping) = parse_remapping(line, root) {
            remappings.push(remapping);
        }
    }

    let remappings_file = root.join("remappings.txt");
    if remappings_file.is_file() {
        let contents = fs::read_to_string(&remappings_file)
            .with_context(|| format!("cannot read '{}'", remappings_file.display()))?;
        for line in contents.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            if let Some(remapping) = parse_remapping(line, root) {
                remappings.push(remapping);
            }
        }
    }

    let foundry_file = root.join("foundry.toml");
    if foundry_file.is_file() {
        let contents = fs::read_to_string(&foundry_file)
            .with_context(|| format!("cannot read '{}'", foundry_file.display()))?;
        let value = contents
            .parse::<toml::Value>()
            .with_context(|| format!("invalid TOML in '{}'", foundry_file.display()))?;

        let arrays = value
            .get("profile")
            .and_then(toml::Value::as_table)
            .into_iter()
            .flat_map(|profiles| profiles.values())
            .chain(std::iter::once(&value))
            .filter_map(|profile| profile.get("remappings"))
            .filter_map(toml::Value::as_array);

        for array in arrays {
            for item in array.iter().filter_map(toml::Value::as_str) {
                if let Some(remapping) = parse_remapping(item, root) {
                    remappings.push(remapping);
                }
            }
        }
    }

    remappings.sort_by_key(|remapping| std::cmp::Reverse(remapping.prefix.len()));
    remappings.dedup_by(|left, right| left.prefix == right.prefix);
    Ok(remappings)
}

fn parse_remapping(line: &str, root: &Path) -> Option<Remapping> {
    let (prefix, target) = line.split_once('=')?;
    // Foundry supports `[context:]prefix=target`.
    let prefix = prefix.rsplit(':').next().unwrap_or(prefix).trim();
    let target = target.trim();
    if prefix.is_empty() || target.is_empty() {
        return None;
    }
    Some(Remapping {
        prefix: prefix.to_owned(),
        target: root.join(target),
    })
}

// ---------------------------------------------------------------------------
// Imports
// ---------------------------------------------------------------------------

fn import_strings(unit: &SourceUnit) -> Vec<String> {
    unit.0
        .iter()
        .filter_map(|part| match part {
            SourceUnitPart::ImportDirective(import) => {
                import.literal().map(|literal| literal.string.clone())
            }
            _ => None,
        })
        .collect()
}

fn import_aliases(unit: &SourceUnit) -> HashMap<String, String> {
    let mut aliases = HashMap::new();
    for part in &unit.0 {
        let SourceUnitPart::ImportDirective(Import::Rename(_, renames, _)) = part else {
            continue;
        };
        for (original, alias) in renames {
            if let Some(alias) = alias {
                aliases.insert(alias.name.clone(), original.name.clone());
            }
        }
    }
    aliases
}

fn resolve_import(
    import: &str,
    importing_dir: &Path,
    root: &Path,
    remappings: &[Remapping],
    overlay: &SourceOverlay,
) -> Option<PathBuf> {
    if import.starts_with("./") || import.starts_with("../") {
        let candidate = normalize_path(&importing_dir.join(import));
        return path_exists(&candidate, overlay).then_some(candidate);
    }

    for remapping in remappings {
        if let Some(rest) = import.strip_prefix(&remapping.prefix) {
            let candidate = normalize_path(&remapping.target.join(rest));
            if path_exists(&candidate, overlay) {
                return Some(candidate);
            }
        }
    }

    let candidates = [
        root.join(import),
        root.join("src").join(import),
        root.join("node_modules").join(import),
        importing_dir.join(import),
    ];
    for candidate in candidates {
        let candidate = normalize_path(&candidate);
        if path_exists(&candidate, overlay) {
            return Some(candidate);
        }
    }

    None
}

fn path_exists(path: &Path, overlay: &SourceOverlay) -> bool {
    overlay.contains_key(path) || path.is_file()
}

fn resolve_imports(
    unit: &SourceUnit,
    path: &Path,
    root: &Path,
    remappings: &[Remapping],
    overlay: &SourceOverlay,
) -> Vec<PathBuf> {
    let importing_dir = path.parent().unwrap_or(root);
    let mut imports = Vec::new();
    for import in import_strings(unit) {
        if let Some(resolved) = resolve_import(&import, importing_dir, root, remappings, overlay) {
            if !imports.contains(&resolved) {
                imports.push(resolved);
            }
        }
    }
    imports
}

fn load_workspace_file(
    path: &Path,
    root: &Path,
    remappings: &[Remapping],
    overlay: &SourceOverlay,
    cache: &mut AstCache,
) -> Result<WorkspaceFile> {
    if let Some(text) = overlay.get(path) {
        let mut file = parse_workspace_source(path, text)?;
        file.imports = resolve_imports(&file.source_unit, path, root, remappings, overlay);
        return Ok(file);
    }

    if let Some(cached) = cache.files.get(path) {
        let mut file = cached.clone();
        file.imports = resolve_imports(&file.source_unit, path, root, remappings, overlay);
        return Ok(file);
    }

    let mut file = parse_workspace_file(path)?;
    file.imports = resolve_imports(&file.source_unit, path, root, remappings, overlay);
    cache.files.insert(path.to_path_buf(), file.clone());
    Ok(file)
}

fn parse_workspace_file_with_imports(
    path: &Path,
    root: &Path,
    remappings: &[Remapping],
) -> Result<(PathBuf, WorkspaceFile, Vec<PathBuf>)> {
    let mut file = parse_workspace_file(path)?;
    file.imports = resolve_imports(
        &file.source_unit,
        path,
        root,
        remappings,
        &SourceOverlay::new(),
    );
    let imports = file.imports.clone();
    Ok((path.to_path_buf(), file, imports))
}

fn parse_workspace_file(path: &Path) -> Result<WorkspaceFile> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("cannot read '{}'", path.display()))?;
    parse_workspace_source(path, &raw)
}

fn parse_workspace_source(path: &Path, raw: &str) -> Result<WorkspaceFile> {
    let source_text = raw.strip_prefix('\u{feff}').unwrap_or(raw).to_owned();
    let parse_text = source::prepare_for_parser(&source_text);
    let (source_unit, comments) = solang_parser::parse(&parse_text, 0).map_err(|diagnostics| {
        anyhow::anyhow!(
            "failed to parse '{}':\n{}",
            path.display(),
            source::format_diagnostics(path, &source_text, &diagnostics)
        )
    })?;
    let import_aliases = import_aliases(&source_unit);

    Ok(WorkspaceFile {
        source: source_text,
        source_unit,
        comments,
        imports: Vec::new(),
        import_aliases,
    })
}

// ---------------------------------------------------------------------------
// Inheritance
// ---------------------------------------------------------------------------

struct ContractDecl {
    file: PathBuf,
    source: String,
    name: String,
    kind: ContractKind,
    loc: Loc,
    bases: Vec<String>,
    state_variables: Vec<VariableDefinition>,
    functions: Vec<FunctionDefinition>,
}

fn build_inheritance(
    files: &HashMap<PathBuf, WorkspaceFile>,
    file_order: &[PathBuf],
) -> Result<(InheritanceMap, ExternalCallEnvironment, WorkspaceIndex)> {
    let mut declarations = Vec::<ContractDecl>::new();
    let mut contract_keys = HashMap::<(PathBuf, String), usize>::new();

    for path in file_order {
        let Some(file) = files.get(path) else {
            continue;
        };
        for part in &file.source_unit.0 {
            let SourceUnitPart::ContractDefinition(contract) = part else {
                continue;
            };
            let name = contract
                .name
                .as_ref()
                .map(|identifier| identifier.name.clone())
                .unwrap_or_else(|| format!("<anonymous_{}>", declarations.len()));
            let kind = match contract.ty {
                solang_parser::pt::ContractTy::Contract(_) => ContractKind::Contract,
                solang_parser::pt::ContractTy::Abstract(_) => ContractKind::Abstract,
                solang_parser::pt::ContractTy::Interface(_) => ContractKind::Interface,
                solang_parser::pt::ContractTy::Library(_) => ContractKind::Library,
            };
            let mut state_variables = Vec::new();
            let mut functions = Vec::new();
            for part in &contract.parts {
                match part {
                    ContractPart::VariableDefinition(variable) => {
                        state_variables.push((**variable).clone());
                    }
                    ContractPart::FunctionDefinition(function) => {
                        functions.push((**function).clone());
                    }
                    _ => {}
                }
            }
            contract_keys.insert((path.clone(), name.clone()), declarations.len());
            declarations.push(ContractDecl {
                file: path.clone(),
                source: file.source.clone(),
                name,
                kind,
                loc: contract.loc,
                bases: contract
                    .base
                    .iter()
                    .filter_map(|base| base.name.identifiers.last().map(|id| id.name.clone()))
                    .collect(),
                state_variables,
                functions,
            });
        }
    }

    let imports_by_file = files
        .iter()
        .map(|(path, file)| (path.clone(), file.imports.clone()))
        .collect::<HashMap<_, _>>();
    let aliases_by_file = files
        .iter()
        .map(|(path, file)| (path.clone(), file.import_aliases.clone()))
        .collect::<HashMap<_, _>>();

    let mut inherited_by_file = HashMap::<PathBuf, HashMap<String, InheritedContract>>::new();
    let mut ancestor_map = vec![Vec::new(); declarations.len()];

    for (index, declaration) in declarations.iter().enumerate() {
        let ancestors = collect_ancestors(
            index,
            &declarations,
            &contract_keys,
            &imports_by_file,
            &aliases_by_file,
        );
        ancestor_map[index] = ancestors.clone();

        let mut local_state = declaration
            .state_variables
            .iter()
            .filter_map(|variable| variable.name.as_ref().map(|name| name.name.clone()))
            .collect::<HashSet<_>>();
        let function_signatures = declaration
            .functions
            .iter()
            .map(function_signature)
            .collect::<HashSet<_>>();
        let mut inherited_slots = HashMap::<(String, usize), usize>::new();

        let mut bundle = InheritedContract::default();
        for ancestor in ancestors {
            let ancestor_decl = &declarations[ancestor];
            for variable in &ancestor_decl.state_variables {
                let Some(name) = variable.name.as_ref().map(|name| name.name.clone()) else {
                    continue;
                };
                if local_state.insert(name) {
                    bundle.state_variables.push(variable.clone());
                }
            }
            for function in &ancestor_decl.functions {
                if function.ty == solang_parser::pt::FunctionTy::Constructor {
                    continue;
                }
                // Interfaces often declare the same function before the
                // concrete base implementation is visited. Keep the concrete
                // body so inherited writers and modifiers are visible.
                if function.body.is_none() {
                    continue;
                }
                let signature = function_signature(function);
                if function_signatures.contains(&signature)
                    || inherited_slots.contains_key(&signature)
                {
                    continue;
                }
                let slot = bundle.functions.len();
                bundle.functions.push(InheritedFunction {
                    definition: function.clone(),
                    origin_contract: ancestor_decl.name.clone(),
                });
                inherited_slots.insert(signature, slot);
            }
        }

        if !bundle.state_variables.is_empty() || !bundle.functions.is_empty() {
            inherited_by_file
                .entry(declaration.file.clone())
                .or_default()
                .insert(declaration.name.clone(), bundle);
        }
    }

    let units = files.values().map(|file| &file.source_unit);
    let external_env = ExternalCallEnvironment::from_source_units(units);
    let index = build_workspace_index(&declarations, &ancestor_map);

    Ok((inherited_by_file, external_env, index))
}

fn build_workspace_index(
    declarations: &[ContractDecl],
    ancestors: &[Vec<usize>],
) -> WorkspaceIndex {
    let mut index = WorkspaceIndex::default();
    let mut state_types = Vec::<HashMap<String, String>>::with_capacity(declarations.len());

    for (id, declaration) in declarations.iter().enumerate() {
        let mut types = HashMap::<String, String>::new();
        for ancestor in ancestors[id].iter().rev() {
            add_state_types(&declarations[*ancestor], &mut types, false);
        }
        add_state_types(declaration, &mut types, true);

        let mut variables = types
            .iter()
            .map(|(name, ty)| (name.clone(), ty.clone()))
            .collect::<Vec<_>>();
        variables.sort_by(|left, right| left.0.cmp(&right.0));
        state_types.push(types);

        index.indexed_contracts.push(IndexedContract {
            id,
            name: declaration.name.clone(),
            file: declaration.file.clone(),
            kind: declaration.kind,
            loc: declaration.loc,
            bases: declaration.bases.clone(),
            ancestors: ancestors[id].clone(),
            functions: Vec::new(),
            state_variables: variables,
            first_mutable_state: first_mutable_state(&declaration.state_variables),
        });

        if declaration.kind == ContractKind::Contract {
            index.contracts.insert(declaration.name.clone(), id);
        }
    }

    let mut function_by_loc = HashMap::<(ContractId, usize), FuncId>::new();
    for (id, declaration) in declarations.iter().enumerate() {
        for function in &declaration.functions {
            let function_id = index.indexed_functions.len();
            let name = function_name(function);
            let param_count = function.params.len();
            let (line, _) = source::loc_span(function.loc)
                .map(|(start, _)| source::line_column(&declaration.source, start))
                .unwrap_or((0, 0));
            let (direct_writes, direct_external_calls) = direct_effects(function, &state_types[id]);

            index.indexed_functions.push(IndexedFunction {
                id: function_id,
                contract: id,
                name: name.clone(),
                display_name: format!("{}.{}", declaration.name, name),
                file: declaration.file.clone(),
                loc: function.loc,
                line,
                param_count,
                direct_writes,
                direct_external_calls,
                definition: function.clone(),
                state_names: state_types[id].keys().cloned().collect(),
                exposed: function_is_exposed(function),
                cross_calls: Vec::new(),
                taint_summary: crate::taint::FuncTaintSummary::default(),
            });
            index.indexed_contracts[id].functions.push(function_id);
            index
                .function_lookup
                .insert((id, name, param_count), function_id);
            if let Some((start, _)) = source::loc_span(function.loc) {
                function_by_loc.insert((id, start), function_id);
            }
        }
    }

    for (id, declaration) in declarations.iter().enumerate() {
        if declaration.kind != ContractKind::Contract {
            continue;
        }
        for ancestor in &ancestors[id] {
            if matches!(
                declarations[*ancestor].kind,
                ContractKind::Interface | ContractKind::Abstract
            ) {
                let implementors = index
                    .implementors
                    .entry(declarations[*ancestor].name.clone())
                    .or_default();
                if !implementors.contains(&id) {
                    implementors.push(id);
                }
            }
        }
    }

    for (id, declaration) in declarations.iter().enumerate() {
        for function in &declaration.functions {
            let Some((start, _)) = source::loc_span(function.loc) else {
                continue;
            };
            let Some(from) = function_by_loc.get(&(id, start)).copied() else {
                continue;
            };
            let mut env = TypeEnv::new(&state_types[id], function);
            env.collect_locals(function);
            let mut resolver = CallResolver {
                index: &mut index,
                env,
                contract: id,
                function: from,
                file: declaration.file.clone(),
                function_loc: function.loc,
            };
            resolver.function(function);
        }
    }

    crate::taint::summarize_workspace(&mut index);
    index
}

fn function_is_exposed(function: &FunctionDefinition) -> bool {
    function.attributes.iter().any(|attribute| {
        matches!(
            attribute,
            FunctionAttribute::Visibility(Visibility::Public(_))
                | FunctionAttribute::Visibility(Visibility::External(_))
        )
    })
}

fn add_state_types(
    declaration: &ContractDecl,
    types: &mut HashMap<String, String>,
    overwrite: bool,
) {
    for variable in &declaration.state_variables {
        let Some(name) = variable.name.as_ref().map(|name| name.name.clone()) else {
            continue;
        };
        if overwrite || !types.contains_key(&name) {
            types.insert(name, render_type(&variable.ty));
        }
    }
}

fn first_mutable_state(variables: &[VariableDefinition]) -> Option<(String, String)> {
    variables.iter().find_map(|variable| {
        if variable.attrs.iter().any(|attribute| {
            matches!(
                attribute,
                VariableAttribute::Constant(_) | VariableAttribute::Immutable(_)
            )
        }) {
            return None;
        }
        let name = variable.name.as_ref()?.name.clone();
        Some((name, render_type(&variable.ty)))
    })
}

fn function_name(function: &FunctionDefinition) -> String {
    function
        .name
        .as_ref()
        .map(|identifier| identifier.name.clone())
        .unwrap_or_else(|| match function.ty {
            FunctionTy::Constructor => "constructor".to_owned(),
            FunctionTy::Fallback => "fallback".to_owned(),
            FunctionTy::Receive => "receive".to_owned(),
            FunctionTy::Modifier => "modifier".to_owned(),
            FunctionTy::Function => "function".to_owned(),
        })
}

fn direct_effects(
    function: &FunctionDefinition,
    state_names: &HashMap<String, String>,
) -> (std::collections::BTreeSet<String>, usize) {
    let mut writes = std::collections::BTreeSet::new();
    let mut external_calls = 0;
    let Some(body) = &function.body else {
        return (writes, external_calls);
    };

    for_each_statement(body, &mut |statement| {
        for_each_statement_expression(statement, &mut |expression| {
            scan_direct_effects(expression, state_names, &mut writes, &mut external_calls);
        });
    });

    (writes, external_calls)
}

fn scan_direct_effects(
    expression: &Expression,
    state_names: &HashMap<String, String>,
    writes: &mut std::collections::BTreeSet<String>,
    external_calls: &mut usize,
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
            if let Some(name) = root_name(left) {
                if state_names.contains_key(name) {
                    writes.insert(name.to_owned());
                }
            }
        }
        Expression::FunctionCall(_, callee, _) | Expression::FunctionCallBlock(_, callee, _) => {
            if matches!(callee.as_ref(), Expression::MemberAccess(..)) {
                *external_calls += 1;
            }
        }
        _ => {}
    }

    for_each_expr_child(expression, &mut |child| {
        scan_direct_effects(child, state_names, writes, external_calls)
    });
}

fn root_name(expression: &Expression) -> Option<&str> {
    match expression {
        Expression::Variable(identifier) => Some(identifier.name.as_str()),
        Expression::ArraySubscript(_, base, _) | Expression::ArraySlice(_, base, _, _) => {
            root_name(base)
        }
        Expression::MemberAccess(_, base, _) => root_name(base),
        Expression::Parenthesis(_, inner) => root_name(inner),
        _ => None,
    }
}

struct TypeEnv<'a> {
    state: &'a HashMap<String, String>,
    params: HashMap<String, String>,
    locals: HashMap<String, String>,
    factories: HashSet<String>,
}

impl<'a> TypeEnv<'a> {
    fn new(state: &'a HashMap<String, String>, function: &FunctionDefinition) -> Self {
        let mut params = HashMap::new();
        for (_, parameter) in &function.params {
            if let Some(parameter) = parameter {
                if let Some(name) = parameter.name.as_ref() {
                    params.insert(name.name.clone(), render_type(&parameter.ty));
                }
            }
        }
        Self {
            state,
            params,
            locals: HashMap::new(),
            factories: HashSet::new(),
        }
    }

    fn collect_locals(&mut self, function: &FunctionDefinition) {
        let Some(body) = &function.body else {
            return;
        };
        for_each_statement(body, &mut |statement| {
            let Statement::VariableDefinition(_, declaration, initializer) = statement else {
                return;
            };
            let Some(name) = declaration.name.as_ref().map(|name| name.name.clone()) else {
                return;
            };
            let declared = render_type(&declaration.ty);
            if !declared.is_empty() && declared != "unknown" && declared != "var" {
                self.locals.insert(name.clone(), declared);
            }
            if let Some(initializer) = initializer {
                if let Some(inferred) = self.initializer_type(initializer) {
                    self.locals.insert(name.clone(), inferred);
                }
                if matches!(initializer, Expression::New(..)) {
                    self.factories.insert(name);
                }
            }
        });
    }

    fn initializer_type(&self, expression: &Expression) -> Option<String> {
        match expression {
            Expression::New(_, inner) => type_name(inner),
            Expression::FunctionCall(_, callee, args) if args.len() == 1 => type_name(callee),
            Expression::Variable(identifier) => self.lookup(&identifier.name).map(str::to_owned),
            Expression::Parenthesis(_, inner) => self.initializer_type(inner),
            _ => None,
        }
    }

    fn lookup(&self, name: &str) -> Option<&str> {
        self.locals
            .get(name)
            .or_else(|| self.params.get(name))
            .or_else(|| self.state.get(name))
            .map(String::as_str)
    }
}

fn type_name(expression: &Expression) -> Option<String> {
    match expression {
        Expression::Variable(identifier) => Some(identifier.name.clone()),
        Expression::MemberAccess(_, _, member) => Some(member.name.clone()),
        Expression::FunctionCall(_, callee, _) | Expression::New(_, callee) => type_name(callee),
        Expression::Parenthesis(_, inner) => type_name(inner),
        _ => None,
    }
}

struct CallResolver<'a> {
    index: &'a mut WorkspaceIndex,
    env: TypeEnv<'a>,
    contract: ContractId,
    function: FuncId,
    file: PathBuf,
    function_loc: Loc,
}

impl CallResolver<'_> {
    fn function(&mut self, function: &FunctionDefinition) {
        let Some(body) = &function.body else {
            return;
        };
        for_each_statement(body, &mut |statement| {
            for_each_statement_expression(statement, &mut |expression| {
                self.expression(expression);
            });
        });
    }

    fn expression(&mut self, expression: &Expression) {
        match expression {
            Expression::FunctionCall(loc, callee, args) => self.call(*loc, callee, args),
            Expression::FunctionCallBlock(loc, callee, block) => {
                if let Statement::Args(_, args) = block.as_ref() {
                    let arguments = args
                        .iter()
                        .map(|argument| &argument.expr)
                        .collect::<Vec<_>>();
                    self.call_named(*loc, callee, &arguments);
                }
            }
            Expression::NamedFunctionCall(loc, callee, args) => {
                let arguments = args
                    .iter()
                    .map(|argument| &argument.expr)
                    .collect::<Vec<_>>();
                self.call_named(*loc, callee, &arguments);
            }
            _ => {}
        }

        for_each_expr_child(expression, &mut |child| self.expression(child));
    }

    fn call(&mut self, loc: Loc, callee: &Expression, args: &[Expression]) {
        if let Expression::MemberAccess(_, receiver, member) = callee {
            self.cross_call(loc, receiver, &member.name, args.len());
            return;
        }
        if let Expression::Variable(identifier) = callee {
            self.internal_call(&identifier.name, args.len());
        }
    }

    fn call_named(&mut self, loc: Loc, callee: &Expression, args: &[&Expression]) {
        if let Expression::MemberAccess(_, receiver, member) = callee {
            self.cross_call(loc, receiver, &member.name, args.len());
            return;
        }
        if let Expression::Variable(identifier) = callee {
            self.internal_call(&identifier.name, args.len());
        }
    }

    fn internal_call(&mut self, name: &str, argc: usize) {
        let Some(target) = self
            .index
            .function_lookup
            .get(&(self.contract, name.to_owned(), argc))
            .copied()
        else {
            return;
        };
        if self.index.edges.iter().any(|edge| {
            edge.from == self.function && edge.to == target && edge.kind == GraphEdgeKind::Internal
        }) {
            return;
        }
        self.index.edges.push(IndexedEdge {
            from: self.function,
            to: target,
            kind: GraphEdgeKind::Internal,
            method: Some(name.to_owned()),
            resolution: None,
        });
    }

    fn cross_call(&mut self, loc: Loc, receiver: &Expression, method: &str, argc: usize) {
        let Some(receiver_type) = self.receiver_type(receiver) else {
            return;
        };
        let factory = matches!(receiver, Expression::Variable(identifier) if self.env.factories.contains(&identifier.name));
        let Some((target_contract, target_function, resolution)) =
            resolve_cross_target(self.index, &receiver_type, method, argc, factory)
        else {
            return;
        };

        let target = self.index.indexed_functions[target_function].clone();
        let call = CrossContractCall {
            method: method.to_owned(),
            loc,
            target_contract: self.index.indexed_contracts[target_contract].name.clone(),
            target_contract_id: target_contract,
            target_function: target.name.clone(),
            target_function_id: target_function,
            target_file: target.file.clone(),
            target_line: target.line,
            resolution,
        };
        let edge = IndexedEdge {
            from: self.function,
            to: target_function,
            kind: GraphEdgeKind::CrossContract,
            method: Some(method.to_owned()),
            resolution: Some(resolution),
        };
        self.index
            .register_edge(&self.file, self.function_loc, call, edge);
    }

    fn receiver_type(&self, expression: &Expression) -> Option<String> {
        match expression {
            Expression::Variable(identifier) => {
                self.env.lookup(&identifier.name).map(str::to_owned)
            }
            Expression::FunctionCall(_, callee, args) if args.len() == 1 => type_name(callee),
            Expression::New(_, inner) => type_name(inner),
            Expression::Parenthesis(_, inner) => self.receiver_type(inner),
            _ => None,
        }
    }
}

fn resolve_cross_target(
    index: &WorkspaceIndex,
    receiver_type: &str,
    method: &str,
    argc: usize,
    factory: bool,
) -> Option<(ContractId, FuncId, CrossContractResolution)> {
    if let Some(contract) = index.contracts.get(receiver_type).copied() {
        if let Some(function) = lookup_in_hierarchy(index, contract, method, argc) {
            let resolution = if factory {
                CrossContractResolution::Factory
            } else {
                CrossContractResolution::DirectType
            };
            return Some((contract, function, resolution));
        }
    }

    let implementors = index.implementors.get(receiver_type)?;
    let mut candidates = Vec::new();
    for contract in implementors {
        if is_mock_or_external_test_path(&index.indexed_contracts[*contract].file) {
            continue;
        }
        if let Some(function) = lookup_in_hierarchy(index, *contract, method, argc) {
            candidates.push((*contract, function));
        }
    }
    candidates.dedup();
    if candidates.len() == 1 {
        let (contract, function) = candidates[0];
        return Some((
            contract,
            function,
            CrossContractResolution::UniqueImplementor,
        ));
    }

    None
}

fn lookup_in_hierarchy(
    index: &WorkspaceIndex,
    contract: ContractId,
    method: &str,
    argc: usize,
) -> Option<FuncId> {
    let contract_info = index.indexed_contracts.get(contract)?;
    for candidate in std::iter::once(contract).chain(contract_info.ancestors.iter().copied()) {
        if let Some(function) = index
            .function_lookup
            .get(&(candidate, method.to_owned(), argc))
        {
            return Some(*function);
        }
    }
    None
}

fn collect_ancestors(
    contract: usize,
    declarations: &[ContractDecl],
    contract_keys: &HashMap<(PathBuf, String), usize>,
    imports_by_file: &HashMap<PathBuf, Vec<PathBuf>>,
    aliases_by_file: &HashMap<PathBuf, HashMap<String, String>>,
) -> Vec<usize> {
    let mut ancestors = Vec::new();
    let mut visiting = HashSet::new();
    collect_ancestors_inner(
        contract,
        declarations,
        contract_keys,
        imports_by_file,
        aliases_by_file,
        &mut visiting,
        &mut ancestors,
    );
    ancestors
}

fn collect_ancestors_inner(
    contract: usize,
    declarations: &[ContractDecl],
    contract_keys: &HashMap<(PathBuf, String), usize>,
    imports_by_file: &HashMap<PathBuf, Vec<PathBuf>>,
    aliases_by_file: &HashMap<PathBuf, HashMap<String, String>>,
    visiting: &mut HashSet<usize>,
    ancestors: &mut Vec<usize>,
) {
    if !visiting.insert(contract) {
        return;
    }
    let declaration = &declarations[contract];
    for base in &declaration.bases {
        let Some(base_index) = resolve_base(
            contract,
            base,
            declarations,
            contract_keys,
            imports_by_file,
            aliases_by_file,
        ) else {
            continue;
        };
        if !ancestors.contains(&base_index) {
            ancestors.push(base_index);
            collect_ancestors_inner(
                base_index,
                declarations,
                contract_keys,
                imports_by_file,
                aliases_by_file,
                visiting,
                ancestors,
            );
        }
    }
    visiting.remove(&contract);
}

fn resolve_base(
    contract: usize,
    base: &str,
    declarations: &[ContractDecl],
    contract_keys: &HashMap<(PathBuf, String), usize>,
    imports_by_file: &HashMap<PathBuf, Vec<PathBuf>>,
    aliases_by_file: &HashMap<PathBuf, HashMap<String, String>>,
) -> Option<usize> {
    let declaration = &declarations[contract];
    let base = aliases_by_file
        .get(&declaration.file)
        .and_then(|aliases| aliases.get(base))
        .map(String::as_str)
        .unwrap_or(base);

    if let Some(index) = contract_keys.get(&(declaration.file.clone(), base.to_owned())) {
        return Some(*index);
    }

    if let Some(imports) = imports_by_file.get(&declaration.file) {
        for imported in imports {
            if let Some(index) = contract_keys.get(&(imported.clone(), base.to_owned())) {
                return Some(*index);
            }
        }
    }

    let matches = declarations
        .iter()
        .enumerate()
        .filter(|(_, candidate)| candidate.name == base)
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    if matches.len() == 1 {
        Some(matches[0])
    } else {
        None
    }
}

fn function_signature(function: &FunctionDefinition) -> (String, usize) {
    (
        function
            .name
            .as_ref()
            .map(|name| name.name.clone())
            .unwrap_or_default(),
        function.params.len(),
    )
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

pub(crate) fn normalize_path(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|directory| directory.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };

    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::Normal(part) => normalized.push(part),
        }
    }
    normalized
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{AstCache, SourceOverlay, Workspace};
    use crate::detector::Detector;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn fixture() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/foundry_ws")
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "solguard-workspace-{name}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn resolves_using_for_library_calls_as_internal() {
        let root = temp_dir("using-library");
        fs::create_dir_all(root.join("src")).expect("src dir");
        fs::write(
            root.join("foundry.toml"),
            "[profile.default]\nsrc = \"src\"\nlibs = []\n",
        )
        .expect("foundry.toml");
        fs::write(
            root.join("src/Lib.sol"),
            r#"
                pragma solidity ^0.8.20;
                library Lib {
                    function last(uint256 value) internal pure returns (uint256) {
                        return value;
                    }
                }
            "#,
        )
        .expect("library");
        fs::write(
            root.join("src/Consumer.sol"),
            r#"
                pragma solidity ^0.8.20;
                import {Lib} from "./Lib.sol";
                contract Consumer {
                    using Lib for uint256;
                    uint256 public stored;
                    function read(uint256 value) external {
                        stored = value.last();
                    }
                }
            "#,
        )
        .expect("consumer");

        let workspace = Workspace::discover(&root, false, false).expect("workspace loads");
        let context = workspace
            .context_for(&root.join("src/Consumer.sol"))
            .expect("context builds");
        let read = context
            .functions
            .iter()
            .find(|function| function.name == "read")
            .expect("read exists");
        assert!(
            read.external_calls.is_empty(),
            "using-for library call must be internal: {:?}",
            read.external_calls
        );
    }

    #[test]
    fn inherited_concrete_function_replaces_interface_stub() {
        let root = temp_dir("inherited-concrete");
        fs::create_dir_all(root.join("src")).expect("src");
        fs::write(
            root.join("foundry.toml"),
            "[profile.default]\nsrc = \"src\"\nlibs = []\n",
        )
        .expect("foundry.toml");
        fs::write(
            root.join("src/Child.sol"),
            r#"
                pragma solidity ^0.8.20;
                interface I {
                    function setValue(uint256 value) external;
                }
                abstract contract Base {
                    uint256 public value;
                    function setValue(uint256 next) external virtual {
                        value = next;
                    }
                }
                contract Child is I, Base {}
            "#,
        )
        .expect("source");

        let workspace = Workspace::discover(&root, false, false).expect("workspace");
        let context = workspace
            .context_for(&root.join("src/Child.sol"))
            .expect("context");
        let child_index = context
            .contracts
            .iter()
            .position(|contract| contract.name == "Child")
            .expect("Child contract");
        let setter = context
            .functions
            .iter()
            .find(|function| {
                function.name == "setValue" && function.contract_index == Some(child_index)
            })
            .expect("Child.setValue exists");
        assert!(setter.inherited);
        assert!(
            setter.body().is_some(),
            "concrete body must win over interface"
        );
        assert!(setter.writes_state.contains("value"));
    }

    #[test]
    fn project_root_prefers_foundry_toml_over_src_lib() {
        let root = temp_dir("src-lib-root");
        fs::create_dir_all(root.join("src/lib")).expect("src/lib");
        fs::write(
            root.join("foundry.toml"),
            "[profile.default]\nsrc = \"src\"\n",
        )
        .expect("foundry.toml");
        fs::write(root.join("src/lib/Helper.sol"), "pragma solidity ^0.8.20;").expect("helper");
        assert_eq!(super::project_root(&root.join("src")), root);
    }

    #[test]
    fn resolves_remappings_and_inherited_members() {
        let workspace = Workspace::discover(&fixture(), false, false).expect("workspace loads");
        assert_eq!(workspace.report_files.len(), 1);

        let context = workspace
            .context_for(&workspace.report_files[0])
            .expect("context builds");
        let contract_index = context
            .contracts
            .iter()
            .position(|contract| contract.name == "AssemblyVault")
            .expect("AssemblyVault exists");

        assert_eq!(
            context
                .state_variable(contract_index, "_owner")
                .map(|variable| variable.is_mutable),
            Some(true)
        );
        assert_eq!(
            context
                .state_variable(contract_index, "_status")
                .map(|variable| variable.is_mutable),
            Some(true)
        );
        assert!(context
            .functions
            .iter()
            .any(|function| { function.inherited && function.name == "_transferOwnership" }));
        assert!(context
            .functions
            .iter()
            .any(|function| { function.inherited && function.name == "nonReentrant" }));

        let rotate = context
            .functions
            .iter()
            .find(|function| function.name == "rotate")
            .expect("rotate exists");
        assert!(rotate.has_auth_check);
        assert!(context
            .call_graph
            .callees(
                context
                    .functions
                    .iter()
                    .position(|function| std::ptr::eq(function, rotate))
                    .expect("index")
            )
            .iter()
            .any(|index| context.functions[*index].name == "_transferOwnership"));
    }

    #[test]
    fn builds_cross_contract_index_and_resolves_receivers() {
        let dir = temp_dir("cross-contract");
        let source = r#"pragma solidity ^0.8.20;
            interface IVault {
                function deposit(uint256 amount) external;
            }
            interface IERC20 {
                function transfer(address to, uint256 amount) external returns (bool);
            }
            contract Vault is IVault {
                uint256 public total;
                function deposit(uint256 amount) external { total += amount; }
            }
            contract TokenA is IERC20 {
                function transfer(address, uint256) external pure returns (bool) { return true; }
            }
            contract TokenB is IERC20 {
                function transfer(address, uint256) external pure returns (bool) { return true; }
            }
            contract Caller {
                IVault public vault;
                function viaState(uint256 amount) external { vault.deposit(amount); }
                function viaCast(address target, uint256 amount) external {
                    Vault(target).deposit(amount);
                }
                function viaNew(uint256 amount) external {
                    Vault created = new Vault();
                    created.deposit(amount);
                }
                function opaque(IERC20 token, address to, uint256 amount) external {
                    token.transfer(to, amount);
                }
            }
        "#;
        fs::create_dir_all(dir.join("src")).expect("src");
        fs::write(dir.join("src/Cross.sol"), source).expect("source");

        let workspace = Workspace::discover(&dir, false, false).expect("workspace");
        let context = workspace
            .context_for(&dir.join("src/Cross.sol"))
            .expect("context");

        let vault = workspace
            .index
            .contracts
            .get("Vault")
            .copied()
            .expect("concrete Vault");
        assert!(workspace
            .index
            .implementors
            .get("IVault")
            .is_some_and(|implementors| implementors.contains(&vault)));

        let calls = context
            .functions
            .iter()
            .find(|function| function.name == "viaState")
            .expect("viaState")
            .cross_contract_calls
            .clone();
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].target_contract, "Vault");
        assert_eq!(
            calls[0].resolution,
            crate::sema::CrossContractResolution::UniqueImplementor
        );

        let cast = context
            .functions
            .iter()
            .find(|function| function.name == "viaCast")
            .expect("viaCast")
            .cross_contract_calls
            .clone();
        assert_eq!(cast.len(), 1, "{cast:?}");
        assert_eq!(
            cast[0].resolution,
            crate::sema::CrossContractResolution::DirectType
        );

        let factory = context
            .functions
            .iter()
            .find(|function| function.name == "viaNew")
            .expect("viaNew")
            .cross_contract_calls
            .clone();
        assert_eq!(factory.len(), 1, "{factory:?}");
        assert_eq!(
            factory[0].resolution,
            crate::sema::CrossContractResolution::Factory
        );

        let opaque = context
            .functions
            .iter()
            .find(|function| function.name == "opaque")
            .expect("opaque");
        assert!(opaque.cross_contract_calls.is_empty());

        let target = workspace
            .index
            .indexed_functions
            .iter()
            .find(|function| function.display_name == "Vault.deposit")
            .expect("Vault.deposit");
        let effects = workspace.index.transitive_effects(target.id);
        assert!(effects.writes.contains("total"), "{effects:?}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cross_contract_cycles_terminate() {
        let dir = temp_dir("cross-cycle");
        let source = r#"pragma solidity ^0.8.20;
            contract A {
                B public b;
                function ping() external { b.pong(); }
            }
            contract B {
                A public a;
                function pong() external { a.ping(); }
            }
        "#;
        fs::create_dir_all(dir.join("src")).expect("src");
        fs::write(dir.join("src/Cycle.sol"), source).expect("source");

        let workspace = Workspace::discover(&dir, false, false).expect("workspace");
        let context = workspace
            .context_for(&dir.join("src/Cycle.sol"))
            .expect("context");
        assert!(context
            .functions
            .iter()
            .find(|function| function.name == "ping")
            .is_some_and(|function| !function.cross_contract_calls.is_empty()));

        let ping = workspace
            .index
            .indexed_functions
            .iter()
            .find(|function| function.display_name == "A.ping")
            .expect("A.ping");
        let effects = workspace.index.transitive_effects(ping.id);
        assert_eq!(effects.external_calls, 2, "{effects:?}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn taint_summaries_flow_through_cross_contract_calls() {
        let dir = temp_dir("cross-taint");
        let source = r#"pragma solidity ^0.8.20;
            contract Helper {
                function sink(address target) external {
                    target.call("");
                }
            }
            contract Caller {
                Helper public helper;
                function run(address target) external {
                    helper.sink(target);
                }
            }
        "#;
        fs::create_dir_all(dir.join("src")).expect("src");
        fs::write(dir.join("src/Taint.sol"), source).expect("source");

        let workspace = Workspace::discover(&dir, false, false).expect("workspace");
        let context = workspace
            .context_for(&dir.join("src/Taint.sol"))
            .expect("context");
        let run = context
            .functions
            .iter()
            .find(|function| function.name == "run")
            .expect("run");
        assert!(
            run.taint_summary.param_to_sink.contains(&0),
            "{:?}",
            run.taint_summary
        );

        let sink = workspace
            .index
            .indexed_functions
            .iter()
            .find(|function| function.display_name == "Helper.sink")
            .expect("Helper.sink");
        assert!(
            sink.taint_summary.param_to_sink.contains(&0),
            "{:?}",
            sink.taint_summary
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn taint_upgrades_sol129_across_contracts() {
        let dir = temp_dir("sol129-cross");
        let source = r#"pragma solidity ^0.8.20;
            interface IERC20 {
                function safeTransferFrom(address from, address to, uint256 amount) external;
            }
            contract Vault {
                IERC20 public token;
                function pullFunds(address user, uint256 amount) external {
                    token.safeTransferFrom(user, address(this), amount);
                }
            }
            contract Router {
                Vault public vault;
                function zap(address user, uint256 amount) external {
                    vault.pullFunds(user, amount);
                }
            }
        "#;
        fs::create_dir_all(dir.join("src")).expect("src");
        fs::write(dir.join("src/Router.sol"), source).expect("source");

        let workspace = Workspace::discover(&dir, false, false).expect("workspace");
        let context = workspace
            .context_for(&dir.join("src/Router.sol"))
            .expect("context");
        let findings = crate::detectors::ArbitraryFromErc20Detector.check(&context);
        assert!(
            findings
                .iter()
                .any(|finding| finding.description.contains("Router.zap")),
            "{findings:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn taint_upgrades_sol137_cross_contract_reentrancy() {
        let dir = temp_dir("sol137-cross");
        let source = r#"pragma solidity ^0.8.20;
            contract Strategy {
                function notify() external {
                    (bool ok, ) = msg.sender.call("");
                    require(ok, "call");
                }
            }
            contract Vault {
                Strategy public strategy;
                uint256 public totalAssets;
                function run() external {
                    strategy.notify();
                    totalAssets = 0;
                }
            }
        "#;
        fs::create_dir_all(dir.join("src")).expect("src");
        fs::write(dir.join("src/Vault.sol"), source).expect("source");

        let workspace = Workspace::discover(&dir, false, false).expect("workspace");
        let context = workspace
            .context_for(&dir.join("src/Vault.sol"))
            .expect("context");
        let findings = crate::detectors::CrossContractReentrancyDetector.check(&context);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule_id, "SOL-137");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn include_flags_control_report_files() {
        let default = Workspace::discover(&fixture(), false, false).expect("workspace");
        assert_eq!(default.report_files.len(), 1);

        let with_libs = Workspace::discover(&fixture(), true, false).expect("workspace");
        assert!(with_libs.report_files.len() > default.report_files.len());

        let with_tests = Workspace::discover(&fixture(), false, true).expect("workspace");
        assert!(with_tests.report_files.len() > default.report_files.len());
    }

    #[test]
    fn default_report_files_skip_mocks_and_wake_fixtures() {
        let dir = temp_dir("mocks");
        for (relative, name) in [
            ("src/Keep.sol", "Keep"),
            ("src/FooMock.sol", "FooMock"),
            ("contracts/mocks/Dummy.sol", "Dummy"),
            ("ext/wake/Weird.sol", "Weird"),
            ("test/Test.sol", "Test"),
        ] {
            let path = dir.join(relative);
            fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
            fs::write(
                path,
                format!("pragma solidity ^0.8.20; contract {name} {{}}"),
            )
            .expect("source");
        }

        let default = Workspace::discover(&dir, false, false).expect("workspace");
        let names = default
            .report_files
            .iter()
            .filter_map(|path| path.file_name())
            .filter_map(|name| name.to_str())
            .collect::<Vec<_>>();
        assert_eq!(names, vec!["Keep.sol"]);

        let with_tests = Workspace::discover(&dir, false, true).expect("workspace");
        assert_eq!(with_tests.report_files.len(), 5);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn project_root_does_not_climb_to_the_filesystem_root() {
        let dir = temp_dir("root-discovery");
        fs::create_dir_all(dir.join("src")).expect("src");
        assert_eq!(
            super::project_root(&dir),
            super::normalize_path(&dir),
            "project discovery must not treat the filesystem root as a project"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lsp_overlay_resolves_imports_and_inherited_state() {
        let root = fixture();
        let active = root.join("src/AssemblyVault.sol");
        let source = r#"pragma solidity ^0.8.20;
            import "@openzeppelin/contracts/access/Ownable.sol";
            contract OverlayVault is Ownable {
                function ownerSlot() external view returns (address) {
                    return _owner;
                }
            }
        "#;
        let overlay = SourceOverlay::from([(active.clone(), source.to_owned())]);
        let mut cache = AstCache::default();

        let workspace = Workspace::discover_for_lsp(&root, &active, &overlay, &mut cache, &[])
            .expect("LSP workspace");
        assert!(
            workspace.file_paths().count() > 1,
            "imports must participate in the chain"
        );
        assert!(cache.len() > 0, "imported ASTs are cached");

        let context = workspace.context_for(&active).expect("context");
        let contract = context
            .contracts
            .iter()
            .position(|contract| contract.name == "OverlayVault")
            .expect("OverlayVault");
        assert_eq!(
            context
                .state_variable(contract, "_owner")
                .map(|variable| variable.is_mutable),
            Some(true)
        );
    }

    #[test]
    fn library_warmup_populates_the_ast_cache() {
        let mut cache = AstCache::default();
        assert!(cache.warm_libraries(&fixture()) > 0);
        assert!(cache.len() > 0);
    }
}
