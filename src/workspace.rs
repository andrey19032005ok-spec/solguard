//! Foundry/Hardhat workspace discovery and cross-file inheritance.
//!
//! The workspace layer parses report files plus every transitively imported
//! Solidity file, resolves remappings, computes contract ancestors, and builds
//! inheritance bundles for [`AnalysisContext`]. Imported `lib/`/`node_modules/`
//! files participate in semantics even when they are excluded from reporting.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use solang_parser::pt::{
    Comment, ContractPart, FunctionDefinition, Import, SourceUnit, SourceUnitPart,
    VariableDefinition,
};
use walkdir::WalkDir;

use crate::sema::{AnalysisContext, ExternalCallEnvironment, InheritedContract, InheritedFunction};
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
        if !input.exists() {
            bail!("path '{}' does not exist", input.display());
        }

        let input = normalize_path(input);
        let root = find_project_root(&input);
        let remappings = load_remappings(&root, extra_remappings)?;

        let report_files = if input.is_file() {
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

        let mut queue = VecDeque::from(report_files.clone());
        let mut files = HashMap::new();
        let mut file_order = Vec::new();

        let parsed = report_files
            .par_iter()
            .map(|path| parse_workspace_file_with_imports(path, &root, &remappings))
            .collect::<Result<Vec<_>>>()?;
        for (path, file, imports) in parsed {
            for import in imports {
                queue.push_back(import);
            }
            file_order.push(path.clone());
            files.insert(path, file);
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
                .collect::<Result<Vec<_>>>()?;
            for (path, file, imports) in parsed {
                for import in imports {
                    queue.push_back(import);
                }
                file_order.push(path.clone());
                files.insert(path, file);
            }
        }

        let (inherited, external_env) = build_inheritance(&files, &file_order)?;

        Ok(Self {
            root,
            report_files,
            files,
            inherited,
            external_env,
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

        let (inherited, external_env) = build_inheritance(&files, &file_order)?;

        Ok(Self {
            root,
            report_files: vec![active],
            files,
            inherited,
            external_env,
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

    for ancestor in start.ancestors() {
        if ancestor.parent().is_none() {
            break;
        }
        if ancestor.join("foundry.toml").is_file()
            || ancestor.join("remappings.txt").is_file()
            || ancestor.join("solguard.toml").is_file()
            || ancestor.join("node_modules").is_dir()
            || ancestor.join("lib").is_dir()
        {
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
    name: String,
    bases: Vec<String>,
    state_variables: Vec<VariableDefinition>,
    functions: Vec<FunctionDefinition>,
}

fn build_inheritance(
    files: &HashMap<PathBuf, WorkspaceFile>,
    file_order: &[PathBuf],
) -> Result<(InheritanceMap, ExternalCallEnvironment)> {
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
                name,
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

    for (index, declaration) in declarations.iter().enumerate() {
        let ancestors = collect_ancestors(
            index,
            &declarations,
            &contract_keys,
            &imports_by_file,
            &aliases_by_file,
        );

        let mut local_state = declaration
            .state_variables
            .iter()
            .filter_map(|variable| variable.name.as_ref().map(|name| name.name.clone()))
            .collect::<HashSet<_>>();
        let mut function_signatures = declaration
            .functions
            .iter()
            .map(function_signature)
            .collect::<HashSet<_>>();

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
                if function_signatures.insert(function_signature(function)) {
                    bundle.functions.push(InheritedFunction {
                        definition: function.clone(),
                        origin_contract: ancestor_decl.name.clone(),
                    });
                }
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

    Ok((inherited_by_file, external_env))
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
