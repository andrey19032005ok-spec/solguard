//! JSON-RPC 2.0 Language Server over stdin/stdout.
//!
//! No async runtime and no third-party LSP framework: Content-Length framing,
//! an in-memory source overlay, a persistent AST cache for imports/libraries,
//! workspace-aware re-analysis, diagnostics and suppress-next-line quick fixes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::{json, Value};

use crate::ai::AiOptions;
use crate::config::{Profile, SolguardConfig};
use crate::detector::{Confidence, Finding, Severity};
use crate::engine::{self, ScanConfig};
use crate::source;
use crate::workspace::{self, AstCache, SourceOverlay, Workspace};

pub fn run() -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let mut state = ServerState::default();

    while let Some(message) = read_message(&mut reader)? {
        let method = message.get("method").and_then(Value::as_str).unwrap_or("");
        let id = message.get("id").cloned();
        let params = message.get("params");

        match method {
            "initialize" => {
                state.set_roots(initialize_roots(params));
                respond(
                    &mut writer,
                    id,
                    json!({
                        "capabilities": {
                            "textDocumentSync": {
                                "openClose": true,
                                "change": 2,
                                "save": { "includeText": true }
                            },
                            "codeActionProvider": true,
                            "workspace": {
                                "workspaceFolders": {
                                    "supported": true
                                },
                                "didChangeWatchedFiles": {
                                    "relativePatternSupport": true
                                }
                            }
                        },
                        "serverInfo": {
                            "name": "solguard",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }),
                )?;
            }
            "initialized" => state.warm_libraries(),
            "textDocument/didOpen" => state.did_open(params, &mut writer)?,
            "textDocument/didChange" => state.did_change(params, &mut writer)?,
            "textDocument/didSave" => state.did_save(params, &mut writer)?,
            "textDocument/didClose" => state.did_close(params, &mut writer)?,
            "workspace/didChangeWatchedFiles" => {
                state.did_change_watched_files(params, &mut writer)?
            }
            "textDocument/codeAction" => {
                let actions = code_actions(&message, &state.documents);
                respond(&mut writer, id, Value::Array(actions))?;
            }
            "shutdown" => {
                respond(&mut writer, id, Value::Null)?;
            }
            "exit" => break,
            _ => {
                if let Some(id) = id {
                    respond_error(&mut writer, id, -32601, "method not found")?;
                }
            }
        }
    }

    Ok(())
}

#[derive(Debug)]
struct Document {
    source: String,
    #[allow(dead_code)]
    version: Option<i64>,
    path: Option<PathBuf>,
    findings: Vec<Finding>,
    /// Active file plus every transitive import used by the last analysis.
    dependencies: BTreeSet<PathBuf>,
}

#[derive(Debug)]
struct WorkspaceState {
    root: PathBuf,
    config: SolguardConfig,
    min_severity: Severity,
    min_confidence: Confidence,
    disabled: BTreeSet<String>,
    cache: AstCache,
    warmed: bool,
}

impl WorkspaceState {
    fn new(root: PathBuf) -> Self {
        let mut state = Self {
            root,
            config: SolguardConfig::default(),
            min_severity: Severity::Medium,
            min_confidence: Confidence::Medium,
            disabled: BTreeSet::new(),
            cache: AstCache::default(),
            warmed: false,
        };
        state.reload_config();
        state
    }

    fn reload_config(&mut self) {
        self.config = match SolguardConfig::load(&self.root) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("solguard lsp: {error:#}");
                SolguardConfig::default()
            }
        };
        let profile = self.config.profile.unwrap_or(Profile::Default);
        let (profile_severity, profile_confidence) = profile.preset();
        self.min_severity = match self.config.min_severity() {
            Ok(Some(severity)) => severity,
            Ok(None) => profile_severity,
            Err(error) => {
                eprintln!("solguard lsp: {error:#}");
                profile_severity
            }
        };
        self.min_confidence = match self.config.min_confidence() {
            Ok(Some(confidence)) => confidence,
            Ok(None) => profile_confidence,
            Err(error) => {
                eprintln!("solguard lsp: {error:#}");
                profile_confidence
            }
        };
        self.disabled = self.config.disabled_rules();
    }

    fn warm_libraries(&mut self) {
        if self.warmed {
            return;
        }
        let loaded = self.cache.warm_libraries(&self.root);
        if loaded > 0 {
            eprintln!(
                "solguard lsp: warmed {loaded} library file(s) for {} ({} cached)",
                self.root.display(),
                self.cache.len()
            );
        }
        self.warmed = true;
    }

    fn reset(&mut self) {
        self.reload_config();
        self.cache.clear();
        self.warmed = false;
        self.warm_libraries();
    }
}

#[derive(Default)]
struct ServerState {
    workspaces: BTreeMap<PathBuf, WorkspaceState>,
    overlay: SourceOverlay,
    documents: HashMap<String, Document>,
}

impl ServerState {
    fn set_roots(&mut self, roots: Vec<PathBuf>) {
        self.workspaces.clear();
        for root in roots {
            let root = workspace::project_root(&root);
            self.workspaces
                .entry(root.clone())
                .or_insert_with(|| WorkspaceState::new(root));
        }
    }

    fn nearest_root(&self, path: &Path) -> Option<PathBuf> {
        self.workspaces
            .keys()
            .filter(|root| path.starts_with(root))
            .max_by_key(|root| root.components().count())
            .cloned()
    }

    /// Returns the closest workspace root for `path`, adding a nested project
    /// root when the path lives in a package with its own config.
    fn ensure_workspace_for(&mut self, path: &Path) -> PathBuf {
        let path = workspace::normalize_path(path);
        let start = if path.is_dir() {
            path.clone()
        } else {
            path.parent().unwrap_or(&path).to_path_buf()
        };
        let candidate = workspace::project_root(&start);
        let candidate_discovered = candidate != start || has_config_marker(&start);

        if let Some(root) = self.nearest_root(&path) {
            if candidate_discovered && candidate.starts_with(&root) && candidate != root {
                self.workspaces
                    .entry(candidate.clone())
                    .or_insert_with(|| WorkspaceState::new(candidate.clone()));
                return candidate;
            }
            return root;
        }

        self.workspaces
            .entry(candidate.clone())
            .or_insert_with(|| WorkspaceState::new(candidate.clone()));
        candidate
    }

    fn warm_libraries(&mut self) {
        for workspace in self.workspaces.values_mut() {
            workspace.warm_libraries();
        }
    }

    fn warm_workspace(&mut self, root: &Path) {
        if let Some(workspace) = self.workspaces.get_mut(root) {
            workspace.warm_libraries();
        }
    }

    fn invalidate_caches(&mut self, path: &Path) {
        for workspace in self.workspaces.values_mut() {
            workspace.cache.invalidate(path);
        }
    }

    fn did_open(&mut self, params: Option<&Value>, writer: &mut impl Write) -> Result<()> {
        let Some(text_document) = params.and_then(|params| params.get("textDocument")) else {
            return Ok(());
        };
        let uri = text_document
            .get("uri")
            .and_then(Value::as_str)
            .unwrap_or("");
        if uri.is_empty() {
            return Ok(());
        }

        let text = text_document
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("");
        let version = text_document.get("version").and_then(Value::as_i64);
        let path = document_path(uri);

        if let Some(path) = &path {
            let root = self.ensure_workspace_for(path);
            self.warm_workspace(&root);
            self.overlay.insert(path.clone(), text.to_owned());
        }

        self.documents.insert(
            uri.to_owned(),
            Document {
                source: text.to_owned(),
                version,
                path: path.clone(),
                findings: Vec::new(),
                dependencies: BTreeSet::new(),
            },
        );
        self.analyze_and_publish(writer, uri)?;
        if let Some(path) = path {
            self.reanalyze_dependents(writer, &path, Some(uri))?;
        }
        Ok(())
    }

    fn did_change(&mut self, params: Option<&Value>, writer: &mut impl Write) -> Result<()> {
        let Some(params) = params else {
            return Ok(());
        };
        let uri = params
            .pointer("/textDocument/uri")
            .and_then(Value::as_str)
            .unwrap_or("");
        if uri.is_empty() {
            return Ok(());
        }
        let version = params
            .pointer("/textDocument/version")
            .and_then(Value::as_i64);
        let changes = params
            .get("contentChanges")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let previous = self
            .documents
            .get(uri)
            .map(|document| document.source.clone())
            .unwrap_or_default();
        let previous_dependencies = self
            .documents
            .get(uri)
            .map(|document| document.dependencies.clone())
            .unwrap_or_default();
        let source = apply_content_changes(&previous, &changes);
        let path = self
            .documents
            .get(uri)
            .and_then(|document| document.path.clone())
            .or_else(|| document_path(uri));

        if let Some(path) = &path {
            let root = self.ensure_workspace_for(path);
            self.warm_workspace(&root);
            self.overlay.insert(path.clone(), source.clone());
            self.invalidate_caches(path);
        }

        self.documents.insert(
            uri.to_owned(),
            Document {
                source,
                version,
                path: path.clone(),
                findings: Vec::new(),
                dependencies: previous_dependencies,
            },
        );

        match path {
            Some(path) => self.reanalyze_dependents(writer, &path, None),
            None => self.analyze_and_publish(writer, uri),
        }
    }

    fn did_save(&mut self, params: Option<&Value>, writer: &mut impl Write) -> Result<()> {
        let Some(params) = params else {
            return Ok(());
        };
        let uri = params
            .pointer("/textDocument/uri")
            .and_then(Value::as_str)
            .unwrap_or("");
        if uri.is_empty() {
            return Ok(());
        }

        let text = params.get("text").and_then(Value::as_str);
        let path = self
            .documents
            .get(uri)
            .and_then(|document| document.path.clone())
            .or_else(|| document_path(uri));

        if let Some(text) = text {
            if let Some(document) = self.documents.get_mut(uri) {
                document.source = text.to_owned();
            }
            if let Some(path) = &path {
                self.overlay.insert(path.clone(), text.to_owned());
            }
        }
        if let Some(path) = &path {
            self.invalidate_caches(path);
            self.reanalyze_dependents(writer, path, None)
        } else {
            self.analyze_and_publish(writer, uri)
        }
    }

    fn did_close(&mut self, params: Option<&Value>, writer: &mut impl Write) -> Result<()> {
        let Some(uri) = params
            .and_then(|params| params.pointer("/textDocument/uri"))
            .and_then(Value::as_str)
        else {
            return Ok(());
        };
        let path = self
            .documents
            .remove(uri)
            .and_then(|document| document.path)
            .or_else(|| document_path(uri));

        publish(writer, uri, &[])?;
        if let Some(path) = path {
            self.overlay.remove(&path);
            self.invalidate_caches(&path);
            self.reanalyze_dependents(writer, &path, None)?;
        }
        Ok(())
    }

    fn did_change_watched_files(
        &mut self,
        params: Option<&Value>,
        writer: &mut impl Write,
    ) -> Result<()> {
        let Some(changes) = params
            .and_then(|params| params.get("changes"))
            .and_then(Value::as_array)
        else {
            return Ok(());
        };

        let mut config_changed = false;
        let mut solidity_changed = false;
        for change in changes {
            let Some(path) = change
                .get("uri")
                .and_then(Value::as_str)
                .and_then(uri_to_path)
                .map(|path| workspace::normalize_path(&path))
            else {
                continue;
            };
            if is_config_file(&path) {
                config_changed = true;
                let root = self.ensure_workspace_for(&path);
                if let Some(workspace) = self.workspaces.get_mut(&root) {
                    workspace.reset();
                }
            } else if is_solidity_path(&path) {
                self.invalidate_caches(&path);
                solidity_changed = true;
            }
        }

        if config_changed || solidity_changed {
            self.reanalyze_all(writer)
        } else {
            Ok(())
        }
    }

    fn analyze(&mut self, uri: &str) -> Result<(Vec<Finding>, BTreeSet<PathBuf>)> {
        let Some(document) = self.documents.get(uri) else {
            return Ok((Vec::new(), BTreeSet::new()));
        };
        let source = document.source.clone();
        let path = document.path.clone();

        if let Some(path) = path.clone() {
            if is_solidity_path(&path) {
                let root = self.ensure_workspace_for(&path);
                self.warm_workspace(&root);
                let overlay = &self.overlay;
                let Some(workspace_state) = self.workspaces.get_mut(&root) else {
                    return Ok((Vec::new(), BTreeSet::new()));
                };
                let remappings = workspace_state.config.remappings.clone();
                let workspace = Workspace::discover_for_lsp(
                    &root,
                    &path,
                    overlay,
                    &mut workspace_state.cache,
                    &remappings,
                )?;
                let dependencies = workspace.file_paths().cloned().collect::<BTreeSet<_>>();
                let context = workspace.context_for(&path)?;
                let findings = engine::detect_context(
                    &context,
                    workspace_state.min_severity,
                    workspace_state.min_confidence,
                    &workspace_state.disabled,
                );
                return Ok((findings, dependencies));
            }
        }

        let (min_severity, min_confidence, profile, disabled) = self
            .workspaces
            .values()
            .next()
            .map(|workspace| {
                (
                    workspace.min_severity,
                    workspace.min_confidence,
                    workspace.config.profile.unwrap_or(Profile::Default),
                    workspace.disabled.clone(),
                )
            })
            .unwrap_or((
                Severity::Medium,
                Confidence::Medium,
                Profile::Default,
                BTreeSet::new(),
            ));
        let name = path
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_else(|| uri_file_name(uri));
        let mut findings = engine::scan_source(
            &name,
            &source,
            &offline_config(min_severity, min_confidence, profile),
        )?
        .scanned
        .into_iter()
        .flat_map(|file| file.findings)
        .collect::<Vec<_>>();
        findings.retain(|finding| !disabled.contains(&finding.rule_id.to_ascii_uppercase()));
        Ok((findings, BTreeSet::new()))
    }

    fn analyze_and_publish(&mut self, writer: &mut impl Write, uri: &str) -> Result<()> {
        match self.analyze(uri) {
            Ok((findings, dependencies)) => {
                if let Some(document) = self.documents.get_mut(uri) {
                    document.findings = findings;
                    document.dependencies = dependencies;
                }
                let diagnostics = self
                    .documents
                    .get(uri)
                    .map(|document| {
                        document
                            .findings
                            .iter()
                            .map(|finding| diagnostic(uri, finding, &document.source))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                publish(writer, uri, &diagnostics)
            }
            Err(error) => {
                if let Some(document) = self.documents.get_mut(uri) {
                    document.findings.clear();
                }
                publish(
                    writer,
                    uri,
                    &[json!({
                        "range": {
                            "start": { "line": 0, "character": 0 },
                            "end": { "line": 0, "character": 1 }
                        },
                        "severity": 1,
                        "source": "solguard",
                        "message": format!("solguard parse error: {error:#}"),
                    })],
                )
            }
        }
    }

    fn reanalyze_dependents(
        &mut self,
        writer: &mut impl Write,
        changed: &Path,
        skip_uri: Option<&str>,
    ) -> Result<()> {
        let targets = self
            .documents
            .iter()
            .filter(|(uri, document)| {
                skip_uri != Some(uri.as_str())
                    && (document.path.as_deref() == Some(changed)
                        || document.dependencies.contains(changed))
            })
            .map(|(uri, _)| uri.clone())
            .collect::<Vec<_>>();
        for uri in targets {
            self.analyze_and_publish(writer, &uri)?;
        }
        Ok(())
    }

    fn reanalyze_all(&mut self, writer: &mut impl Write) -> Result<()> {
        let targets = self.documents.keys().cloned().collect::<Vec<_>>();
        for uri in targets {
            self.analyze_and_publish(writer, &uri)?;
        }
        Ok(())
    }
}

fn has_config_marker(path: &Path) -> bool {
    ["foundry.toml", "remappings.txt", "solguard.toml"]
        .iter()
        .any(|name| path.join(name).is_file())
}

fn offline_config(
    min_severity: Severity,
    min_confidence: Confidence,
    profile: Profile,
) -> ScanConfig {
    ScanConfig {
        min_severity: Some(min_severity),
        min_confidence: Some(min_confidence),
        profile: Some(profile),
        include_libs: false,
        include_tests: false,
        baseline: None,
        save_baseline: None,
        git_diff: None,
        scope: None,
        verify_poc: false,
        only_verified_poc: false,
        fork_url: None,
        ai: AiOptions {
            verify: false,
            deep: false,
            fix: false,
            poc: false,
            provider: None,
            base_url: None,
            model: "deepseek-chat".to_owned(),
            show_filtered: false,
            cache: true,
            cache_root: None,
        },
    }
}

fn diagnostic(uri: &str, finding: &Finding, source: &str) -> Value {
    let severity = match finding.severity {
        Severity::Critical | Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
    };
    let related = finding
        .secondary_spans
        .iter()
        .map(|span| {
            json!({
                "location": {
                    "uri": uri,
                    "range": lsp_range_from_bytes(source, span.byte_offset, span.byte_end),
                },
                "message": span.message,
            })
        })
        .collect::<Vec<_>>();

    let mut diagnostic = json!({
        "range": lsp_range_from_bytes(source, finding.byte_offset, finding.byte_end),
        "severity": severity,
        "code": finding.rule_id,
        "source": "solguard",
        "message": format!(
            "{}: {}\n\nRecommendation: {}",
            finding.title, finding.description, finding.recommendation
        ),
    });
    if !related.is_empty() {
        diagnostic["relatedInformation"] = Value::Array(related);
    }
    diagnostic
}

/// Converts a UTF-8 byte range into an LSP range with UTF-16 columns.
fn lsp_range_from_bytes(source: &str, start: usize, end: usize) -> Value {
    let start = source::floor_boundary(source, start.min(source.len()));
    let end = source::floor_boundary(source, end.min(source.len()).max(start));
    let (start_line, start_character) = utf16_position(source, start);
    let (end_line, end_character) = utf16_position(source, end);
    json!({
        "start": { "line": start_line, "character": start_character },
        "end": { "line": end_line, "character": end_character }
    })
}

fn utf16_position(source: &str, byte: usize) -> (usize, usize) {
    let byte = source::floor_boundary(source, byte);
    let before = &source[..byte];
    let line = before.bytes().filter(|value| *value == b'\n').count();
    let line_start = before.rfind('\n').map(|index| index + 1).unwrap_or(0);
    let character = source[line_start..byte]
        .chars()
        .map(char::len_utf16)
        .sum::<usize>();
    (line, character)
}

fn publish(writer: &mut impl Write, uri: &str, diagnostics: &[Value]) -> Result<()> {
    write_message(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": { "uri": uri, "diagnostics": diagnostics }
        }),
    )
}

fn code_actions(message: &Value, documents: &HashMap<String, Document>) -> Vec<Value> {
    let Some(params) = message.get("params") else {
        return Vec::new();
    };
    let uri = params
        .pointer("/textDocument/uri")
        .and_then(Value::as_str)
        .unwrap_or("");
    let Some(document) = documents.get(uri) else {
        return Vec::new();
    };
    let start = params
        .pointer("/range/start/line")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let end = params
        .pointer("/range/end/line")
        .and_then(Value::as_u64)
        .unwrap_or(start as u64) as usize;

    let mut actions = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for finding in &document.findings {
        let line = finding.line.saturating_sub(1);
        if line < start.min(end) || line > start.max(end) {
            continue;
        }
        if !seen.insert((line, finding.column, finding.rule_id.clone())) {
            continue;
        }

        let diagnostic = diagnostic(uri, finding, &document.source);
        if let Some(action) = autofix_action(uri, finding, &document.source, &diagnostic) {
            actions.push(action);
        }
        actions.push(suppress_action(uri, finding, &document.source, &diagnostic));
    }
    actions
}

fn autofix_action(uri: &str, finding: &Finding, source: &str, diagnostic: &Value) -> Option<Value> {
    let slice = source.get(finding.byte_offset..finding.byte_end)?;
    let (title, new_text) = match finding.rule_id.as_str() {
        "SOL-115" if slice.trim() == "tx.origin" => (
            "Replace tx.origin with msg.sender (SOL-115)".to_owned(),
            "msg.sender".to_owned(),
        ),
        "SOL-122" => {
            let call = single_call(slice, &["transfer", "transferFrom"])?;
            let suffix = if slice.trim_end().ends_with(';') {
                ";"
            } else {
                ""
            };
            (
                "Wrap unchecked call in require(...) (SOL-122)".to_owned(),
                format!("{}{suffix}", wrap_call(&call, "transfer failed")),
            )
        }
        "SOL-104" => {
            let call = single_call(slice, &["send"])?;
            let suffix = if slice.trim_end().ends_with(';') {
                ";"
            } else {
                ""
            };
            (
                "Wrap unchecked call in require(...) (SOL-104)".to_owned(),
                format!("{}{suffix}", wrap_call(&call, "send failed")),
            )
        }
        _ => return None,
    };

    let range = lsp_range_from_bytes(source, finding.byte_offset, finding.byte_end);
    let mut changes = serde_json::Map::new();
    changes.insert(
        uri.to_owned(),
        json!([{ "range": range, "newText": new_text }]),
    );
    Some(json!({
        "title": title,
        "kind": "quickfix",
        "isPreferred": true,
        "diagnostics": [diagnostic.clone()],
        "edit": {
            "changes": Value::Object(changes)
        }
    }))
}

fn suppress_action(uri: &str, finding: &Finding, source: &str, diagnostic: &Value) -> Value {
    let line = finding.line.saturating_sub(1);
    let original = source.lines().nth(line).unwrap_or_default();
    let indent = original
        .chars()
        .take_while(|character| character.is_whitespace())
        .collect::<String>();
    let comment = format!(
        "{indent}// solguard-disable-next-line {}\n",
        finding.rule_id
    );
    let mut changes = serde_json::Map::new();
    changes.insert(
        uri.to_owned(),
        json!([{
            "range": {
                "start": { "line": line, "character": 0 },
                "end": { "line": line, "character": 0 }
            },
            "newText": comment
        }]),
    );
    json!({
        "title": format!("Suppress {} with solguard-disable-next-line", finding.rule_id),
        "kind": "quickfix",
        "isPreferred": false,
        "diagnostics": [diagnostic.clone()],
        "edit": {
            "changes": Value::Object(changes)
        }
    })
}

/// Returns the exact call expression when `slice` is one complete
/// `<expr>.<method>(...)` call, optionally followed by one statement semicolon.
fn single_call(slice: &str, methods: &[&str]) -> Option<String> {
    if slice.contains('\n') || slice.contains('\r') {
        return None;
    }

    let trimmed = slice.trim();
    let body = trimmed.strip_suffix(';').unwrap_or(trimmed).trim_end();
    if body.is_empty() || body.contains(';') {
        return None;
    }

    methods
        .iter()
        .find(|method| top_level_call_end(body, method).is_some())
        .map(|_| body.to_owned())
}

fn top_level_call_end(text: &str, method: &str) -> Option<usize> {
    let needle = format!(".{method}(");
    let mut depth = 0i32;
    let mut quote = None;
    let mut escaped = false;
    let mut index = 0;

    while index < text.len() {
        let character = text[index..].chars().next()?;
        if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == active {
                quote = None;
            }
            index += character.len_utf8();
            continue;
        }

        match character {
            '"' | '\'' => quote = Some(character),
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            _ => {}
        }

        if depth == 0 && text[index..].starts_with(&needle) {
            let open = index + needle.len() - 1;
            let close = matching_paren(text, open)?;
            return text[close + 1..].trim().is_empty().then_some(index);
        }

        index += character.len_utf8();
    }

    None
}

fn matching_paren(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut quote = None;
    let mut escaped = false;
    let mut index = open;

    while index < text.len() {
        let character = text[index..].chars().next()?;
        if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == active {
                quote = None;
            }
            index += character.len_utf8();
            continue;
        }

        match character {
            '"' | '\'' => quote = Some(character),
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(index);
                }
                if depth < 0 {
                    return None;
                }
            }
            _ => {}
        }
        index += character.len_utf8();
    }

    None
}

fn wrap_call(call: &str, message: &str) -> String {
    format!("require({call}, \"{message}\")")
}

fn initialize_roots(params: Option<&Value>) -> Vec<PathBuf> {
    let Some(params) = params else {
        return Vec::new();
    };
    let mut roots = params
        .get("workspaceFolders")
        .and_then(Value::as_array)
        .map(|folders| {
            folders
                .iter()
                .filter_map(|folder| folder.get("uri"))
                .filter_map(Value::as_str)
                .filter_map(uri_to_path)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    if roots.is_empty() {
        if let Some(root) = params
            .get("rootUri")
            .and_then(Value::as_str)
            .and_then(uri_to_path)
        {
            roots.push(root);
        } else if let Some(root) = params.get("rootPath").and_then(Value::as_str) {
            roots.push(PathBuf::from(root));
        }
    }

    roots
}

fn document_path(uri: &str) -> Option<PathBuf> {
    uri_to_path(uri).map(|path| workspace::normalize_path(&path))
}

fn is_solidity_path(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("sol"))
}

fn is_config_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            matches!(
                name.to_ascii_lowercase().as_str(),
                "solguard.toml" | "foundry.toml" | "remappings.txt"
            )
        })
}

fn uri_file_name(uri: &str) -> String {
    uri_to_path(uri)
        .and_then(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "Document.sol".to_owned())
}

fn uri_to_path(uri: &str) -> Option<PathBuf> {
    let raw = uri.strip_prefix("file://")?;
    let decoded = percent_decode(raw);

    #[cfg(windows)]
    let decoded = {
        let bytes = decoded.as_bytes();
        if decoded.starts_with('/') && bytes.get(2) == Some(&b':') {
            decoded[1..].to_owned()
        } else {
            decoded
        }
    };

    Some(PathBuf::from(decoded))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
            {
                output.push(high * 16 + low);
                index += 3;
                continue;
            }
        }
        output.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&output).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn apply_content_changes(source: &str, changes: &[Value]) -> String {
    let mut text = source.to_owned();
    for change in changes {
        let Some(replacement) = change.get("text").and_then(Value::as_str) else {
            continue;
        };
        let Some(range) = change.get("range") else {
            text = replacement.to_owned();
            continue;
        };
        let Some(start) = position_offset(&text, range.get("start")) else {
            text = replacement.to_owned();
            continue;
        };
        let Some(end) = position_offset(&text, range.get("end")) else {
            text = replacement.to_owned();
            continue;
        };
        if start <= end && end <= text.len() {
            text.replace_range(start..end, replacement);
        } else {
            text = replacement.to_owned();
        }
    }
    text
}

fn position_offset(text: &str, position: Option<&Value>) -> Option<usize> {
    let position = position?;
    let line = position.get("line")?.as_u64()? as usize;
    let character = position.get("character")?.as_u64()? as usize;

    let mut offset = 0;
    let mut current_line = 0;
    for segment in text.split_inclusive('\n') {
        if current_line == line {
            return line_offset(segment, character).map(|line_offset| offset + line_offset);
        }
        offset += segment.len();
        current_line += 1;
    }
    (current_line == line && character == 0).then_some(text.len())
}

fn line_offset(segment: &str, character: usize) -> Option<usize> {
    let mut utf16 = 0;
    for (byte, value) in segment.char_indices() {
        if utf16 >= character {
            return Some(byte);
        }
        utf16 += value.len_utf16();
    }
    (utf16 >= character).then_some(segment.len())
}

fn read_message(reader: &mut impl BufRead) -> Result<Option<Value>> {
    let mut content_length = None;
    let mut line = String::new();

    loop {
        line.clear();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            return Ok(None);
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some(value) = trimmed.strip_prefix("Content-Length:") {
            content_length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .context("invalid LSP Content-Length")?,
            );
        }
    }

    let length = content_length.context("LSP message without Content-Length")?;
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).context("truncated LSP body")?;
    Ok(Some(
        serde_json::from_slice(&body).context("invalid JSON-RPC body")?,
    ))
}

fn write_message(writer: &mut impl Write, message: &Value) -> Result<()> {
    let body = serde_json::to_vec(message)?;
    write!(writer, "Content-Length: {}\r\n\r\n", body.len())?;
    writer.write_all(&body)?;
    writer.flush()?;
    Ok(())
}

fn respond(writer: &mut impl Write, id: Option<Value>, result: Value) -> Result<()> {
    if let Some(id) = id {
        write_message(
            writer,
            &json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        )?;
    }
    Ok(())
}

fn respond_error(writer: &mut impl Write, id: Value, code: i64, message: &str) -> Result<()> {
    write_message(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": message }
        }),
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        apply_content_changes, lsp_range_from_bytes, percent_decode, position_offset, single_call,
    };

    #[test]
    fn lsp_ranges_use_utf16_columns() {
        let source = "contract A {\n    string s = \"😀\"; uint256 x;\n}\n";
        let start = source.find('😀').expect("emoji");
        let range = lsp_range_from_bytes(source, start, start + '😀'.len_utf8());
        assert_eq!(range["start"]["line"], 1);
        assert_eq!(range["start"]["character"], 16);
        assert_eq!(range["end"]["line"], 1);
        assert_eq!(range["end"]["character"], 18);
    }

    #[test]
    fn recognizes_only_complete_single_call_expressions() {
        assert_eq!(
            single_call("token.transfer(to, amount);", &["transfer"]).as_deref(),
            Some("token.transfer(to, amount)")
        );
        assert_eq!(
            single_call("to.send(1 ether);", &["send"]).as_deref(),
            Some("to.send(1 ether)")
        );
        assert!(single_call("token.transfer(to, amount) + 1", &["transfer"]).is_none());
        assert!(single_call("token\n.transfer(to, amount)", &["transfer"]).is_none());
        assert!(single_call("foo(token.transfer(to, amount))", &["transfer"]).is_none());
    }

    #[test]
    fn applies_full_and_incremental_content_changes() {
        let source = "contract A {\n    uint256 x;\n}\n";
        let full = apply_content_changes(source, &[json!({ "text": "contract B {}\n" })]);
        assert_eq!(full, "contract B {}\n");

        let incremental = apply_content_changes(
            source,
            &[json!({
                "range": {
                    "start": { "line": 1, "character": 4 },
                    "end": { "line": 1, "character": 14 }
                },
                "text": "address y;"
            })],
        );
        assert_eq!(incremental, "contract A {\n    address y;\n}\n");
    }

    #[test]
    fn decodes_file_uri_paths_and_utf16_positions() {
        assert_eq!(percent_decode("C%3A/My%20Project"), "C:/My Project");
        assert_eq!(
            position_offset("a\nb", Some(&json!({ "line": 1, "character": 1 }))),
            Some(3)
        );
        assert_eq!(
            position_offset("a\n", Some(&json!({ "line": 1, "character": 0 }))),
            Some(2)
        );
    }
}
