//! LSP workspace mode: root discovery, VFS overlay, dependency updates and
//! watched configuration reloads.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_project(name: &str) -> PathBuf {
    let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "solguard-lsp-workspace-{name}-{}-{nonce}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).expect("src dir");
    fs::create_dir_all(dir.join("lib/oz")).expect("lib dir");
    dir
}

fn file_uri(path: &Path) -> String {
    let text = path.to_string_lossy().replace('\\', "/");
    let prefix = if cfg!(windows) { "file:///" } else { "file://" };
    format!("{prefix}{text}")
}

fn send(stdin: &mut ChildStdin, message: &Value) {
    let body = serde_json::to_vec(message).expect("serialize LSP");
    write!(stdin, "Content-Length: {}\r\n\r\n", body.len()).expect("header");
    stdin.write_all(&body).expect("body");
    stdin.flush().expect("flush");
}

fn read_message(reader: &mut BufReader<ChildStdout>) -> Value {
    let mut length = 0;
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line).expect("header");
        assert!(read > 0, "server closed stdout");
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some(value) = trimmed.strip_prefix("Content-Length:") {
            length = value.trim().parse::<usize>().expect("length");
        }
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).expect("body");
    serde_json::from_slice(&body).expect("json")
}

fn read_until(reader: &mut BufReader<ChildStdout>, predicate: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..80 {
        let message = read_message(reader);
        if predicate(&message) {
            return message;
        }
    }
    panic!("expected LSP message");
}

struct Client {
    child: Child,
    stdin: ChildStdin,
    reader: BufReader<ChildStdout>,
}

impl Client {
    fn start(root: &Path, folders_only: bool) -> Self {
        Self::start_folders(&[root.to_path_buf()], folders_only)
    }

    fn start_folders(roots: &[PathBuf], folders_only: bool) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_analyzer"))
            .arg("lsp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start analyzer lsp");
        let mut stdin = child.stdin.take().expect("stdin");
        let stdout = child.stdout.take().expect("stdout");
        let mut reader = BufReader::new(stdout);

        let first = roots.first().expect("at least one workspace root");
        let uri = file_uri(first);
        let folders = roots
            .iter()
            .map(|root| json!({ "uri": file_uri(root), "name": root.display().to_string() }))
            .collect::<Vec<_>>();
        let params = if folders_only {
            json!({
                "processId": null,
                "rootUri": null,
                "workspaceFolders": folders,
                "capabilities": {}
            })
        } else {
            json!({
                "processId": null,
                "rootUri": uri,
                "workspaceFolders": folders,
                "capabilities": {}
            })
        };
        send(
            &mut stdin,
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params }),
        );
        let initialize = read_until(&mut reader, |message| message["id"] == 1);
        assert_eq!(initialize["result"]["serverInfo"]["name"], "solguard");
        send(
            &mut stdin,
            &json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
        );

        Self {
            child,
            stdin,
            reader,
        }
    }

    fn open(&mut self, path: &Path, source: &str) {
        send(
            &mut self.stdin,
            &json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": {
                        "uri": file_uri(path),
                        "languageId": "solidity",
                        "version": 1,
                        "text": source
                    }
                }
            }),
        );
    }

    fn change(&mut self, path: &Path, version: i64, source: &str) {
        send(
            &mut self.stdin,
            &json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {
                    "textDocument": { "uri": file_uri(path), "version": version },
                    "contentChanges": [{ "text": source }]
                }
            }),
        );
    }

    fn diagnostics_for(&mut self, path: &Path) -> Vec<Value> {
        let uri = file_uri(path);
        let publish = read_until(&mut self.reader, |message| {
            message["method"] == "textDocument/publishDiagnostics"
                && message["params"]["uri"] == uri
        });
        publish["params"]["diagnostics"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    fn notify_watched(&mut self, path: &Path, kind: i64) {
        send(
            &mut self.stdin,
            &json!({
                "jsonrpc": "2.0",
                "method": "workspace/didChangeWatchedFiles",
                "params": {
                    "changes": [{ "uri": file_uri(path), "type": kind }]
                }
            }),
        );
    }

    fn shutdown(mut self) {
        send(
            &mut self.stdin,
            &json!({ "jsonrpc": "2.0", "id": 99, "method": "shutdown", "params": null }),
        );
        let _ = read_until(&mut self.reader, |message| message["id"] == 99);
        send(
            &mut self.stdin,
            &json!({ "jsonrpc": "2.0", "method": "exit" }),
        );
        let _ = self.child.wait();
    }
}

fn has_code(diagnostics: &[Value], code: &str) -> bool {
    diagnostics
        .iter()
        .any(|diagnostic| diagnostic["code"] == code)
}

fn safe_ownable() -> &'static str {
    r#"pragma solidity ^0.8.20;
contract Ownable {
    address public owner;

    modifier gate() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function transferOwnership(address newOwner) external gate {
        owner = newOwner;
    }
}"#
}

fn safe_vault() -> &'static str {
    r#"pragma solidity ^0.8.20;
import "@oz/Ownable.sol";
contract Vault is Ownable {
    function destroy() external gate {
        selfdestruct(payable(msg.sender));
    }
}"#
}

#[test]
fn workspace_context_uses_inherited_modifiers_and_reanalyzes_edits() {
    let project = temp_project("inheritance");
    fs::write(project.join("remappings.txt"), "@oz/=lib/oz/\n").expect("remappings");
    fs::write(project.join("lib/oz/Ownable.sol"), safe_ownable()).expect("base");
    let vault = project.join("src/Vault.sol");
    fs::write(&vault, safe_vault()).expect("vault");

    let mut client = Client::start(&project, false);
    client.open(&vault, safe_vault());
    let diagnostics = client.diagnostics_for(&vault);
    assert!(
        !has_code(&diagnostics, "SOL-105"),
        "inherited gate() must authorize selfdestruct: {diagnostics:?}"
    );

    let unprotected = safe_vault().replace("external gate", "external");
    client.change(&vault, 2, &unprotected);
    let diagnostics = client.diagnostics_for(&vault);
    assert!(
        has_code(&diagnostics, "SOL-105"),
        "removing the inherited modifier must expose SOL-105: {diagnostics:?}"
    );

    client.shutdown();
    let _ = fs::remove_dir_all(&project);
}

#[test]
fn unsaved_import_overlay_updates_dependent_files() {
    let project = temp_project("overlay");
    fs::write(project.join("remappings.txt"), "@oz/=lib/oz/\n").expect("remappings");
    let base = project.join("lib/oz/Ownable.sol");
    fs::write(&base, safe_ownable()).expect("base");
    let vault = project.join("src/Vault.sol");
    fs::write(&vault, safe_vault()).expect("vault");

    let mut client = Client::start(&project, true);
    client.open(&base, safe_ownable());
    let _ = client.diagnostics_for(&base);
    client.open(&vault, safe_vault());
    let diagnostics = client.diagnostics_for(&vault);
    assert!(!has_code(&diagnostics, "SOL-105"));

    let unprotected_base = safe_ownable().replace(
        "require(msg.sender == owner, \"not owner\");",
        "// authorization removed in the editor",
    );
    client.change(&base, 2, &unprotected_base);
    let diagnostics = client.diagnostics_for(&vault);
    assert!(
        has_code(&diagnostics, "SOL-105"),
        "Vault must be reanalyzed when its imported base buffer changes: {diagnostics:?}"
    );

    client.shutdown();
    let _ = fs::remove_dir_all(&project);
}

#[test]
fn watched_remappings_rebuilds_import_resolution() {
    let project = temp_project("remappings");
    fs::create_dir_all(project.join("lib/safe")).expect("safe dir");
    fs::create_dir_all(project.join("lib/unsafe")).expect("unsafe dir");
    fs::write(project.join("lib/safe/Ownable.sol"), safe_ownable()).expect("safe base");
    let unsafe_ownable = safe_ownable().replace(
        "require(msg.sender == owner, \"not owner\");",
        "// authorization removed",
    );
    fs::write(project.join("lib/unsafe/Ownable.sol"), unsafe_ownable).expect("unsafe base");

    let remappings = project.join("remappings.txt");
    fs::write(&remappings, "@oz/=lib/safe/\n").expect("remappings");
    let vault = project.join("src/Vault.sol");
    fs::write(&vault, safe_vault()).expect("vault");

    let mut client = Client::start(&project, false);
    client.open(&vault, safe_vault());
    let diagnostics = client.diagnostics_for(&vault);
    assert!(!has_code(&diagnostics, "SOL-105"));

    fs::write(&remappings, "@oz/=lib/unsafe/\n").expect("rewrite remappings");
    client.notify_watched(&remappings, 2);
    let diagnostics = client.diagnostics_for(&vault);
    assert!(
        has_code(&diagnostics, "SOL-105"),
        "watched remappings must rebuild the imported inheritance chain: {diagnostics:?}"
    );

    client.shutdown();
    let _ = fs::remove_dir_all(&project);
}

#[test]
fn watched_config_reloads_disabled_rules_without_restart() {
    let project = temp_project("config");
    let vault = project.join("src/Vault.sol");
    fs::write(
        &vault,
        r#"pragma solidity ^0.8.20;
contract Vault {
    address owner;
    function auth() external view {
        require(tx.origin == owner, "bad auth");
    }
}"#,
    )
    .expect("vault");
    let config = project.join("solguard.toml");
    fs::write(&config, "disabled_rules = [\"SOL-115\"]\n").expect("config");

    let mut client = Client::start(&project, false);
    client.open(&vault, &fs::read_to_string(&vault).expect("read vault"));
    let diagnostics = client.diagnostics_for(&vault);
    assert!(!has_code(&diagnostics, "SOL-115"));

    fs::write(&config, "disabled_rules = []\n").expect("rewrite config");
    client.notify_watched(&config, 2);
    let diagnostics = client.diagnostics_for(&vault);
    assert!(
        has_code(&diagnostics, "SOL-115"),
        "watched solguard.toml must re-enable SOL-115: {diagnostics:?}"
    );

    client.shutdown();
    let _ = fs::remove_dir_all(&project);
}

fn seed_multi_root(name: &str) -> (PathBuf, PathBuf, PathBuf) {
    let monorepo = temp_project(name);
    let v1 = monorepo.join("packages/contracts-v1");
    let v2 = monorepo.join("packages/contracts-v2");
    for package in [&v1, &v2] {
        fs::create_dir_all(package.join("src")).expect("package src");
        fs::create_dir_all(package.join("lib/oz")).expect("package lib");
        fs::write(package.join("remappings.txt"), "@oz/=lib/oz/\n").expect("package remappings");
    }

    fs::write(v1.join("lib/oz/Ownable.sol"), safe_ownable()).expect("safe base");
    let unsafe_ownable = safe_ownable().replace(
        "require(msg.sender == owner, \"not owner\");",
        "// authorization removed",
    );
    fs::write(v2.join("lib/oz/Ownable.sol"), unsafe_ownable).expect("unsafe base");
    fs::write(v1.join("src/Vault.sol"), safe_vault()).expect("v1 vault");
    fs::write(v2.join("src/Vault.sol"), safe_vault()).expect("v2 vault");

    (monorepo, v1, v2)
}

#[test]
fn multi_root_uses_each_workspace_remappings() {
    let (monorepo, v1, v2) = seed_multi_root("multi-root");
    let mut client = Client::start_folders(&[v1.clone(), v2.clone()], true);
    let source = safe_vault();

    client.open(&v1.join("src/Vault.sol"), source);
    let diagnostics = client.diagnostics_for(&v1.join("src/Vault.sol"));
    assert!(
        !has_code(&diagnostics, "SOL-105"),
        "v1 must resolve the safe Ownable: {diagnostics:?}"
    );

    client.open(&v2.join("src/Vault.sol"), source);
    let diagnostics = client.diagnostics_for(&v2.join("src/Vault.sol"));
    assert!(
        has_code(&diagnostics, "SOL-105"),
        "v2 must resolve its own unsafe Ownable: {diagnostics:?}"
    );

    client.shutdown();
    let _ = fs::remove_dir_all(&monorepo);
}

#[test]
fn nested_project_roots_are_discovered_from_a_monorepo_root() {
    let (monorepo, v1, v2) = seed_multi_root("nested-root");
    let mut client = Client::start(&monorepo, false);
    let source = safe_vault();

    client.open(&v1.join("src/Vault.sol"), source);
    let diagnostics = client.diagnostics_for(&v1.join("src/Vault.sol"));
    assert!(
        !has_code(&diagnostics, "SOL-105"),
        "nested v1 workspace must resolve the safe Ownable: {diagnostics:?}"
    );

    client.open(&v2.join("src/Vault.sol"), source);
    let diagnostics = client.diagnostics_for(&v2.join("src/Vault.sol"));
    assert!(
        has_code(&diagnostics, "SOL-105"),
        "nested v2 workspace must resolve its unsafe Ownable: {diagnostics:?}"
    );

    client.shutdown();
    let _ = fs::remove_dir_all(&monorepo);
}
