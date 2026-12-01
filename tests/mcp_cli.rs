//! Stage 11.1: end-to-end MCP stdio lifecycle and tool calls.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{json, Value};

fn manifest_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

struct McpClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl McpClient {
    fn start(root: &Path, forge_bin: Option<&str>) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_solguard"));
        command
            .arg("mcp")
            .arg("--root")
            .arg(root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(forge_bin) = forge_bin {
            command.env("SOLGUARD_FORGE_BIN", forge_bin);
        }
        let mut child = command.spawn().expect("spawn solguard mcp");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn send_raw(&mut self, text: &str) {
        writeln!(self.stdin, "{text}").expect("write request");
        self.stdin.flush().expect("flush request");
    }

    fn read(&mut self) -> Value {
        let mut line = String::new();
        self.stdout.read_line(&mut line).expect("read response");
        serde_json::from_str(line.trim()).expect("valid JSON response")
    }

    fn request(&mut self, id: u64, method: &str, params: Value) -> Value {
        let request = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        self.send_raw(&serde_json::to_string(&request).expect("request JSON"));
        self.read()
    }

    fn notify(&mut self, method: &str) {
        let request = json!({ "jsonrpc": "2.0", "method": method });
        self.send_raw(&serde_json::to_string(&request).expect("notification JSON"));
    }

    fn initialize(&mut self) -> Value {
        let response = self.request(
            1,
            "initialize",
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "solguard-test", "version": "1.0" }
            }),
        );
        self.notify("notifications/initialized");
        response
    }

    fn call_tool(&mut self, id: u64, name: &str, arguments: Value) -> (bool, Value) {
        let response = self.request(
            id,
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        );
        let result = &response["result"];
        let is_error = result["isError"].as_bool().unwrap_or(false);
        let text = result["content"][0]["text"]
            .as_str()
            .expect("tool content text");
        let value = serde_json::from_str(text).expect("tool JSON payload");
        (is_error, value)
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn fixture() -> PathBuf {
    manifest_path("tests/fixtures/foundry_ws")
}

fn temp_project(name: &str, source: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("solguard-mcp-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).expect("src");
    std::fs::write(
        dir.join("foundry.toml"),
        "[profile.default]\nsrc = \"src\"\ntest = \"test\"\nlibs = [\"lib\"]\n",
    )
    .expect("foundry.toml");
    std::fs::write(dir.join("src/Test.sol"), source).expect("source");
    dir
}

#[test]
fn mcp_lifecycle_tools_and_jsonrpc_errors() {
    let mut client = McpClient::start(&fixture(), None);
    let init = client.initialize();
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(init["result"]["serverInfo"]["name"], "solguard");
    assert_eq!(init["result"]["serverInfo"]["version"], "0.7.0");
    assert!(init["result"]["capabilities"]["tools"].is_object());

    let ping = client.request(2, "ping", json!({}));
    assert_eq!(ping["result"], json!({}));

    let list = client.request(3, "tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().expect("tools");
    assert_eq!(tools.len(), 5);
    for expected in [
        "solguard_scan",
        "solguard_inspect_function",
        "solguard_call_graph",
        "solguard_storage_layout",
        "solguard_verify_poc",
    ] {
        assert!(
            tools.iter().any(|tool| tool["name"] == expected),
            "missing {expected}"
        );
    }
    for tool in tools {
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert!(tool["inputSchema"]["required"].is_array());
    }

    let unknown = client.request(4, "unknown/method", json!({}));
    assert_eq!(unknown["error"]["code"], -32601);
    client.send_raw("{not json");
    let parse_error = client.read();
    assert_eq!(parse_error["error"]["code"], -32700);
}

#[test]
fn mcp_inspect_function_returns_inherited_modifier_and_taint() {
    let mut client = McpClient::start(&fixture(), None);
    client.initialize();

    let (is_error, inspect) = client.call_tool(
        10,
        "solguard_inspect_function",
        json!({ "path": ".", "contract": "AssemblyVault", "function": "rotate" }),
    );
    assert!(!is_error, "{inspect}");
    assert!(inspect["source"]
        .as_str()
        .unwrap()
        .contains("function rotate"));
    assert!(inspect["modifiers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|modifier| {
            modifier["name"] == "onlyOwner"
                && modifier["source"]
                    .as_str()
                    .is_some_and(|source| source.contains("modifier onlyOwner"))
        }));
    assert!(inspect["state_variables"]["writes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|write| write["name"] == "_owner" && write["transitive"] == true));
    assert!(inspect["calls"]["internal"]
        .as_array()
        .unwrap()
        .iter()
        .any(|call| call["name"] == "_transferOwnership"));
    assert!(inspect["taint_summary"]["params"].is_array());

    let (is_error, pull) = client.call_tool(
        11,
        "solguard_inspect_function",
        json!({ "path": ".", "contract": "AssemblyVault", "function": "pull" }),
    );
    assert!(!is_error, "{pull}");
    assert!(pull["taint_summary"]["sink_mask"]
        .as_array()
        .unwrap()
        .iter()
        .any(|mask| mask == "calldata"));
    assert!(pull["calls"]["external"]
        .as_array()
        .unwrap()
        .iter()
        .any(|call| call["method"] == "safeTransfer"));

    let (is_error, yul) = client.call_tool(
        12,
        "solguard_inspect_function",
        json!({ "path": ".", "contract": "AssemblyVault", "function": "reentrantYul" }),
    );
    assert!(!is_error, "{yul}");
    assert!(yul["state_variables"]["yul"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["kind"] == "sstore"));
}

#[test]
fn mcp_storage_layout_includes_gap_and_erc7201() {
    let source = r#"
        pragma solidity ^0.8.20;
        contract Base {
            uint256 public a;
            uint256 public constant C = 1;
            uint256[48] private __gap;
        }
        contract Impl is Base {
            /// @custom:storage-location erc7201:example.main
            struct MainStorage { uint256 value; }
            uint256 public b;
        }
    "#;
    let project = temp_project("storage", source);
    let mut client = McpClient::start(&fixture(), None);
    client.initialize();
    let (is_error, layout) = client.call_tool(
        20,
        "solguard_storage_layout",
        json!({ "path": project.display().to_string(), "contract": "Impl" }),
    );
    assert!(!is_error, "{layout}");
    assert_eq!(layout["linearization"], json!(["Base", "Impl"]), "{layout}");
    assert_eq!(layout["has_gap"], true);
    assert_eq!(layout["erc7201"], true);
    assert_eq!(layout["storage_locations"][0]["location"], "example.main");
    let variables = layout["variables"].as_array().unwrap();
    let names = variables
        .iter()
        .map(|variable| variable["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(names, ["a", "C", "__gap", "b"]);
    assert_eq!(variables[2]["gap_size"], 48);
    assert_eq!(variables[1]["occupies_storage"], false);
    let _ = std::fs::remove_dir_all(project);
}

#[test]
fn mcp_call_graph_and_scan_are_structured() {
    let mut client = McpClient::start(&fixture(), None);
    client.initialize();

    let (is_error, graph) = client.call_tool(
        30,
        "solguard_call_graph",
        json!({ "path": ".", "contract": "AssemblyVault" }),
    );
    assert!(!is_error, "{graph}");
    assert!(graph["counts"]["nodes"].as_u64().unwrap() > 0);
    assert!(graph["edges"]
        .as_array()
        .unwrap()
        .iter()
        .any(|edge| { edge["kind"] == "internal" && edge["method"] == "_transferOwnership" }));
    assert!(graph["edges"]
        .as_array()
        .unwrap()
        .iter()
        .any(|edge| edge["kind"] == "external" && edge["method"] == "safeTransfer"));

    let (is_error, scan) = client.call_tool(
        31,
        "solguard_scan",
        json!({ "path": ".", "profile": "default" }),
    );
    assert!(!is_error, "{scan}");
    assert_eq!(scan["files_scanned"], 1);
    assert!(scan["summary"]["total"].as_u64().unwrap() > 0);
    let findings = scan["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    for finding in findings {
        assert!(finding["fingerprint"].as_str().is_some());
        assert!(finding["secondary_spans"].is_array());
        assert!(finding["file"].as_str().is_some_and(
            |file| file.ends_with("AssemblyVault.sol") && !file.starts_with("\\\\?\\")
        ));
    }
}

#[test]
fn mcp_verify_poc_fails_closed_without_forge() {
    let mut client = McpClient::start(&fixture(), Some("solguard-mcp-forge-missing"));
    client.initialize();
    let (is_error, result) = client.call_tool(
        40,
        "solguard_verify_poc",
        json!({
            "path": ".",
            "test_name": "ExploitTest",
            "solidity_test_code": "pragma solidity ^0.8.20; contract ExploitTest {}"
        }),
    );
    assert!(is_error, "{result}");
    assert!(
        result["error"]
            .as_str()
            .is_some_and(|error| error.contains("Foundry") || error.contains("cannot run")),
        "{result}"
    );
}
