//! Stage 11.1: end-to-end MCP stdio lifecycle and tool calls.

use std::fs;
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

const FUZZ_VAULT: &str = r#"
pragma solidity ^0.8.20;

interface IERC20 {
    function balanceOf(address account) external view returns (uint256);
}

contract Vault {
    address public owner;
    IERC20 public token;
    uint256 public totalAssets;

    constructor(address owner_, IERC20 token_) {
        owner = owner_;
        token = token_;
    }

    function deposit(uint256 assets) external {
        totalAssets += assets;
    }

    function withdraw(uint256 assets) external {
        totalAssets -= assets;
    }
}
"#;

const UPGRADE_V1: &str = r#"
pragma solidity ^0.8.20;

contract Vault {
    address public owner;
    uint256 public total;
    uint256[48] private __gap;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function withdraw() external onlyOwner {}
}
"#;

const UPGRADE_V2: &str = r#"
pragma solidity ^0.8.20;

contract Vault {
    address public owner;
    uint128 public total;
    uint256 public extra;
    uint256[47] private __gap;

    function withdraw() external {}

    function sweep() external {}
}
"#;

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
    assert_eq!(init["result"]["serverInfo"]["version"], "1.0.8");
    assert!(init["result"]["capabilities"]["tools"].is_object());

    let ping = client.request(2, "ping", json!({}));
    assert_eq!(ping["result"], json!({}));

    let list = client.request(3, "tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().expect("tools");
    assert_eq!(tools.len(), 9);
    for expected in [
        "solguard_scan",
        "solguard_inspect_function",
        "solguard_call_graph",
        "solguard_storage_layout",
        "solguard_verify_poc",
        "solguard_generate_fuzz_harness",
        "solguard_diff_upgrade",
        "solguard_query_kb",
        "solguard_attack_surface",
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
fn mcp_prompts_and_rules_resource() {
    let mut client = McpClient::start(&fixture(), None);
    let init = client.initialize();
    assert!(init["result"]["capabilities"]["prompts"].is_object());
    assert!(init["result"]["capabilities"]["resources"].is_object());

    let prompts = client.request(50, "prompts/list", json!({}));
    let prompts = prompts["result"]["prompts"].as_array().expect("prompts");
    assert_eq!(prompts.len(), 3);
    for expected in ["audit-workspace", "prove-finding", "review-pr-diff"] {
        assert!(
            prompts.iter().any(|prompt| prompt["name"] == expected),
            "missing {expected}"
        );
    }

    let prompt = client.request(
        51,
        "prompts/get",
        json!({ "name": "audit-workspace", "arguments": { "path": "." } }),
    );
    let text = prompt["result"]["messages"][0]["content"]["text"]
        .as_str()
        .expect("prompt text");
    assert!(text.contains("solguard_scan"));
    assert!(text.contains("solguard_verify_poc"));

    let resources = client.request(52, "resources/list", json!({}));
    assert_eq!(
        resources["result"]["resources"][0]["uri"],
        "solguard://rules"
    );

    let resource = client.request(53, "resources/read", json!({ "uri": "solguard://rules" }));
    let catalog = resource["result"]["contents"][0]["text"]
        .as_str()
        .expect("rules catalog");
    assert!(catalog.contains("## SOL-104"));
    assert!(catalog.contains("## SOL-143"));
    assert_eq!(catalog.matches("## SOL-").count(), 28);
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
fn mcp_verify_poc_uses_sandboxed_mock_forge_and_fails_closed() {
    let forge = mock_forge_script();
    let mut client = McpClient::start(&fixture(), Some(forge.to_str().expect("forge path")));
    client.initialize();
    let (is_error, result) = client.call_tool(
        40,
        "solguard_verify_poc",
        json!({
            "path": ".",
            "test_name": "ExploitTest",
            "solidity_test_code": "pragma solidity ^0.8.20; contract ExploitTest { function testExploit() public {} }"
        }),
    );
    assert!(!is_error, "{result}");
    assert_eq!(result["passed"], true, "{result}");
    assert_eq!(result["gas_used"], 12345, "{result}");
    assert!(result["compiler_error"].is_null(), "{result}");
    assert!(result["stdout_trace"]
        .as_str()
        .is_some_and(|trace| trace.contains("[PASS]")));
    let _ = fs::remove_file(forge);

    let mut missing = McpClient::start(&fixture(), Some("solguard-mcp-forge-missing"));
    missing.initialize();
    let (is_error, result) = missing.call_tool(
        41,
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

#[test]
fn mcp_generate_fuzz_harness_writes_compiling_templates() {
    let dir = temp_project("fuzz-harness", FUZZ_VAULT);
    {
        let mut client = McpClient::start(&dir, None);
        client.initialize();
        let (is_error, result) = client.call_tool(
            60,
            "solguard_generate_fuzz_harness",
            json!({ "path": ".", "contract": "Vault", "out": "test/invariants" }),
        );
        assert!(!is_error, "{result}");
        assert_eq!(result["contract"], "Vault");
        assert_eq!(result["handler_path"], "test/invariants/Handler.t.sol");
        assert_eq!(result["invariant_path"], "test/invariants/Invariant.t.sol");
        assert!(result["functions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|function| function == "handler_deposit"));
        assert!(result["handler_source"]
            .as_str()
            .unwrap()
            .contains("contract VaultHandler is Test"));
        assert!(dir.join("test/invariants/Handler.t.sol").exists());
        assert!(dir.join("test/invariants/Invariant.t.sol").exists());
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mcp_diff_upgrade_reports_storage_and_auth_regressions() {
    let dir = temp_project("upgrade-diff", UPGRADE_V1);
    fs::write(dir.join("src/VaultV1.sol"), UPGRADE_V1).expect("v1");
    fs::write(dir.join("src/VaultV2.sol"), UPGRADE_V2).expect("v2");
    {
        let mut client = McpClient::start(&dir, None);
        client.initialize();
        let (is_error, result) = client.call_tool(
            61,
            "solguard_diff_upgrade",
            json!({
                "old": "src/VaultV1.sol",
                "new": "src/VaultV2.sol",
                "contract": "Vault"
            }),
        );
        assert!(!is_error, "{result}");
        assert_eq!(result["contract"], "Vault");
        assert_eq!(result["compatible"], false);
        let findings = result["findings"].as_array().expect("findings");
        assert!(findings.iter().any(
            |finding| finding["kind"] == "STORAGE_COLLISION" && finding["variable"] == "total"
        ));
        assert!(findings.iter().any(
            |finding| finding["kind"] == "AUTH_REMOVED" && finding["function"] == "withdraw()"
        ));
        assert!(result["new_public_functions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|function| function["signature"] == "sweep()"));
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mcp_query_kb_returns_cards_and_triage() {
    let mut client = McpClient::start(&fixture(), None);
    client.initialize();
    let (is_error, result) = client.call_tool(
        62,
        "solguard_query_kb",
        json!({
            "query": "read-only reentrancy oracle",
            "vertical": "erc4626_lending_stablecoin",
            "top_k": 2,
            "triage": {
                "platform": "immunefi",
                "target_chain": "Mainnet",
                "profit_usd": 1000,
                "attack_capital_usd": 100,
                "victim_loss_usd": 1000,
                "tvl_usd": 100000,
                "is_repeatable": false,
                "affects_principal_or_yield": true,
                "requires_frontrun": false,
                "poc_passed": true
            }
        }),
    );
    assert!(!is_error, "{result}");
    assert!(result["count"].as_u64().unwrap() >= 1, "{result}");
    assert!(result["cards"]
        .as_array()
        .unwrap()
        .iter()
        .any(|card| card["category"] == "Lending / ERC-4626 / Stablecoin"));
    assert!(result["triage"]["verdict"]
        .as_str()
        .is_some_and(|verdict| verdict.contains("VALID")));
}

#[test]
fn mcp_attack_surface_tool_returns_state_matrix() {
    let mut client = McpClient::start(&fixture(), None);
    client.initialize();
    let surface = manifest_path("tests/fixtures/surface");
    let (is_error, payload) = client.call_tool(
        20,
        "solguard_attack_surface",
        json!({
            "path": surface.to_str().expect("surface fixture path"),
            "contract": "Vault"
        }),
    );
    assert!(!is_error, "tool returned an error: {payload}");
    assert_eq!(payload["schema_version"], "1.0");
    assert_eq!(payload["contracts"][0]["name"], "Vault");
    assert!(payload["contracts"][0]["state_variables"]
        .as_array()
        .expect("state variables")
        .iter()
        .any(|variable| variable["name"] == "owner"));
    assert!(payload["contracts"][0]["entry_points"]
        .as_array()
        .expect("entry points")
        .iter()
        .any(|entry| entry["function"] == "deposit"));
}

#[cfg(windows)]
fn mock_forge_script() -> PathBuf {
    let path = std::env::temp_dir().join(format!("solguard-mock-forge-{}.cmd", std::process::id()));
    fs::write(
        &path,
        "@echo off\r\n\
         if \"%~1\"==\"--version\" goto version\r\n\
         echo [PASS] testExploit() (gas: 12345)\r\n\
         exit /b 0\r\n\
         :version\r\n\
         echo forge 0.2.0 (mock)\r\n\
         exit /b 0\r\n",
    )
    .expect("write mock forge");
    path
}

#[cfg(not(windows))]
fn mock_forge_script() -> PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let path = std::env::temp_dir().join(format!("solguard-mock-forge-{}.sh", std::process::id()));
    fs::write(
        &path,
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then echo \"forge 0.2.0 (mock)\"; exit 0; fi\n\
         echo \"[PASS] testExploit() (gas: 12345)\"\n\
         exit 0\n",
    )
    .expect("write mock forge");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod mock forge");
    path
}
