//! HTTP API tests for SolGuard Studio, driven through the real binary.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind free port");
    listener.local_addr().expect("address").port()
}

#[test]
fn ai_action_verifies_selected_finding() {
    let ai = spawn_ai_mock(r#"{"confirmed":true,"reason":"confirmed by mock"}"#);
    let port = free_port();
    let cache = std::env::temp_dir().join(format!(
        "solguard-server-ai-cache-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    fs::create_dir_all(&cache).expect("cache dir");
    let mut child = Command::new(env!("CARGO_BIN_EXE_analyzer"))
        .arg("serve")
        .arg("--port")
        .arg(port.to_string())
        .env("DEEPSEEK_API_KEY", "test-key")
        .env("DEEPSEEK_BASE_URL", &ai)
        .env("SOLGUARD_AI_CACHE_DIR", &cache)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start server");

    let base = format!("http://127.0.0.1:{port}");
    let mut ready = false;
    for _ in 0..60 {
        if ureq::get(&format!("{base}/api/health")).call().is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(ready, "server did not start");

    let source = r#"
        pragma solidity ^0.8.20;
        contract Pasted {
            address owner;
            function auth() external view {
                require(tx.origin == owner, "no");
            }
        }
    "#;
    let report: Value = ureq::post(&format!("{base}/api/scan/source"))
        .send_json(json!({ "source": source, "filename": "Pasted.sol" }))
        .expect("scan source")
        .into_string()
        .map(|body| serde_json::from_str(&body).expect("json"))
        .expect("body");
    let finding = report["findings"][0].clone();

    let updated: Value = ureq::post(&format!("{base}/api/ai/action"))
        .send_json(json!({
            "action": "verify",
            "source": source,
            "finding": finding,
            "model": "deepseek-chat"
        }))
        .expect("ai action")
        .into_string()
        .map(|body| serde_json::from_str(&body).expect("json"))
        .expect("body");

    assert_eq!(updated["ok"], true);
    assert_eq!(updated["finding"]["ai_status"], "confirmed");
    assert_eq!(updated["finding"]["ai_reason"], "confirmed by mock");

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&cache);
}

#[test]
fn workspace_graph_exposes_cross_contract_and_external_edges() {
    let dir = std::env::temp_dir().join(format!(
        "solguard-server-cross-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    fs::create_dir_all(dir.join("src")).expect("project");
    fs::write(
        dir.join("src/Cross.sol"),
        r#"pragma solidity ^0.8.20;
interface IVault { function deposit(uint256 amount) external; }
interface IERC20 { function transfer(address to, uint256 amount) external returns (bool); }
contract Vault is IVault {
    uint256 public total;
    function deposit(uint256 amount) external { total += amount; }
}
contract Caller {
    IVault public vault;
    function viaState(uint256 amount) external { vault.deposit(amount); }
    function opaque(IERC20 token, address to, uint256 amount) external {
        token.transfer(to, amount);
    }
}
"#,
    )
    .expect("source");

    let port = free_port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_analyzer"))
        .arg("serve")
        .arg("--port")
        .arg(port.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start server");
    let base = format!("http://127.0.0.1:{port}");
    let mut ready = false;
    for _ in 0..60 {
        if ureq::get(&format!("{base}/api/health")).call().is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(ready, "server did not start");

    let report: Value = ureq::post(&format!("{base}/api/scan/path"))
        .send_json(json!({
            "path": dir.to_string_lossy(),
            "ai": { "verify": false }
        }))
        .expect("scan path")
        .into_string()
        .map(|body| serde_json::from_str(&body).expect("json"))
        .expect("body");

    let edges = report["workspace_graph"]["edges"]
        .as_array()
        .expect("workspace graph edges");
    assert!(
        edges
            .iter()
            .any(|edge| { edge["kind"] == "cross_contract" && edge["method"] == "deposit" }),
        "{edges:?}"
    );
    assert!(
        edges.iter().any(|edge| edge["kind"] == "external"),
        "{edges:?}"
    );

    let nodes = report["workspace_graph"]["nodes"]
        .as_array()
        .expect("workspace graph nodes");
    assert!(
        nodes.iter().any(|node| {
            node["contract"] == "Vault"
                && node["file"]
                    .as_str()
                    .is_some_and(|file| file.ends_with("Cross.sol"))
                && node["line"].as_u64().unwrap_or(0) > 0
        }),
        "{nodes:?}"
    );
    assert!(report["call_graph"][0]["edges"]
        .as_array()
        .expect("call graph edges")
        .iter()
        .all(|edge| edge["kind"] == "internal"));

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&dir);
}

fn spawn_ai_mock(content: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ai mock");
    let address = listener.local_addr().expect("ai address");
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept ai request");
        let mut buffer = [0u8; 4096];
        let _ = stream.read(&mut buffer);
        let body = json!({
            "choices": [{ "message": { "content": content } }]
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(response.as_bytes());
    });
    format!("http://{address}")
}

#[test]
fn serves_ui_and_scans_pasted_source() {
    let port = free_port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_analyzer"))
        .arg("serve")
        .arg("--port")
        .arg(port.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start server");

    let base = format!("http://127.0.0.1:{port}");
    let mut ready = false;
    for _ in 0..60 {
        if ureq::get(&format!("{base}/api/health")).call().is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(ready, "server did not start");

    let index = ureq::get(&format!("{base}/"))
        .call()
        .expect("GET /")
        .into_string()
        .expect("html");
    assert!(index.contains("SolGuard Studio"));
    assert!(index.contains("/app.js"));
    assert!(index.contains("/styles.css"));
    assert!(index.contains("confidence-filter"));

    let app = ureq::get(&format!("{base}/app.js"))
        .call()
        .expect("GET /app.js")
        .into_string()
        .expect("js");
    assert!(app.contains("api/scan/source"));
    assert!(app.contains("finding.confidence === state.filter.confidence"));
    assert!(app.contains("confidence: \"all\""));
    assert!(app.contains("confidence-filter\").value = \"all\""));

    let source = r#"
        pragma solidity ^0.8.20;
        contract Pasted {
            address owner;
            function auth() external view {
                require(tx.origin == owner, "no");
            }
        }
    "#;
    let response = ureq::post(&format!("{base}/api/scan/source"))
        .send_json(json!({
            "source": source,
            "filename": "Pasted.sol",
            "ai": { "verify": false }
        }))
        .expect("POST source");
    let report: Value = serde_json::from_str(&response.into_string().expect("body")).expect("json");

    assert_eq!(report["ok"], true);
    assert_eq!(report["files_scanned"], 1);
    assert_eq!(report["summary"]["critical"], 1);
    assert!(report["files"][0]["source"]
        .as_str()
        .is_some_and(|text| text.contains("contract Pasted")));
    assert!(report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .any(|finding| finding["rule_id"] == "SOL-115" && finding["confidence"] == "high"));
    assert_eq!(report["sarif"]["version"], "2.1.0");
    assert_eq!(
        report["sarif"]["runs"][0]["results"][0]["properties"]["precision"],
        "high"
    );
    assert!(report["markdown"]
        .as_str()
        .is_some_and(|text| text.contains("## Executive Summary")));
    assert!(report["report_html"].as_str().is_some_and(|text| {
        text.contains("SolGuard Audit Report")
            && text.contains("<h4>Code Context</h4>")
            && text.contains("language-solidity")
    }));
    assert!(!report["call_graph"]
        .as_array()
        .expect("call graph")
        .is_empty());
    let nodes = report["call_graph"][0]["nodes"]
        .as_array()
        .expect("call graph nodes");
    assert!(nodes.iter().any(|node| {
        node["name"] == "auth" && node["issues"] == 1 && node["max_severity"] == "critical"
    }));

    let _ = child.kill();
    let _ = child.wait();
}
