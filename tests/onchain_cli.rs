//! On-chain scan tests with local Sourcify / Etherscan mocks.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use serde_json::Value;

const ADDRESS: &str = "0x0000000000000000000000000000000000000001";
static CACHE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn serve_once(status: u16, content_type: &'static str, body: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
    let address = listener.local_addr().expect("address");
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let mut buffer = [0u8; 4096];
        let _ = stream.read(&mut buffer);
        let reason = if status == 200 { "OK" } else { "Not Found" };
        let response = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes());
    });
    format!("http://{address}")
}

fn run_scan(address: &str, envs: &[(&str, &str)]) -> (Option<i32>, Value, String) {
    let cache = std::env::temp_dir().join(format!(
        "solguard-onchain-cache-test-{}-{}",
        std::process::id(),
        CACHE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let mut command = Command::new(env!("CARGO_BIN_EXE_solguard"));
    command
        .arg("scan-address")
        .arg(address)
        .arg("--chain")
        .arg("1")
        .arg("--format")
        .arg("json")
        .env("SOLGUARD_ONCHAIN_CACHE", cache)
        .env_remove("ETHERSCAN_API_KEY");
    for (key, value) in envs {
        command.env(key, value);
    }
    let output = command.output().expect("run analyzer");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let report = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "invalid JSON: {error}\nstderr: {stderr}\nstdout: {}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    (output.status.code(), report, stderr)
}

#[test]
fn scans_sourcify_source_tree() {
    let source = r#"
        // SPDX-License-Identifier: MIT
        pragma solidity ^0.8.20;
        contract OnchainVault {
            function payout(address payable recipient) external {
                recipient.send(1 ether);
            }
        }
    "#;
    let metadata = serde_json::json!({
        "settings": { "remappings": [] }
    });
    let body = serde_json::json!({
        "creationMatch": "match",
        "runtimeMatch": "match",
        "metadata": metadata,
        "sources": {
            "src/OnchainVault.sol": { "content": source }
        }
    })
    .to_string();
    let base = serve_once(200, "application/json", body);

    let (code, report, stderr) = run_scan(ADDRESS, &[("SOURCIFY_BASE_URL", &base)]);
    assert_eq!(code, Some(1), "stderr: {stderr}");
    assert_eq!(report["files_scanned"], 1);
    assert!(report["workspace"]
        .as_str()
        .is_some_and(|value| !value.is_empty()));
    assert!(report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .any(|finding| finding["rule_id"] == "SOL-104"));
}

#[test]
fn falls_back_to_etherscan_v2() {
    let sourcify = serve_once(404, "text/plain", "missing".to_owned());

    let source = "pragma solidity ^0.8.20; contract EtherVault { function payout(address payable to) external { to.send(1 ether); } }";
    let body = serde_json::json!({
        "status": "1",
        "message": "OK",
        "result": [{
            "ContractName": "EtherVault",
            "SourceCode": source,
            "ABI": "[]"
        }]
    })
    .to_string();
    let etherscan = serve_once(200, "application/json", body);

    let (code, report, stderr) = run_scan(
        ADDRESS,
        &[
            ("SOURCIFY_BASE_URL", &sourcify),
            ("ETHERSCAN_BASE_URL", &etherscan),
            ("ETHERSCAN_API_KEY", "test-key"),
        ],
    );
    assert_eq!(code, Some(1), "stderr: {stderr}");
    assert_eq!(report["files_scanned"], 1);
    assert!(report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .any(|finding| finding["rule_id"] == "SOL-104"));
}
