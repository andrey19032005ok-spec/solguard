//! End-to-end DeepSeek AI tests against a local mock HTTP server.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use serde_json::Value;

static CACHE_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn test_cache_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "solguard-ai-cache-{}-{}",
        std::process::id(),
        CACHE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).expect("cache dir");
    dir
}

fn manifest_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

/// Starts a one-request mock DeepSeek server and returns its base URL.
fn mock_deepseek(content: &str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
    let address = listener.local_addr().expect("local address");
    let content = content.to_owned();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept request");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("read timeout");

        let mut request = Vec::new();
        let mut buffer = [0u8; 4096];
        let header_end = loop {
            let read = stream.read(&mut buffer).unwrap_or(0);
            if read == 0 {
                break None;
            }
            request.extend_from_slice(&buffer[..read]);
            if let Some(position) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                break Some(position + 4);
            }
        };

        if let Some(header_end) = header_end {
            let headers = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
            let content_length = headers
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|length| length.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let mut remaining = content_length.saturating_sub(request.len() - header_end);
            while remaining > 0 {
                let read = stream.read(&mut buffer).unwrap_or(0);
                if read == 0 {
                    break;
                }
                remaining = remaining.saturating_sub(read);
            }
        }

        let body = serde_json::json!({
            "choices": [{ "message": { "content": content } }]
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    });

    format!("http://{address}")
}

fn run_ai(arguments: &[&str], base_url: &str) -> Output {
    let cache = test_cache_dir();
    Command::new(env!("CARGO_BIN_EXE_solguard"))
        .arg("scan")
        .arg(manifest_path("tests/cases/ai.sol"))
        .args(arguments)
        .arg("--no-ai-cache")
        .env("DEEPSEEK_API_KEY", "test-key")
        .env("DEEPSEEK_BASE_URL", base_url)
        .env("SOLGUARD_AI_CACHE_DIR", cache)
        .output()
        .expect("run analyzer")
}

fn run_ai_with_cache(arguments: &[&str], base_url: &str, cache: &Path, no_cache: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_solguard"));
    command
        .arg("scan")
        .arg(manifest_path("tests/cases/ai.sol"))
        .args(arguments)
        .env("DEEPSEEK_API_KEY", "test-key")
        .env("DEEPSEEK_BASE_URL", base_url)
        .env("SOLGUARD_AI_CACHE_DIR", cache);
    if no_cache {
        command.arg("--no-ai-cache");
    }
    command.output().expect("run analyzer")
}

fn read_request(stream: &mut TcpStream) {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    let mut request = Vec::new();
    let mut buffer = [0u8; 4096];
    let header_end = loop {
        let read = stream.read(&mut buffer).unwrap_or(0);
        if read == 0 {
            break None;
        }
        request.extend_from_slice(&buffer[..read]);
        if let Some(position) = request.windows(4).position(|window| window == b"\r\n\r\n") {
            break Some(position + 4);
        }
    };
    let Some(header_end) = header_end else {
        return;
    };
    let headers = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
    let content_length = headers
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|length| length.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let mut remaining = content_length.saturating_sub(request.len() - header_end);
    while remaining > 0 {
        let read = stream.read(&mut buffer).unwrap_or(0);
        if read == 0 {
            break;
        }
        remaining = remaining.saturating_sub(read);
    }
}

fn write_ok(stream: &mut TcpStream, content: &str) {
    let body = serde_json::json!({
        "choices": [{ "message": { "content": content } }]
    })
    .to_string();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

/// Mock server that accepts several concurrent verification requests and
/// reports the maximum observed in-flight count.
fn mock_deepseek_parallel(content: &str, expected: usize) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
    let address = listener.local_addr().expect("local address");
    let active = Arc::new(AtomicUsize::new(0));
    let maximum = Arc::new(AtomicUsize::new(0));
    let content = content.to_owned();
    let active_server = Arc::clone(&active);
    let maximum_server = Arc::clone(&maximum);

    thread::spawn(move || {
        let mut workers = Vec::new();
        for _ in 0..expected {
            let (mut stream, _) = listener.accept().expect("accept request");
            let active = Arc::clone(&active_server);
            let maximum = Arc::clone(&maximum_server);
            let content = content.clone();
            workers.push(thread::spawn(move || {
                read_request(&mut stream);
                let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                maximum.fetch_max(current, Ordering::SeqCst);
                thread::sleep(Duration::from_millis(120));
                write_ok(&mut stream, &content);
                active.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        for worker in workers {
            let _ = worker.join();
        }
    });

    (format!("http://{address}"), maximum)
}

/// First request returns 429, the retry returns 200.
fn mock_deepseek_retry(content: &str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
    let address = listener.local_addr().expect("local address");
    let content = content.to_owned();

    thread::spawn(move || {
        let (mut first, _) = listener.accept().expect("accept first");
        read_request(&mut first);
        let _ = first.write_all(
            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let _ = first.flush();

        let (mut second, _) = listener.accept().expect("accept retry");
        read_request(&mut second);
        write_ok(&mut second, &content);
    });

    format!("http://{address}")
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "invalid JSON: {error}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[test]
fn verify_batches_requests_in_parallel() {
    let (base, maximum) =
        mock_deepseek_parallel(r#"{"confirmed":true,"reason":"parallel verification"}"#, 17);
    let cache = test_cache_dir();
    let output = Command::new(env!("CARGO_BIN_EXE_solguard"))
        .arg("scan")
        .arg(manifest_path("tests/fixtures/basic"))
        .args(["--format", "json", "--ai-verify", "--no-ai-cache"])
        .env("DEEPSEEK_API_KEY", "test-key")
        .env("DEEPSEEK_BASE_URL", &base)
        .env("SOLGUARD_AI_CACHE_DIR", &cache)
        .output()
        .expect("run analyzer");

    assert_eq!(
        output.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = json(&output);
    assert_eq!(report["summary"]["total"], 17);
    assert!(report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .all(|finding| finding["ai_status"] == "confirmed"));
    assert!(
        maximum.load(Ordering::SeqCst) >= 2,
        "expected parallel AI requests, max in-flight was {}",
        maximum.load(Ordering::SeqCst)
    );
}

#[test]
fn verify_retries_http_429() {
    let base = mock_deepseek_retry(r#"{"confirmed":true,"reason":"after retry"}"#);
    let output = run_ai(&["--format", "json", "--ai-verify"], &base);
    assert_eq!(
        output.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = json(&output);
    assert_eq!(report["findings"][0]["ai_status"], "confirmed");
    assert_eq!(report["findings"][0]["ai_reason"], "after retry");
}

#[test]
fn ai_flags_require_api_key() {
    let cache = test_cache_dir();
    let output = Command::new(env!("CARGO_BIN_EXE_solguard"))
        .arg("scan")
        .arg(manifest_path("tests/cases/ai.sol"))
        .arg("--ai-verify")
        .arg("--no-ai-cache")
        .env_remove("DEEPSEEK_API_KEY")
        .env("SOLGUARD_DISABLE_OLLAMA", "1")
        .env("SOLGUARD_AI_CACHE_DIR", cache)
        .output()
        .expect("run analyzer");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("DEEPSEEK_API_KEY"), "stderr: {stderr}");
}

#[test]
fn gemini_provider_and_auto_detection_work() {
    let base = mock_deepseek(r#"{"confirmed":true,"reason":"gemini provider"}"#);
    let cache = test_cache_dir();
    let output = Command::new(env!("CARGO_BIN_EXE_solguard"))
        .arg("scan")
        .arg(manifest_path("tests/cases/ai.sol"))
        .args([
            "--format",
            "json",
            "--ai-verify",
            "--ai-provider",
            "gemini",
            "--no-ai-cache",
        ])
        .env("GEMINI_API_KEY", "test-key")
        .env("SOLGUARD_GEMINI_BASE_URL", &base)
        .env_remove("DEEPSEEK_API_KEY")
        .env("SOLGUARD_AI_CACHE_DIR", &cache)
        .output()
        .expect("run gemini");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json(&output);
    assert_eq!(report["findings"][0]["ai_status"], "confirmed");

    let base = mock_deepseek(r#"{"confirmed":true,"reason":"auto gemini"}"#);
    let cache = test_cache_dir();
    let output = Command::new(env!("CARGO_BIN_EXE_solguard"))
        .arg("scan")
        .arg(manifest_path("tests/cases/ai.sol"))
        .args(["--format", "json", "--ai-verify", "--no-ai-cache"])
        .env("GEMINI_API_KEY", "test-key")
        .env("SOLGUARD_GEMINI_BASE_URL", &base)
        .env_remove("DEEPSEEK_API_KEY")
        .env("SOLGUARD_AI_CACHE_DIR", &cache)
        .output()
        .expect("run auto gemini");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(json(&output)["findings"][0]["ai_status"], "confirmed");
}

#[test]
fn ollama_provider_needs_no_api_key() {
    let base = mock_deepseek(r#"{"confirmed":true,"reason":"local ollama"}"#);
    let cache = test_cache_dir();
    let output = Command::new(env!("CARGO_BIN_EXE_solguard"))
        .arg("scan")
        .arg(manifest_path("tests/cases/ai.sol"))
        .args([
            "--format",
            "json",
            "--ai-verify",
            "--ai-provider",
            "ollama",
            "--no-ai-cache",
        ])
        .env("SOLGUARD_OLLAMA_BASE_URL", &base)
        .env_remove("DEEPSEEK_API_KEY")
        .env_remove("GEMINI_API_KEY")
        .env("SOLGUARD_AI_CACHE_DIR", &cache)
        .output()
        .expect("run ollama");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(json(&output)["findings"][0]["ai_status"], "confirmed");
}

#[test]
fn solguard_toml_ai_section_selects_gemini() {
    let dir = std::env::temp_dir().join(format!(
        "solguard-ai-config-{}-{}",
        std::process::id(),
        CACHE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("config project");
    fs::write(
        dir.join("solguard.toml"),
        "[ai]\nprovider = \"gemini\"\nmodel = \"gemini-3.1-flash-lite-preview\"\n",
    )
    .expect("config");
    fs::copy(manifest_path("tests/cases/ai.sol"), dir.join("ai.sol")).expect("copy source");

    let base = mock_deepseek(r#"{"confirmed":true,"reason":"config gemini"}"#);
    let cache = test_cache_dir();
    let output = Command::new(env!("CARGO_BIN_EXE_solguard"))
        .arg("scan")
        .arg(dir.join("ai.sol"))
        .args(["--format", "json", "--ai-verify", "--no-ai-cache"])
        .env("GEMINI_API_KEY", "test-key")
        .env("SOLGUARD_GEMINI_BASE_URL", &base)
        .env("DEEPSEEK_API_KEY", "wrong-key")
        .env("DEEPSEEK_BASE_URL", "http://127.0.0.1:1/v1")
        .env("SOLGUARD_AI_CACHE_DIR", &cache)
        .output()
        .expect("run config gemini");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(json(&output)["findings"][0]["ai_status"], "confirmed");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn verify_marks_confirmed_and_filters_rejected_findings() {
    let base = mock_deepseek(r#"{"confirmed":true,"reason":"real unchecked call"}"#);
    let output = run_ai(&["--format", "json", "--ai-verify"], &base);
    assert_eq!(output.status.code(), Some(1));
    let report = json(&output);
    assert_eq!(report["summary"]["total"], 1);
    assert_eq!(report["findings"][0]["ai_status"], "confirmed");
    assert_eq!(report["findings"][0]["ai_reason"], "real unchecked call");

    let base = mock_deepseek(r#"{"confirmed":false,"reason":"checked downstream"}"#);
    let output = run_ai(&["--format", "json", "--ai-verify"], &base);
    assert_eq!(output.status.code(), Some(0));
    let report = json(&output);
    assert_eq!(report["summary"]["total"], 0);

    let base = mock_deepseek(r#"{"confirmed":false,"reason":"checked downstream"}"#);
    let output = run_ai(
        &["--format", "json", "--ai-verify", "--show-filtered"],
        &base,
    );
    assert_eq!(output.status.code(), Some(1));
    let report = json(&output);
    assert_eq!(report["summary"]["total"], 1);
    assert_eq!(report["findings"][0]["ai_status"], "filtered");
}

#[test]
fn deep_mode_adds_ai_logic_findings() {
    let base = mock_deepseek(
        r#"{"findings":[{"line":6,"severity":"high","title":"Share inflation","description":"First depositor can inflate the share price.","recommendation":"Use virtual shares or seed the vault."}]}"#,
    );
    let output = run_ai(&["--format", "json", "--ai-deep"], &base);
    assert_eq!(
        output.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = json(&output);
    assert!(report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .any(|finding| finding["rule_id"] == "AI-LOGIC"
            && finding["title"] == "Share inflation"
            && finding["severity"] == "high"));
}

#[test]
fn poc_mode_generates_foundry_exploit() {
    let poc = "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\nimport \"forge-std/Test.sol\";\ncontract ExploitTest is Test {\n    function testExploit() public {}\n}";
    let response = serde_json::json!({ "poc": poc }).to_string();
    let base = mock_deepseek(&response);
    let output = run_ai(&["--format", "json", "--ai-poc"], &base);

    assert_eq!(output.status.code(), Some(1));
    let report = json(&output);
    let poc = report["findings"][0]["ai_poc"]
        .as_str()
        .expect("poc is present");
    assert!(poc.contains("contract ExploitTest is Test"));
    assert!(poc.contains("forge-std/Test.sol"));
}

#[test]
fn fix_mode_attaches_unified_diff() {
    let patch = "--- a/AiTarget.sol\n+++ b/AiTarget.sol\n@@ -6,3 +6,4 @@\n-        recipient.send(1 ether);\n+        (bool ok, ) = recipient.call{value: 1 ether}(\"\");\n+        require(ok, \"send failed\");";
    let response = serde_json::json!({ "patch": patch }).to_string();
    let base = mock_deepseek(&response);
    let output = run_ai(&["--format", "json", "--ai-fix"], &base);
    assert_eq!(output.status.code(), Some(1));
    let report = json(&output);
    let patch = report["findings"][0]["ai_patch"]
        .as_str()
        .expect("patch is present");
    assert!(patch.contains("+++ b/AiTarget.sol"));
    assert!(patch.contains("+        (bool ok"));
}

#[test]
fn fix_mode_renders_diff_under_ariadne_snippet() {
    let patch = "--- a/AiTarget.sol\n+++ b/AiTarget.sol\n@@ -6,3 +6,4 @@\n-        recipient.send(1 ether);\n+        (bool ok, ) = recipient.call{value: 1 ether}(\"\");\n+        require(ok, \"send failed\");";
    let response = serde_json::json!({ "patch": patch }).to_string();
    let base = mock_deepseek(&response);
    let output = run_ai(&["--ai-fix"], &base);

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("AI proposed fix:"), "stdout: {stdout}");
    assert!(stdout.contains("+++ b/AiTarget.sol"), "stdout: {stdout}");
    assert!(stdout.contains("+        (bool ok"), "stdout: {stdout}");
}

#[test]
fn ai_accepts_markdown_wrapped_verdict_and_patch() {
    let verdict = format!(
        "```json\n{}\n```",
        serde_json::json!({"confirmed": true, "reason": "fenced verdict"})
    );
    let base = mock_deepseek(&verdict);
    let output = run_ai(&["--format", "json", "--ai-verify"], &base);
    assert_eq!(
        output.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = json(&output);
    assert_eq!(report["findings"][0]["ai_status"], "confirmed");
    assert_eq!(report["findings"][0]["ai_reason"], "fenced verdict");

    let patch = "--- a/AiTarget.sol\n+++ b/AiTarget.sol\n@@ -6,3 +6,4 @@\n-        recipient.send(1 ether);\n+        (bool ok, ) = recipient.call{value: 1 ether}(\"\");\n+        require(ok, \"send failed\");";
    let fenced_patch = format!("```json\n{}\n```", serde_json::json!({ "patch": patch }));
    let base = mock_deepseek(&fenced_patch);
    let output = run_ai(&["--format", "json", "--ai-fix"], &base);
    assert_eq!(
        output.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = json(&output);
    assert!(report["findings"][0]["ai_patch"]
        .as_str()
        .is_some_and(|patch| patch.contains("+++ b/AiTarget.sol")));
}

#[test]
fn ai_cache_reuses_verdicts_and_no_cache_refreshes_them() {
    let cache = test_cache_dir();
    let base = mock_deepseek(r#"{"confirmed":true,"reason":"cached verdict"}"#);
    let first = run_ai_with_cache(&["--format", "json", "--ai-verify"], &base, &cache, false);
    assert_eq!(
        first.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let report = json(&first);
    assert_eq!(report["findings"][0]["ai_reason"], "cached verdict");
    assert!(
        cache.join("ai.json").is_file(),
        "cache file was not written"
    );

    let second = run_ai_with_cache(
        &["--format", "json", "--ai-verify"],
        "http://127.0.0.1:1",
        &cache,
        false,
    );
    assert_eq!(
        second.status.code(),
        Some(1),
        "the cached verdict must not need the API: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    let report = json(&second);
    assert_eq!(report["findings"][0]["ai_reason"], "cached verdict");

    let refreshed = mock_deepseek(r#"{"confirmed":false,"reason":"fresh verdict"}"#);
    let third = run_ai_with_cache(
        &["--format", "json", "--ai-verify", "--show-filtered"],
        &refreshed,
        &cache,
        true,
    );
    assert_eq!(
        third.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&third.stderr)
    );
    let report = json(&third);
    assert_eq!(report["findings"][0]["ai_status"], "filtered");
    assert_eq!(report["findings"][0]["ai_reason"], "fresh verdict");

    let patch = "--- a/AiTarget.sol\n+++ b/AiTarget.sol\n@@ -6,3 +6,4 @@\n-        recipient.send(1 ether);\n+        (bool ok, ) = recipient.call{value: 1 ether}(\"\");\n+        require(ok, \"send failed\");";
    let fix_response = serde_json::json!({ "patch": patch }).to_string();
    let fix_base = mock_deepseek(&fix_response);
    let fix_first = run_ai_with_cache(&["--format", "json", "--ai-fix"], &fix_base, &cache, false);
    assert_eq!(
        fix_first.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&fix_first.stderr)
    );
    let report = json(&fix_first);
    assert!(report["findings"][0]["ai_patch"]
        .as_str()
        .is_some_and(|patch| patch.contains("+++ b/AiTarget.sol")));

    let fix_second = run_ai_with_cache(
        &["--format", "json", "--ai-fix"],
        "http://127.0.0.1:1",
        &cache,
        false,
    );
    assert_eq!(
        fix_second.status.code(),
        Some(1),
        "the cached patch must not need the API: {}",
        String::from_utf8_lossy(&fix_second.stderr)
    );
    let report = json(&fix_second);
    assert!(report["findings"][0]["ai_patch"]
        .as_str()
        .is_some_and(|patch| patch.contains("+++ b/AiTarget.sol")));

    let _ = fs::remove_dir_all(&cache);
}
