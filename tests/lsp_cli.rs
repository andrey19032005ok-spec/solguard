//! LSP protocol integration test over real stdin/stdout framing.

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{json, Value};

fn send(stdin: &mut ChildStdin, message: &Value) {
    let body = serde_json::to_vec(message).expect("serialize LSP");
    write!(stdin, "Content-Length: {}\r\n\r\n", body.len()).expect("write header");
    stdin.write_all(&body).expect("write body");
    stdin.flush().expect("flush LSP");
}

fn read_message(reader: &mut BufReader<ChildStdout>) -> Value {
    let mut length = 0;
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line).expect("read header");
        assert!(read > 0, "language server closed stdout");
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some(value) = trimmed.strip_prefix("Content-Length:") {
            length = value.trim().parse::<usize>().expect("length");
        }
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).expect("read body");
    serde_json::from_slice(&body).expect("json body")
}

fn read_until(reader: &mut BufReader<ChildStdout>, predicate: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..40 {
        let message = read_message(reader);
        if predicate(&message) {
            return message;
        }
    }
    panic!("expected LSP message was not received");
}

fn start() -> (Child, ChildStdin, BufReader<ChildStdout>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_analyzer"))
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start analyzer lsp");
    let stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    (child, stdin, BufReader::new(stdout))
}

#[test]
fn lsp_initializes_publishes_diagnostics_and_code_actions() {
    let (mut child, mut stdin, mut reader) = start();

    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "processId": null, "rootUri": null, "capabilities": {} }
        }),
    );
    let initialize = read_until(&mut reader, |message| message["id"] == 1);
    assert_eq!(initialize["result"]["serverInfo"]["name"], "solguard");
    assert_eq!(
        initialize["result"]["capabilities"]["codeActionProvider"],
        true
    );

    send(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
    );

    let uri = "file:///C:/tmp/LspVault.sol";
    let source = r#"pragma solidity ^0.8.20;
contract LspVault {
    mapping(address => uint256) balances;
    function withdraw() external {
        (bool ok, ) = msg.sender.call{value: balances[msg.sender]}("");
        require(ok);
        balances[msg.sender] = 0;
    }
}"#;
    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": uri,
                    "languageId": "solidity",
                    "version": 1,
                    "text": source
                }
            }
        }),
    );

    let publish = read_until(&mut reader, |message| {
        message["method"] == "textDocument/publishDiagnostics"
    });
    let diagnostics = publish["params"]["diagnostics"]
        .as_array()
        .expect("diagnostics");
    let reentrancy = diagnostics
        .iter()
        .find(|diagnostic| diagnostic["code"] == "SOL-107")
        .expect("SOL-107 diagnostic");
    assert!(!reentrancy["relatedInformation"]
        .as_array()
        .expect("related info")
        .is_empty());

    send(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/codeAction",
            "params": {
                "textDocument": { "uri": uri },
                "range": reentrancy["range"].clone(),
                "context": { "diagnostics": [reentrancy] }
            }
        }),
    );
    let actions = read_until(&mut reader, |message| message["id"] == 2);
    let actions = actions["result"].as_array().expect("code actions");
    assert!(!actions.is_empty());
    let text = actions[0]["edit"]["changes"][uri][0]["newText"]
        .as_str()
        .expect("edit text");
    assert!(text.contains("solguard-disable-next-line SOL-107"));

    send(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "shutdown", "params": null }),
    );
    let _ = read_until(&mut reader, |message| message["id"] == 3);
    send(&mut stdin, &json!({ "jsonrpc": "2.0", "method": "exit" }));
    let status = child.wait().expect("wait lsp");
    assert!(status.success());
}
