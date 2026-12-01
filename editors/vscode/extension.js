"use strict";

const vscode = require("vscode");
const cp = require("child_process");

let child = null;
let buffer = Buffer.alloc(0);
let diagnostics = null;
let pending = new Map();
let nextId = 1;
let ready = false;
let startedDocuments = new Set();

function configuration() {
  return vscode.workspace.getConfiguration("solguard");
}

function send(message) {
  if (!child || !child.stdin || child.killed) return;
  const body = Buffer.from(JSON.stringify(message), "utf8");
  child.stdin.write(`Content-Length: ${body.length}\r\n\r\n`);
  child.stdin.write(body);
}

function sendRequest(method, params) {
  return new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    send({ jsonrpc: "2.0", id, method, params });
  });
}

function sendNotification(method, params) {
  send({ jsonrpc: "2.0", method, params });
}

function handle(message) {
  if (message.id !== undefined && pending.has(message.id)) {
    const request = pending.get(message.id);
    pending.delete(message.id);
    if (message.error) request.reject(new Error(message.error.message || "LSP error"));
    else request.resolve(message.result);
    return;
  }
  if (message.method === "textDocument/publishDiagnostics") {
    publish(message.params);
    return;
  }
  if (message.method === "window/showMessage") {
    const text = message.params && message.params.message;
    if (text) vscode.window.showInformationMessage(text);
  }
}

function consume() {
  while (true) {
    const separator = buffer.indexOf("\r\n\r\n");
    if (separator < 0) return;
    const header = buffer.slice(0, separator).toString("ascii");
    const match = /Content-Length:\s*(\d+)/i.exec(header);
    if (!match) {
      buffer = buffer.slice(separator + 4);
      continue;
    }
    const length = Number(match[1]);
    const bodyStart = separator + 4;
    if (buffer.length < bodyStart + length) return;
    const body = buffer.slice(bodyStart, bodyStart + length).toString("utf8");
    buffer = buffer.slice(bodyStart + length);
    try {
      handle(JSON.parse(body));
    } catch (error) {
      console.error("solguard: invalid LSP message", error);
    }
  }
}

function toRange(range) {
  return new vscode.Range(
    new vscode.Position(range.start.line, range.start.character),
    new vscode.Position(range.end.line, range.end.character)
  );
}

function toDiagnostic(uri, item) {
  const severity = {
    1: vscode.DiagnosticSeverity.Error,
    2: vscode.DiagnosticSeverity.Warning,
    3: vscode.DiagnosticSeverity.Information,
    4: vscode.DiagnosticSeverity.Hint
  }[item.severity] || vscode.DiagnosticSeverity.Warning;
  const diagnostic = new vscode.Diagnostic(toRange(item.range), item.message, severity);
  diagnostic.source = item.source || "solguard";
  diagnostic.code = item.code;
  if (configuration().get("enableRelatedInformation", true) && Array.isArray(item.relatedInformation)) {
    diagnostic.relatedInformation = item.relatedInformation.map((related) =>
      new vscode.DiagnosticRelatedInformation(
        new vscode.Location(uri, toRange(related.location.range)),
        related.message
      )
    );
  }
  return diagnostic;
}

function publish(params) {
  if (!diagnostics || !params || !params.uri) return;
  const uri = vscode.Uri.parse(params.uri);
  const items = Array.isArray(params.diagnostics) ? params.diagnostics : [];
  diagnostics.set(uri, items.map((item) => toDiagnostic(uri, item)));
}

function syncOpenDocuments() {
  for (const document of vscode.workspace.textDocuments) {
    if (document.languageId === "solidity") openDocument(document);
  }
}

function openDocument(document) {
  if (!ready || startedDocuments.has(document.uri.toString())) return;
  startedDocuments.add(document.uri.toString());
  sendNotification("textDocument/didOpen", {
    textDocument: {
      uri: document.uri.toString(),
      languageId: document.languageId,
      version: document.version,
      text: document.getText()
    }
  });
}

function stop() {
  ready = false;
  startedDocuments = new Set();
  for (const request of pending.values()) request.reject(new Error("solguard server stopped"));
  pending = new Map();
  if (diagnostics) diagnostics.clear();
  if (child) {
    try {
      child.kill();
    } catch (_) {
      // already exited
    }
    child = null;
  }
  buffer = Buffer.alloc(0);
}

function start() {
  stop();
  const config = configuration();
  const executable = config.get("executable", "solguard");
  const extra = config.get("args", []);
  const args = [...(Array.isArray(extra) ? extra : []), "lsp"];
  diagnostics = diagnostics || vscode.languages.createDiagnosticCollection("solguard");

  try {
    child = cp.spawn(executable, args, {
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true
    });
  } catch (error) {
    vscode.window.showErrorMessage(`SolGuard: cannot start '${executable}': ${error.message}`);
    return;
  }

  child.on("error", (error) => {
    vscode.window.showErrorMessage(
      `SolGuard: cannot start '${executable}'. Set solguard.executable to the solguard binary. (${error.message})`
    );
  });
  child.stderr.on("data", (chunk) => console.error(`solguard[lsp]: ${chunk.toString().trimEnd()}`));
  child.stdout.on("data", (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    consume();
  });
  child.on("exit", () => {
    ready = false;
    if (diagnostics) diagnostics.clear();
  });

  sendRequest("initialize", {
    processId: process.pid,
    rootUri: vscode.workspace.workspaceFolders?.[0]?.uri.toString() || null,
    workspaceFolders: vscode.workspace.workspaceFolders?.map((folder) => ({
      uri: folder.uri.toString(),
      name: folder.name
    })) || null,
    capabilities: {
      textDocument: {
        publishDiagnostics: { relatedInformation: true },
        synchronization: { dynamicRegistration: false }
      }
    }
  })
    .then(() => {
      ready = true;
      sendNotification("initialized", {});
      syncOpenDocuments();
    })
    .catch((error) => {
      vscode.window.showErrorMessage(`SolGuard initialize failed: ${error.message}`);
    });
}

function toCodeAction(item, diagnostics) {
  const action = new vscode.CodeAction(
    item.title || "SolGuard quick fix",
    vscode.CodeActionKind.QuickFix
  );
  action.isPreferred = Boolean(item.isPreferred);
  if (item.edit && item.edit.changes) {
    action.edit = new vscode.WorkspaceEdit();
    for (const [uriText, edits] of Object.entries(item.edit.changes)) {
      const uri = vscode.Uri.parse(uriText);
      for (const edit of Array.isArray(edits) ? edits : []) {
        action.edit.replace(uri, toRange(edit.range), edit.newText ?? "");
      }
    }
  }
  const source = item.diagnostics?.[0];
  if (source && source.code !== undefined && source.range) {
    const match = diagnostics.find(
      (diagnostic) =>
        String(diagnostic.code) === String(source.code) &&
        diagnostic.range.isEqual(toRange(source.range))
    );
    if (match) action.diagnostics = [match];
  }
  return action;
}

function localSuppressActions(document, range, context) {
  const actions = [];
  for (const diagnostic of context.diagnostics) {
    if (diagnostic.source !== "solguard" || !diagnostic.code) continue;
    if (!diagnostic.range.intersection(range) && !diagnostic.range.contains(range.start)) continue;
    const line = diagnostic.range.start.line;
    const lineText = document.lineAt(line).text;
    const indent = (/^\s*/.exec(lineText) || [""])[0];
    const action = new vscode.CodeAction(
      `Suppress ${diagnostic.code} with solguard-disable-next-line`,
      vscode.CodeActionKind.QuickFix
    );
    action.edit = new vscode.WorkspaceEdit();
    action.edit.insert(
      document.uri,
      new vscode.Position(line, 0),
      `${indent}// solguard-disable-next-line ${diagnostic.code}\n`
    );
    action.diagnostics = [diagnostic];
    action.isPreferred = false;
    actions.push(action);
  }
  return actions;
}

function activate(context) {
  diagnostics = vscode.languages.createDiagnosticCollection("solguard");
  context.subscriptions.push(diagnostics);
  context.subscriptions.push(
    vscode.commands.registerCommand("solguard.restart", start)
  );

  const configWatcher = vscode.workspace.createFileSystemWatcher(
    "**/{solguard.toml,foundry.toml,remappings.txt}"
  );
  const notifyWatched = (uri, type) => {
    if (!ready) return;
    sendNotification("workspace/didChangeWatchedFiles", {
      changes: [{ uri: uri.toString(), type }]
    });
  };
  context.subscriptions.push(
    configWatcher,
    configWatcher.onDidCreate((uri) => notifyWatched(uri, 1)),
    configWatcher.onDidChange((uri) => notifyWatched(uri, 2)),
    configWatcher.onDidDelete((uri) => notifyWatched(uri, 3))
  );

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((document) => openDocument(document)),
    vscode.workspace.onDidChangeTextDocument((event) => {
      if (event.document.languageId !== "solidity" || !ready) return;
      if (event.contentChanges.length === 0) return;
      sendNotification("textDocument/didChange", {
        textDocument: {
          uri: event.document.uri.toString(),
          version: event.document.version
        },
        contentChanges: [{ text: event.document.getText() }]
      });
    }),
    vscode.workspace.onDidSaveTextDocument((document) => {
      if (document.languageId !== "solidity" || !ready) return;
      sendNotification("textDocument/didSave", {
        textDocument: { uri: document.uri.toString() },
        text: document.getText()
      });
    }),
    vscode.workspace.onDidCloseTextDocument((document) => {
      if (!ready) return;
      startedDocuments.delete(document.uri.toString());
      if (diagnostics) diagnostics.delete(document.uri);
      sendNotification("textDocument/didClose", {
        textDocument: { uri: document.uri.toString() }
      });
    }),
    vscode.workspace.onDidChangeConfiguration((event) => {
      if (event.affectsConfiguration("solguard")) start();
    }),
    vscode.languages.registerCodeActionsProvider(
      { language: "solidity", scheme: "file" },
      {
        async provideCodeActions(document, range, context) {
          const fallback = () => localSuppressActions(document, range, context);
          if (!ready) return fallback();
          try {
            const result = await sendRequest("textDocument/codeAction", {
              textDocument: { uri: document.uri.toString() },
              range: {
                start: { line: range.start.line, character: range.start.character },
                end: { line: range.end.line, character: range.end.character }
              },
              context: { diagnostics: [] }
            });
            const actions = Array.isArray(result)
              ? result.map((item) => toCodeAction(item, context.diagnostics))
              : [];
            return actions.length ? actions : fallback();
          } catch (error) {
            console.error("solguard: codeAction failed", error);
            return fallback();
          }
        }
      },
      { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }
    )
  );

  start();
}

function deactivate() {
  if (ready) sendNotification("shutdown", null);
  stop();
  if (diagnostics) {
    diagnostics.dispose();
    diagnostics = null;
  }
}

module.exports = { activate, deactivate };
