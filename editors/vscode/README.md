# SolGuard for VS Code

A dependency-free VS Code extension that launches `analyzer lsp` and displays
SolGuard diagnostics, related-information spans, and quick fixes.

## Build the analyzer

From the repository root:

```powershell
cargo build --release
```

The binary is `target\release\analyzer.exe` (Windows) or
`target/release/analyzer` (Linux/macOS).

## Run the extension

1. Open this `editors/vscode` folder in VS Code.
2. Press `F5` (Run Extension) or use the Extension Development Host.
3. In the new window set:

```json
{
  "solguard.executable": "C:\\path\\to\\solguard\\target\\release\\analyzer.exe"
}
```

4. Open any `.sol` file. Diagnostics appear immediately; the lightbulb offers
   `Suppress SOL-XXX with solguard-disable-next-line`.

The extension itself has **no npm dependencies**: it speaks LSP directly over
the child process stdin/stdout using Content-Length framing.
