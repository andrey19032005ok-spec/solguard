#!/usr/bin/env bash
# Bootstrap Centurion/SolGuard on a Linux VPS.
# Run as the `opencode` user from the project checkout.
set -euo pipefail

PROJECT="${PROJECT:-$HOME/workspace/solguard}"
SOLGUARD_VERSION="${SOLGUARD_VERSION:-1.0.6}"
export PATH="$HOME/.foundry/bin:$HOME/.local/bin:$PATH"
export TMPDIR="$HOME/tmp"
mkdir -p "$TMPDIR"

cd "$PROJECT"
echo "project: $PROJECT"
echo "commit:  $(git log -1 --oneline)"

if ! command -v python3 >/dev/null; then
  echo "python3 is required" >&2
  exit 1
fi

if ! command -v forge >/dev/null; then
  echo "installing Foundry..."
  curl -L https://foundry.paradigm.xyz | bash
  export PATH="$HOME/.foundry/bin:$PATH"
fi
if command -v foundryup >/dev/null; then
  foundryup
fi
echo "forge: $(forge --version 2>/dev/null | head -1 || true)"

mkdir -p target/release "$HOME/.local/bin"
if ! target/release/solguard --version 2>/dev/null | grep -q " ${SOLGUARD_VERSION}$"; then
  echo "downloading solguard v${SOLGUARD_VERSION}..."
  url="https://github.com/andrey19032005ok-spec/solguard/releases/download/v${SOLGUARD_VERSION}/solguard-${SOLGUARD_VERSION}-x86_64-unknown-linux-musl.tar.gz"
  curl -L "$url" -o /tmp/solguard.tgz
  rm -rf /tmp/solguard-extract
  mkdir -p /tmp/solguard-extract
  tar -xzf /tmp/solguard.tgz -C /tmp/solguard-extract
  binary="$(find /tmp/solguard-extract -type f -name solguard | head -1)"
  cp "$binary" target/release/solguard
  chmod +x target/release/solguard
fi
ln -sf "$PWD/target/release/solguard" "$HOME/.local/bin/solguard"
echo "solguard: $(target/release/solguard --version)"

python3 -m compileall -q vuln_forge scripts
echo "python: ok"
echo
echo "Try:"
echo "  cd $PROJECT"
echo "  python3 -m vuln_forge audit --address 0x... --chain mainnet --rpc-url ... --ai-provider auto"
