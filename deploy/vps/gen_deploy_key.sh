#!/usr/bin/env bash
set -euo pipefail
mkdir -p "$HOME/.ssh"
chmod 700 "$HOME/.ssh"
if [ ! -f "$HOME/.ssh/github_solguard" ]; then
  ssh-keygen -t ed25519 -N "" -C "solguard-vps-deploy" -f "$HOME/.ssh/github_solguard" >/dev/null
fi
cat "$HOME/.ssh/github_solguard.pub"
