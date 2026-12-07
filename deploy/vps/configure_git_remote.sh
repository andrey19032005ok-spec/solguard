#!/usr/bin/env bash
set -euo pipefail
PROJECT="${PROJECT:-$HOME/workspace/solguard}"
CONFIG="$HOME/.ssh/config"
KEY="$HOME/.ssh/github_solguard"
touch "$CONFIG"
chmod 600 "$CONFIG"
if ! grep -q "Host github-solguard" "$CONFIG"; then
  cat >> "$CONFIG" <<EOF

Host github-solguard
  HostName github.com
  User git
  IdentityFile $KEY
  IdentitiesOnly yes
EOF
fi
if ! grep -q "^github.com " "$HOME/.ssh/known_hosts" 2>/dev/null; then
  ssh-keyscan -t ed25519 github.com >> "$HOME/.ssh/known_hosts" 2>/dev/null || true
fi
cd "$PROJECT"
git remote set-url origin git@github-solguard:andrey19032005ok-spec/solguard.git
echo "remote: $(git remote get-url origin)"
echo "ls-remote:"
git ls-remote origin HEAD | head -1
echo "push check:"
git push origin main 2>&1 | tail -5
