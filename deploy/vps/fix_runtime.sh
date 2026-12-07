#!/usr/bin/env bash
# Make Foundry/SolGuard available to OpenCode's PTY shells and user service.
set -euo pipefail

PROFILE="$HOME/.bashrc"
touch "$PROFILE"
for line in \
  'export PATH="$HOME/.foundry/bin:$HOME/.local/bin:$PATH"' \
  'export TMPDIR="$HOME/tmp"'; do
  grep -qxF "$line" "$PROFILE" || printf '%s\n' "$line" >> "$PROFILE"
done
mkdir -p "$HOME/tmp" "$HOME/.config/systemd/user"

SERVICE="$HOME/.config/systemd/user/opencode.service"
if [ -f "$SERVICE" ]; then
  grep -q '^Environment=PATH=' "$SERVICE" || \
    sed -i '/^Environment=HOME=/a Environment=PATH=/home/opencode/.foundry/bin:/home/opencode/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nEnvironment=TMPDIR=/home/opencode/tmp' "$SERVICE"
  systemctl --user daemon-reload || true
  systemctl --user restart opencode || true
fi

echo "PATH=$PATH"
echo "forge=$(command -v forge || true)"
echo "solguard=$(command -v solguard || true)"
