#!/usr/bin/env bash
# Commit and push phone/VPS changes to the project remote.
set -euo pipefail
PROJECT="${PROJECT:-$HOME/workspace/solguard}"
cd "$PROJECT"
branch="$(git branch --show-current)"
git add -A
if git diff --cached --quiet; then
  echo "no changes to sync"
  exit 0
fi
message="${1:-phone sync $(date -u +%Y-%m-%dT%H:%M:%SZ)}"
git commit -m "$message"
if ! git push origin "$branch"; then
  echo "push rejected; rebasing on origin/$branch"
  git pull --rebase "origin" "$branch"
  git push origin "$branch"
fi
git log -1 --oneline
