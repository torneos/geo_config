#!/usr/bin/env bash

set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

exec 9>.git/update.lock
flock -n 9 || {
    echo "Another update is already running"
    exit 1
}

echo "========================================"
echo "Highlight VPN Routing"
echo "Started: $(date '+%Y-%m-%d %H:%M:%S')"
echo "========================================"

if [[ "$(git branch --show-current)" != "main" ]]; then
    echo "ERROR: Expected main branch"
    exit 1
fi

if ! git diff --cached --quiet; then
    echo "ERROR: Git index contains staged changes"
    exit 1
fi

echo "[1/4] Generating configurations..."

python3 scripts/generate.py

echo "[2/4] Preparing files..."

git add -- rules/ release/ scripts/generate.py \
    update.sh README.md .gitignore

echo "[3/4] Checking changes..."

if git diff --cached --quiet; then
    echo "No changes"
else
    git commit -m "Update routing $(date -u '+%Y-%m-%d %H:%M UTC')"
fi

echo "[4/4] Publishing to GitHub..."

git push -u origin main

echo "========================================"
echo "Update completed successfully"
echo "Finished: $(date '+%Y-%m-%d %H:%M:%S')"
echo "========================================"
