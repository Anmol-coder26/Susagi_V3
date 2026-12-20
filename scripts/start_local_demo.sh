#!/usr/bin/env bash
set -euo pipefail

# One-command local startup for SuSagi Guardian V3 + TrustLedger Backend (Nexathon 2026 PS-27).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SERVER_DIR="$REPO_ROOT/server"
PORT="${PORT:-3001}"

command -v node >/dev/null 2>&1 || { echo "ERROR: Node.js >= 20 required."; exit 1; }
echo "[SuSagi Backend] Node version: $(node -v)"

if [ ! -d "$SERVER_DIR/node_modules" ]; then
  echo "[SuSagi Backend] Installing dependencies..."
  npm --prefix "$SERVER_DIR" ci --prefer-offline
fi

export PORT
export SESSION_TOKEN_SECRET="${SESSION_TOKEN_SECRET:-$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")}"
export TRUSTLEDGER_CHECKPOINT_SECRET="${TRUSTLEDGER_CHECKPOINT_SECRET:-$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")}"
export CALLING_APP_KEY="${CALLING_APP_KEY:-susagi-local-demo-$(node -e "console.log(require('crypto').randomBytes(8).toString('hex'))")}"

echo "[SuSagi Backend] Starting on http://127.0.0.1:${PORT} (Emulator URL: http://10.0.2.2:${PORT})"
echo "[SuSagi Backend] CALLING_APP_KEY (for app Backend Config): ${CALLING_APP_KEY}"
echo "[SuSagi Backend] Tip: adb reverse tcp:${PORT} tcp:${PORT}"

cd "$SERVER_DIR"
exec node server.js
