#!/usr/bin/env bash
set -euo pipefail

# Persistent local startup for SuSagi Guardian V3 + TrustLedger Backend (Nexathon 2026 PS-27).
# Generates secrets ONCE into gitignored server/.env.demo.local (chmod 600), reuses them across
# restarts, supports explicit --rotate-secrets, and never logs long-lived signing secrets.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SERVER_DIR="$REPO_ROOT/server"
PORT="${PORT:-3001}"
CONFIG_FILE="${CONFIG_FILE:-$SERVER_DIR/.env.demo.local}"
STORE_PATH="${TRUSTLEDGER_STORE_PATH:-$SERVER_DIR/.data/trustledger_demo_store.json}"
ROTATE=0
for arg in "$@"; do
  case "$arg" in
    --rotate-secrets) ROTATE=1 ;;
  esac
done

command -v node >/dev/null 2>&1 || { echo "ERROR: Node.js >= 20 required."; exit 1; }
echo "[SuSagi Backend] Node version: $(node -v)"

if [ ! -d "$SERVER_DIR/node_modules" ]; then
  echo "[SuSagi Backend] Installing dependencies..."
  npm --prefix "$SERVER_DIR" ci --prefer-offline
fi

mkdir -p "$(dirname "$CONFIG_FILE")" "$(dirname "$STORE_PATH")"

if [ ! -f "$CONFIG_FILE" ]; then
  umask 077
  {
    echo "# Protected local SuSagi demo configuration (GITIGNORED)"
    echo "SESSION_TOKEN_SECRET=$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")"
    echo "TRUSTLEDGER_CHECKPOINT_SECRET=$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")"
    echo "TRUSTLEDGER_PREVIOUS_CHECKPOINT_SECRETS="
    echo "CALLING_APP_KEY=susagi-local-demo-$(node -e "console.log(require('crypto').randomBytes(12).toString('hex'))")"
    echo "SUSAGI_LOCAL_REF_TOKEN=$(node -e "console.log(require('crypto').randomBytes(24).toString('hex'))")"
  } > "$CONFIG_FILE"
  chmod 600 "$CONFIG_FILE"
  echo "[SuSagi Backend] Generated protected local demo config: $CONFIG_FILE"
else
  echo "[SuSagi Backend] Reusing persistent local demo config: $CONFIG_FILE"
fi

# shellcheck disable=SC1090
set -a && source "$CONFIG_FILE" && set +a

if [ "$ROTATE" -eq 1 ]; then
  NEW_PREV="${TRUSTLEDGER_CHECKPOINT_SECRET}${TRUSTLEDGER_PREVIOUS_CHECKPOINT_SECRETS:+,$TRUSTLEDGER_PREVIOUS_CHECKPOINT_SECRETS}"
  NEW_CKPT="$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")"
  NEW_SESS="$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")"
  umask 077
  {
    echo "# Protected local SuSagi demo configuration (GITIGNORED)"
    echo "SESSION_TOKEN_SECRET=$NEW_SESS"
    echo "TRUSTLEDGER_CHECKPOINT_SECRET=$NEW_CKPT"
    echo "TRUSTLEDGER_PREVIOUS_CHECKPOINT_SECRETS=$NEW_PREV"
    echo "CALLING_APP_KEY=$CALLING_APP_KEY"
    echo "SUSAGI_LOCAL_REF_TOKEN=${SUSAGI_LOCAL_REF_TOKEN:-$(node -e "console.log(require('crypto').randomBytes(24).toString('hex'))")}"
  } > "$CONFIG_FILE.tmp"
  chmod 600 "$CONFIG_FILE.tmp"
  mv "$CONFIG_FILE.tmp" "$CONFIG_FILE"
  set -a && source "$CONFIG_FILE" && set +a
  echo "[SuSagi Backend] Rotated checkpoint/session secrets; previous checkpoint key retained."
fi

export PORT
export TRUSTLEDGER_STORE_PATH="$STORE_PATH"
export ALLOW_DEV_AUDIO_RELAY="${ALLOW_DEV_AUDIO_RELAY:-true}"

echo "[SuSagi Backend] Starting on http://127.0.0.1:${PORT} (Emulator URL: http://10.0.2.2:${PORT})"
echo "[SuSagi Backend] Persistent Ledger Store: ${STORE_PATH}"
echo "[SuSagi Backend] Signing secrets loaded securely from ${CONFIG_FILE} (values suppressed)."
echo "[SuSagi Backend] Tip: adb reverse tcp:${PORT} tcp:${PORT}"

cd "$SERVER_DIR"
exec node server.js
