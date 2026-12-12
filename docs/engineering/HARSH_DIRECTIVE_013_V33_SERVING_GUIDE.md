# SuSagi Guardian V3 — V3.3 Specialized Research Inference Serving Guide (Directive 013 P0 / Gate H1)

## 1. Authoritative Serving Path
- **Authoritative Server:** `ai/inference/reference_inference_server.py`
- **Supervisor & Tunnel Launcher:** `ai/inference/serve_v33_research.py` (Windows wrapper: `tools/dev/start_v33_inference_server.ps1`)
- **Legacy Note:** `ai/serving/reference_inference_server.py` is retained only for legacy `/v1/agent/investigate` smoke compatibility (`ai/serving/test_reference_inference_server.py`) and now defaults to `artifacts/checkpoints/qwen2.5-1.5b-qlora-v33-dir011`. Do not run both concurrently on RTX 3050.
- **Zero Downloads on Anmol's Laptop:** All model weights (`Qwen/Qwen2.5-1.5B-Instruct` rev `989aa7980e4cf806f80c7fef2b1adb7bc71aa306`) and frozen adapter weights (`qwen2.5-1.5b-qlora-v33-dir011`, SHA-256 `c9a85ffc2898e0bfb119480220dc8d0dfa1defa64ff14eb45bf8ac1a299168b1`) remain hosted exclusively on Harsh's GPU node.

---

## 2. Startup Commands (Harsh GPU Host)

### Option A — Local Loopback TLS + Android Emulator / USB Device (`adb reverse`)
```powershell
$env:SUSAGI_EPHEMERAL_REF_TOKEN = "<strong-random-token-at-least-24-chars>"
.\tools\dev\start_v33_inference_server.ps1 -AdbReverse -AutoRestart
```
Or directly with Python:
```powershell
C:\Users\harsh\.venv_susagi_v3\Scripts\python.exe ai/inference/serve_v33_research.py --adb-reverse --auto-restart
```
Runtime files are written under `artifacts/runtime/v33_server/` (gitignored):
- `ephemeral_cert.pem` (public X.509 cert PEM to paste into SuSagi Assistant TLS dialog for loopback pinning)
- `ready.json`, `telemetry.json`, `connection_info.json`, `server.log`

### Option B — Remote HTTPS Access for Anmol (`cloudflared` Quick Tunnel)
```powershell
$env:SUSAGI_EPHEMERAL_REF_TOKEN = "<shared-session-token-out-of-band>"
.\tools\dev\start_v33_inference_server.ps1 -Tunnel cloudflared -AutoRestart
```
- `cloudflared` exposes a temporary CA-signed HTTPS endpoint `https://<random>.trycloudflare.com` forwarding to `https://127.0.0.1:8443` (`--no-tls-verify`).
- The origin server STILL enforces `Authorization: Bearer <token>` on every endpoint (`GET /v1/health`, `GET /health`, `POST /v1/chat/completions`), returning HTTP `401` on missing/invalid tokens.
- Never commit bearer tokens, private keys, or tunnel URLs into git.

---

## 3. Health Check, Fail-Closed Contracts & Recovery

### Health Verification
```powershell
$env:SUSAGI_EPHEMERAL_REF_TOKEN = "<same-token>"
.\tools\dev\start_v33_inference_server.ps1 -HealthCheck
```
Checks `GET /v1/health` and fails closed unless:
- HTTP `200`, `"status": "ready"`, `"research_mode_only": true`
- `"is_specialized_model": true`
- `"adapter_sha256" == "c9a85ffc2898e0bfb119480220dc8d0dfa1defa64ff14eb45bf8ac1a299168b1"`

### Fail-Closed Guarantees
- Wrong `--expected-adapter-sha256` or missing `--adapter-dir`: server refuses startup immediately (non-zero exit).
- Missing or invalid `Authorization: Bearer ...`: HTTP `401 UNAUTHORIZED_BEARER_TOKEN_REQUIRED` on all endpoints.
- Body > 65,536 bytes: HTTP `413 REQUEST_TOO_LARGE`. Malformed JSON / empty `messages`: HTTP `400`.
- Base model substitution (`is_specialized_model=false`) or wrong adapter SHA-256: rejected by `RemoteReferenceAgentModelClient` with `ADAPTER_SHA256_MISMATCH`.
- Server unavailable: fails closed to `InferenceStatus.DEGRADED` and deterministic safety floor (`DETERMINISTIC_FALLBACK`).

### Restart & Clean Shutdown
- Press `Ctrl+C` (or send `SIGINT`/`SIGTERM`) to shut down the HTTPS server and delete temporary private keys (`susagi_ephemeral_tls_*.key`).
- Pass `-AutoRestart` / `--auto-restart` so transient process crashes automatically reload V3.3 NF4 weights cleanly (max 5 restarts by default).

---

## 4. Connecting from the Android SuSagi App (`SuSagiAssistantScreen`)
1. Open **SuSagi AI Assistant** -> tap the Shield / **Configure Research TLS Reference Runtime** icon in the top bar.
2. Fill in:
   - **HTTPS Endpoint URL**:
     - Emulator/USB with `-AdbReverse`: `https://127.0.0.1:8443/v1/chat/completions`
     - Remote Anmol tunnel: `https://<tunnel>.trycloudflare.com/v1/chat/completions`
   - **Approved Hostname**: leave blank (auto-parsed from URL) or enter `127.0.0.1` / `<tunnel>.trycloudflare.com`.
   - **Model ID**: `Qwen/Qwen2.5-1.5B-Instruct`
   - **Bearer Token (Session Only)**: session bearer token
   - **Pinned X.509 Cert PEM**: paste `artifacts/runtime/v33_server/ephemeral_cert.pem` for `127.0.0.1`, or leave blank when connecting via CA-trusted `*.trycloudflare.com`.
   - Check **"Require Harsh V3.3 Specialized Adapter (SHA-256 verified)"** (verifies `c9a85ffc2898e0bfb119480220dc8d0dfa1defa64ff14eb45bf8ac1a299168b1`).
   - Check **"Authorize synthetic research TLS queries (sensitive auto-actions disabled)"**.
3. Tap **Connect TLS** — UI verifies `GET /v1/health` and displays either verified V3.3 SHA-256 status or fail-closed error.
