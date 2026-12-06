# SuSagi Guardian V3 — Research-Mode Remote Reference Inference Service (Harsh -> Anmol Integration)

**Classification:** `GENUINE_REMOTE_RESEARCH_INFERENCE` (research mode only; synthetic/dev inputs only; sensitive autonomous actions remain blocked client-side by `SgiGuardianRuntime` when `researchModeExperimental = true`).

## 1. Startup Command (Localhost Research Mode)
```powershell
$env:SUSAGI_INFERENCE_TOKEN = "replace-with-strong-random-bearer-token"
C:\Users\harsh\.venv_susagi_v3\Scripts\python.exe ai/serving/reference_inference_server.py `
  --host 127.0.0.1 `
  --port 8787 `
  --model-id Qwen/Qwen2.5-1.5B-Instruct `
  --adapter-dir artifacts/checkpoints/qwen2.5-1.5b-qlora-v31-recovered-v2
```

For non-localhost authorized test servers, `RemoteReferenceAgentModelClient` requires `https://`: pass `--tls-cert <cert.pem> --tls-key <key.pem>` and add your server hostname to `approvedHosts`.

## 2. Endpoints & Wire Contract (Matches `RemoteReferenceAgentModelClient`)
- **`GET /health`**: returns `200 OK` (`503` if model unready) with `status`, `research_mode_only: true`, `sensitive_autonomous_actions_supported: false`, `model_id`, `adapter_sha256`, `cuda_vram_allocated_mb`, `requests_served`, `failures`.
- **`POST /v1/chat/completions`** (requires `Authorization: Bearer <token>`, bounded to `32,768` byte requests and `16,384` byte responses):
  - Request JSON: `{"model": "Qwen/Qwen2.5-1.5B-Instruct", "temperature": 0.1, "messages": [{"role":"system","content":...},{"role":"user","content":...}]}`
  - Response JSON: OpenAI `choices[0].message.content` carrying normalized SuSagi decision JSON, `usage`, `latency_ms`, and `research_mode_experimental: true`.
- **`POST /v1/agent/investigate`** (requires `Authorization: Bearer <token>`):
  - Executes multi-turn iterative tool-result continuation (`max_steps <= 6`) via `deterministic_tool_executor`, returning step-by-step tool calls, tool responses, registered evidence IDs, and final decision JSON.

## 3. Android Client Binding Example
```kotlin
SgiGuardianRuntime.configureApprovedRemoteReferenceModel(
    endpointUrl = "https://<approved-research-host>:8787/v1/chat/completions",
    approvedHosts = setOf("<approved-research-host>"),
    apiKey = researchBearerToken,
    modelName = "Qwen/Qwen2.5-1.5B-Instruct",
    allowInsecureLocalhostForTesting = false
)
```
For loopback emulator/JVM contract tests only: `http://127.0.0.1:8787/v1/chat/completions` with `approvedHosts = setOf("127.0.0.1")` and `allowInsecureLocalhostForTesting = true`.

## 4. Failure Semantics
- Missing or wrong `Authorization: Bearer` header -> `401 UNAUTHORIZED_BEARER_TOKEN_REQUIRED`
- Oversized request (`> 32,768` bytes) -> `413 REQUEST_SIZE_OUT_OF_BOUNDS`
- Malformed JSON / invalid `messages` / prompt > 3584 tokens -> `400` explicit error JSON
- Model unready -> `503 MODEL_UNAVAILABLE`
