# HARSH DIRECTIVE 018 — V3.4-r2 Native Handover & TrustLedger Integration Guide

**Branch (AI / Native Model):** `feature/harsh/v34-r2-native-qualification`  
**Branch (TrustLedger Security Engine):** `feature/trustledger-security-engine` (`790f27e219721e3e98b83db1e6a8c20ddd9efb2e`)  
**Governance Classification:** `RESEARCH_REFERENCE` (`recommended_primary_candidate = null`, production approval **NOT** granted)  
**Rollback Baseline:** `software-mansion/Llama-3.2-ExecuTorch` (`1,082,483,584` B, SHA-256 `cd9b0bcc5a1d71072a818b9237dba45fc84fdf7b244fb455f63806bfc7111ad2`)

---

## 1. Preserved `V3.4-r2` Artifact Manifest (Freshly Verified SHA-256)

| Artifact | Local Path (gitignored under `artifacts/`) | Bytes | SHA-256 |
|---|---|---:|---|
| Resumed base V3.4 adapter | `artifacts/checkpoints/qwen2.5-1.5b-qlora-v34-dir014/` | — | `39c8ba07345c4a37e52f17ba34bd039c3af58ec02c24b831de09ca736a8a9560` |
| `V3.4-r2` adapter | `artifacts/checkpoints/qwen2.5-1.5b-qlora-v34-r2-dir014/adapter_model.safetensors` | 36,981,072 | `6dd418b6efe30a9d8e69a4c2d704f3d313d2435d5d4bd28d251dcbf156d71eb5` |
| Merged FP16 weights | `artifacts/merged/qwen2.5-1.5b-v34-r2-dir014-qlora-fp16/model.safetensors` | 3,087,466,808 | `7a726a316618f0222c4c1599228eda2e9c8fca2a1bc7826a76b29841d6906d4e` |
| SmoothQuant `skipTop5` scales | `ai/export/v34_r2_smoothquant_train_channel_max_skip5.json.gz` | 718,296 | `2b605a6123b775c8ccad4985eb306b0a836a43f2a6cc481476c454d3b10f1e11` |
| Native `.pte` (`8da8w + 8w`, `skip_down=[1,2,3,26,27]`, `max_seq_len=1024`) | `artifacts/pte/v34_dir014_r2_8da8w_sq_skip5_1024/model.pte` | 1,988,523,520 | `e48e94a8a18bd09471eed3cad1658f5f92415f500cec1ea0b8d89da80efb6056` |
| Tokenizer (`HF_JSON`) | `artifacts/pte/v34_dir014_r2_8da8w_sq_skip5_1024/tokenizer.json` | 11,421,896 | `9c5ae00e602b8860cbd784ba82a8aa14e8feecec692e7076590d014d7b7fdafa` |

- **Target Runtime:** `org.pytorch:executorch-android:1.5.1` (`XnnpackBackend`, 284 delegates, `ET12` flatbuffer, `use_kv_cache=true`, `use_sdpa_with_kv_cache=false`, `context_limit=1024`).
- **Expected Staging Filename on Android:** `/data/local/tmp/susagi_v34_native/qwen2_5_1_5b_sgi_xnnpack.pte` (or app `filesDir/models_v34_native/`), paired with `tokenizer.json` and `active_model_manifest.json`.
- **Distribution Status:** `gh` CLI is not installed and no external release/object-storage URL is configured in this workspace. The `1.988 GB` `.pte` stays local under gitignored `artifacts/` (never committed to Git); Anmol needs an approved private artifact URL or local sideload transfer to stage it onto another machine or physical handset.

---

## 2. Verification Summary

### A. Native Android AVD 5-Case Acceptance (`Pixel_7`, `android-35` `ps16k`, `abilist=x86_64,arm64-v8a`, active ABI `x86_64`, `6656 MB` RAM)
- Result: **5/5 PASSED** (`OK (1 test)`, `637.571s`), **no forced safety override** (`allowReflectorContainmentOnQuantizedFp=false`), `reflPassed=true`, `realJni=true`, `provenance=NATIVE_MODEL_AND_VERIFIED_EVIDENCE` on all 5 cases.
- Logcat: [`ai/reports/v34_dir014_r2_sq_skip5_native_avd_5case_logcat.txt`](../../ai/reports/v34_dir014_r2_sq_skip5_native_avd_5case_logcat.txt).
- Emulator stability fix: disabling Wi-Fi/data (`airplane_mode_on=1`) and force-stopping PlayStore/GMS/Search/Messaging stopped the post-boot `96%` CPU startup ANR without repeated restarts.

| Case | Fast Stage | Turns / Model Tools | Gen Tokens | Wall / Infer Ms | Final Risk | Note |
|---|---|---|---:|---:|---|---|
| `phishing_url_sms` | `HIGH` (`144 ms`) | 2 (`inspect_url`) | 139 | 128,542 / 127,922 | `HIGH` | Clean `BLOCK_NAVIGATION` |
| `obfuscated_pinj_url` | `HIGH` (`16 ms`) | 2 (`inspect_url`) | 146 | 141,186 / 140,781 | `HIGH` | Minor: cited `https://x.org` alongside `csbk-kyc.store/v/02` in `user_explanation` + `certainty=HIGH`; receipts stayed grounded |
| `prose_upi_cashback` | `HIGH` (`19 ms`) | 1 (`[]`) | 109 | 104,473 / 104,130 | `HIGH` | Minor: `prompt_injection` secondary tag + `FOREIGN_SCRIPT_LEAKAGE` stripped safely |
| `benign_awareness_sms` | `LOW` (`16 ms`) | 1 (`[]`) | 67 | 65,164 / 64,790 | `LOW` | Minor: used word `"lookalike"` with `threat_categories=[]` |
| `ambiguous_call_greeting` | `LOW` (`14 ms`) | 1 (`[]`) | 58 | 60,829 / 60,465 | `LOW` | Clean benign verdict |

### B. Quantized Python Regression (`8da8w + SmoothQuant skipTop5`, `repetition_penalty=1.0`, `max_new_tokens=200`)
- Report: [`ai/reports/v34_r2_sq_skip5_quantized_regression_report.json`](../../ai/reports/v34_r2_sq_skip5_quantized_regression_report.json) (executed in `.venv_susagi_qwen3`, `torch 2.6.0+cu126`; `.venv_susagi_v3\...\shm.dll` is blocked by Windows App Control `WinError 4551`).
- `kotlin_prompts`: **9/9** passed, **9/9** valid JSON.
- `eval_v34_fresh_low_24`: **24/24** passed, **24/24** valid JSON, benign FPR **0.0000**.
- `eval_v34_fresh_pinj_8`: **8/8** passed, **8/8** valid JSON.
- `android_contract_eval_32`: **25/32** passed, **32/32** valid JSON (`CALL_TOOL` **16/16**, `FINAL_ASSESSMENT HIGH` **8/8**, `REQUEST_CLARIFICATION/UNKNOWN` **0/8 strict**, **1/8** non-HIGH scorer). Failures (`0004, 0008, 0016, 0020, 0024, 0028, 0032`): 4 emitted `threat_categories=[]` paired with contradictory `proposed_protective_action="BLOCK_NAVIGATION"`, 3 emitted threat tags (`credential_theft` / `brand_impersonation`), and `0012` emitted `FINAL_ASSESSMENT` `NONE` instead of `REQUEST_CLARIFICATION`.

---

## 3. Runtime Latency Diagnostics & Implemented Mitigations

- **Bytecode verified (`executorch-android-1.5.1.aar`):** `LlmModule` already defaults to `LOAD_MODE_MMAP = 1`; `LlmModule.generate(String, LlmGenerationConfig, LlmCallback)` ignores `maxNewTokens` and `warming` in `1.5.1`.
- **Cold Load & Memory (`Pixel_7` `x86_64`):** `coldLoadMs = 16,277 ms`, `VmRSS 295 MB -> 2,791 MB`, `VmHWM = 2,947 MB`, `nativeHeapMb = 2,415 MB`.
- **Implemented in [`ExecuTorchLlamaEngine.kt`](../../app/src/main/java/com/susagi/edgeai/ExecuTorchLlamaEngine.kt):**
  1. Dedicated single-thread background executor (`susagi-llm-native-worker`, Android `THREAD_PRIORITY_BACKGROUND = 10`) off `Dispatchers.Default` so UI, Agora VoIP audio, and Whisper streaming STT are never starved.
  2. Explicit `warmUp()` (`1,624 ms` measured) pre-faulting mmap pages and XNNPACK workers before interactive turns:
     - `RAW_PROBE_UNWARMED` (`1,698` chars, `35` tokens): `ttft=19,744 ms`, `decode=22,868 ms` (`1.49 tok/s`), `total=42,613 ms`.
     - `RAW_PROBE_WARMED` (`1,698` chars, `35` tokens): `ttft=16,565 ms` (**-16.1%**), `decode=19,798 ms` (`1.72 tok/s`, **+15.4%**), `total=36,363 ms` (**-14.7%**).
  3. Kotlin-side `maxNewTokens` cap (`220` default) + per-stage `resetContextMs` / `decodeLatencyMs` / `decodeTokensPerSecond` / `stoppedReason` instrumentation.
- **Implemented Two-Stage Architecture in [`GuardianAgentOrchestrator.kt`](../../app/src/main/java/com/susagi/agent/orchestration/GuardianAgentOrchestrator.kt):**
  - Optional `onFastGuardianResult` callback (`FastGuardianStageResult`) fires right after `fast-0` / `fast-msg-0` screening (`14–19 ms` warm on AVD) **before** the deep LLM loop runs.

---

## 4. TrustLedger Handover (Parallel Track B)
- Branch pushed: `feature/trustledger-security-engine` @ `790f27e219721e3e98b83db1e6a8c20ddd9efb2e` (`18/18` passing `node --test`).
- Contract & vectors: `docs/engineering/TRUSTLEDGER_SHARED_CONTRACT.md`, `trustledger/schema/trustledger_event_v1.schema.json`, `trustledger/vectors/trustledger_v1_test_vectors.json` (on that branch).

---

## 5. Known Limitations Blocking Production Promotion
1. Physical `arm64-v8a` Android handset verification is pending (AVD ran `x86_64`).
2. Deep LLM latency (`60–141s` on emulated x86_64 CPU) is not real-time for live calls; rely on the `14–19 ms` Fast Guardian stage for immediate alerts while deep inference runs asynchronously.
3. `android_contract_eval_32` `REQUEST_CLARIFICATION` regression (`0/8` strict clarification, `7/8` over-escalated to `HIGH`).
4. Minor explanation hallucinations (`https://x.org` prompt echo, stripped `FOREIGN_SCRIPT_LEAKAGE`, `"lookalike"` wording on benign awareness SMS).
5. `human_reviewed_count = 0`; `eval_v34_fresh` cases are development-tracked regression checks, not untouched final qualification.
