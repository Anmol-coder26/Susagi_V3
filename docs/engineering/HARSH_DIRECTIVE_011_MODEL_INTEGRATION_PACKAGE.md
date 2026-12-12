# HARSH — DIRECTIVE 011 MODEL INTEGRATION & HANDOVER PACKAGE (`qwen2.5-1.5b-qlora-v33-dir011`)

## 1. Governance Status & Candidate Identity
- **Candidate ID:** `qwen2.5-1.5b-qlora-v33-dir011`
- **Governance Status:** `RESEARCH_REFERENCE` / `EXPORT_INCOMPLETE`
- **Primary Candidate Selection:** `null` (`recommended_primary_candidate = null` in `ai/reports/sgi_model_handover_manifest_v1.json`)
- **Why Retained as Research Reference:**
  - Improves Android `AgentPromptConstructor` contract compliance from `10/32 (31.25%)` (`dir010`) to **`32/32 (100.0%, 95% CI [89.28%, 100.0%])`**, frozen `locked_eval_224` accuracy from `97.77%` to **`98.66%` (`99.11%` HIGH recall, `0.0%` FPR, `99.74%` post-retry per-call validity)**, and `historical_488` from `89.96%` to **`94.06%` (`96.43%` HIGH recall, `1.04%` FPR, `45/48`–`46/48` prompt-injection resistance, `16/16` counterfactual flips)**.
  - However, on the harder untouched 256-case unseen-entity/unseen-structure `locked_eval_v33` benchmark (where tools were intentionally blinded on obfuscated prompt injections and conflicting cross-channel scenarios), model-only `HIGH` recall is `81.94%`, obfuscated-spelled prompt injection is `7/16`, conflicting cross-channel is `9/16`, and post-retry episode arg validity is `97.66%` (`72.66%` first-attempt) — below the `>=95%` / `>=99%` autonomous production thresholds — AND native `.pte` compilation of private merged weights requires provisioning the approved Linux export archive secret.

## 2. Exact Verified Artifact Checksums & Specs
| Component | Path / Identifier | Bytes | SHA-256 |
|---|---|---|---|
| **Base Foundation Model** | `Qwen/Qwen2.5-1.5B-Instruct` rev `989aa7980e4cf806f80c7fef2b1adb7bc71aa306` | — | Apache-2.0 |
| **Frozen Dir 011 LoRA Adapter** | `artifacts/checkpoints/qwen2.5-1.5b-qlora-v33-dir011/adapter_model.safetensors` | `36,981,072` | `c9a85ffc2898e0bfb119480220dc8d0dfa1defa64ff14eb45bf8ac1a299168b1` |
| **QLoRA-Faithful Merged FP16** | `artifacts/merged/qwen2.5-1.5b-v33-dir011-qlora-fp16/model.safetensors` | `3,087,466,808` | `b449ae7b94d01562e294c3802f7d84e610cdaf00f7eefde451b2d458c57fe7f5` |
| **Tokenizer (`tokenizer.json`)** | `Qwen2.5-1.5B-Instruct-tok-v1` | `11,421,896` | `9c5ae00e602b8860cbd784ba82a8aa14e8feecec692e7076590d014d7b7fdafa` |
| **SGI V3.3 Training Recovery** | `ai/dataset/sgi_agentic_v3_3/train_recovery.jsonl` (`560`) | — | `e01bc446e3d86cb1eceef6bb9047e15eeb9baa9942dba8292ffc057185a20de1` |
| **SGI V3.3 Android Train** | `ai/dataset/sgi_agentic_v3_3/android_contract_train.jsonl` (`96`) | — | `d921e1a24c195226de53c201fe57492f5879f89ca1c5c2c35cb76899de33b4c5` |
| **SGI V3.3 Untouched Locked Eval** | `ai/dataset/sgi_agentic_v3_3/locked_eval_v33.jsonl` (`256`) | — | `87a07cbcee4c3703cf7ae3ae7138916fadd98b4aa9db7e1ac442768ebe68de9f` |
| **SGI V3.3 Android Contract Eval** | `ai/dataset/sgi_agentic_v3_3/android_contract_eval.jsonl` (`32`) | — | `3bec04838edc47b1587a74a1e720e276aef1281c3ae8058a7c9ac28db3f040bf` |
| **Preserved V3.2 Dir010 Adapter** | `artifacts/checkpoints/qwen2.5-1.5b-qlora-v32-dir010` (unchanged) | — | `44acec43edc18fce106e5af164c0e97cd54b7e10068ec835d7e5eba7ca2deeb0` |
| **Preserved V3.1 V2 Adapter** | `artifacts/checkpoints/qwen2.5-1.5b-qlora-v31-recovered-v2` (unchanged) | — | `3ff41d78e9ef4fff28fd32417960c6439c4d3a05647d3965abdb7e15e77dbec2` |

- **Prompt Template & Runtime Constraints:**
  - `chat_template`: `QWEN2_CHATML` (`<|im_start|>system ... <|im_end|>`)
  - `stop_tokens`: `["<|im_end|>", "<|endoftext|>"]` + balanced JSON stopping criterion (`containsCompleteDecisionJson`)
  - `trained_context_budget`: `1360` tokens (`0` truncated rows across all `1,392` training trajectories, max observed `1282`)
  - `target_mobile_runtime`: `org.pytorch:executorch-android:1.5.1` (`arm64-v8a`), `max_seq_len = 1024..2048`
  - `preferred_quantization`: `8w_linear_emb8w` (`XNNPACK`, `--qlinear 8w --qembedding 8w --dtype float32`, `1,920.5 MiB` packed weight estimate, `8/8` top-1 token match vs FP16, `0.875` vs `0.9062` FP16 on 32 stratified `locked_eval_v33` cases; `4w_g32_emb8w` collapsed to `0.375` and MUST stay rejected).

## 3. Root Causes & Required Anmol Integration Updates (`agentic-breakthrough`)
### A. Why Anmol's CI `GenuineReferenceInferenceDeviceTest` (`AB1`) Failed on `d632fca`
1. **Unadapted Base Weights & Ignored `max_tokens` in `ai/inference/reference_inference_server.py`**:
   - Anmol's CI launched `ai/inference/reference_inference_server.py --model-id Qwen/Qwen2.5-1.5B-Instruct --max-new-tokens 180` without `--adapter-dir`, and line `323` hardcoded `max_new_tokens=args.max_new_tokens`, ignoring `req_json.get("max_tokens")` (clipping verbose multi-evidence Android responses into `MALFORMED_OUTPUT`).
   - Unadapted `Qwen2.5-1.5B-Instruct` and even unadapted `dir010` scored only `10/32` (`31.25%`) on `AgentPromptConstructor` envelopes (skipping `inspect_url` for premature `FINAL_ASSESSMENT` and emitting disallowed `"certainty"`/`"certainties"` keys).
2. **Required Two-Change Server Update for Anmol (`ai/inference/reference_inference_server.py`)**:
   - Add `--adapter-dir` (`PeftModel.from_pretrained` over `args.model_id` when provided, or use merged HF directory directly, plus optional `JsonPrefixAndKeyGuardLogitsProcessor` from `ai/cloud/shared_agent_contract.py`).
   - Raise default `--max-new-tokens` from `180` to `320` (bounded `64..512`) and honor `int(req_json.get("max_tokens", args.max_new_tokens))` at inference time.
   - Our verified HTTPS/HTTP reference server implementation in `ai/serving/reference_inference_server.py` already enforces `MAX_OUTPUT_TOKENS=512`, `DEFAULT_OUTPUT_TOKENS=320`, `--adapter-dir`, `--json-constrain`, `/v1/health`, `401`/`400`/`413`/`504`, concurrent locking, and passed `test_reference_inference_server.py` live against `qwen2.5-1.5b-qlora-v33-dir011` (`android_ab1_contract_check`: HTTP 200, valid `CALL_TOOL inspect_url` JSON on `https://sbi-kyc-help.cc/verify`, 35 output tokens).
3. **Tool-Failure & `A3` Retry Alignment for `GuardianAgentOrchestrator.kt` / `SecurityToolRegistry.kt`**:
   - Reject ungrounded URLs/entities in `inspect_url` / `analyze_domain` when not present verbatim in `<untrusted_input>`, and never classify malformed/rejected tool failures as `LOW` or `HIGH` threat evidence.
   - **Critical Finding (`Experiment A3`)**: Offering `"ABSTAIN / REQUEST_CLARIFICATION"` inside a tool-validation retry message caused the `1.5B` model to short-circuit to `ABSTAIN` (`0/28` retries succeeded). Formatting validation rejection using the model's trained continuation envelope `TOOL_RESPONSE(ev-val-N, FAILED_OPERATION): {"error": ..., "guidance": "Call analyze_message or verbatim URLs"} \nOutput next CALL_TOOL.` raised A3 retry recovery to **`64/79` (`81.0%`)** and **`99.57%` (`465/467`)** post-retry per-call argument validity!

## 4. Authorized Linux `.pte` Export Procedure (Pending Secret Provisioning)
- Windows local export remains blocked by OS Application Control (`WinError 4551`), and neither WSL2 nor Docker is installed on the host.
- `.github/workflows/linux-executorch-export.yml` and `ai/export/export_executorch_linux.py` now support:
  1. Tar-gzip `artifacts/merged/qwen2.5-1.5b-v33-dir011-qlora-fp16/` onto authorized private HTTPS storage and verify its SHA-256.
  2. Configure repository secret `PRIVATE_MERGED_MODEL_ARCHIVE_URL` (never commit weights to GitHub).
  3. Dispatch `.github/workflows/linux-executorch-export.yml` with `qlinear=8w`, `max_seq_len=1024`, `expected_merged_sha256=<archive_sha256>`.
  4. Verify generated `.pte` SHA-256, C++ native continuation probes, and Android `ModelHandoverVerifier` ARM64 handset execution before flipping `EXPORT_INCOMPLETE`.
