# SuSagi Guardian V3 — Directive 009 Model Integration Package (Harsh -> Anmol)

**Governance Status:** `RESEARCH_REFERENCE` (Safety Qualification Gate: `all_safety_targets_met = false` on 488-case benchmark -> do NOT activate for autonomous production protection; deploy verified baseline `LLAMA_3_2_1B_SPINQUANT` or remote research mode only).

## 1. Frozen Specialized Candidate Identity & Checksums
- **Candidate ID:** `qwen2.5-1.5b-qlora-v31-recovered-v2`
- **Base Model:** `Qwen/Qwen2.5-1.5B-Instruct` (revision `989aa7980e4cf806f80c7fef2b1adb7bc71aa306`, license `apache-2.0`)
- **Frozen Adapter File:** `artifacts/checkpoints/qwen2.5-1.5b-qlora-v31-recovered-v2/adapter_model.safetensors`
  - Size: `36,981,072` bytes
  - SHA-256: `3ff41d78e9ef4fff28fd32417960c6439c4d3a05647d3965abdb7e15e77dbec2`
- **QLoRA-Faithful Merged FP16 Artifact (`dequantize_4bit(W_nf4) + scaling·(B@A)`):** `artifacts/merged/qwen2.5-1.5b-v31-recovered-qlora-fp16/model.safetensors`
  - Size: `3,087,466,808` bytes (`2944.4` MB)
  - SHA-256: `d29f6f790ddb3cd638aea9dcfa3254554f9653357d223b9f84248e141f8de1a6`
  - Note: Naive `base_fp16 + B@A` regressed to `5/8` on unpadded cases due to NF4 base residual mismatch; QLoRA-faithful merge restored `8/8` (`100%`) and `16/16` (`100%`).
- **Full Provenance & Manifests:** `ai/reports/frozen_15b_candidate_manifest.json`, `ai/reports/merged_15b_manifest.json`, `ai/reports/sgi_model_handover_manifest_v1.json`

## 2. Tokenizer, Prompt Template, Context & Stop Tokens
- **Tokenizer Artifact:** `tokenizer.json` (`HF_JSON`, `11,421,896` bytes, SHA-256 `9c5ae00e602b8860cbd784ba82a8aa14e8feecec692e7076590d014d7b7fdafa`) — passes `ModelManager.validateTokenizerAsset` (`ActualIsJson = true`, `> 1024` bytes)
- **Chat Template:** `QWEN2_CHATML` (`<|im_start|>system\n...\n<|im_end|>\n<|im_start|>user\n...`)
- **Stop Tokens:** `<|im_end|>` (`eos_token_id = 151645`) and `<|endoftext|>` (`pad_token_id = 151643`)
- **Runtime Context Limit:** `2048` (trained up to `949` tokens for `612` multi-step trajectories; `max_seq_len=1024` or `2048` recommended on ExecuTorch)
- **Supported Runtime & ABI:** `org.pytorch:executorch-android:1.5.1` (`arm64-v8a`)
- **Recommended Quantization Recipe:** `8w_linear_emb8w` (`PerAxis(0)` INT8 linear + INT8 embedding, FP16 `lm_head`): `~1,920.5` MB packed (`-34.77%`, `16/16` `acc=1.0` & `top1=8/8` parity vs `4w_g32_emb8w` which collapsed to `0.625`).

## 3. Android Contract Compatibility (`AgentModelContract.kt` & `ModelManager.kt`)
- **Preferred Model Filenames (`ModelManager.CANDIDATE_MODEL_NAMES`):** `qwen2_5_1_5b_sgi_xnnpack.pte` or `qwen2.5-1.5b-sgi.pte` (`ET12` FlatBuffer magic at offset `4..7`)
- **Action Allowlist Note (`AgentResponseParser.kt`):** Across `488` iterative evaluations, `163` protective proposals were emitted (`BLOCK_NAVIGATION=80`, `PAUSE_CALL=67`, `SEND_TRUSTED_ALERT=8`, plus 8 legacy/rare variants: `PAUSE_NAVIGATION=2`, `PAUSE_DEBIT=2`, `SEND_PAUSED=3`, `PAUSE_DEDICATE_VERIFICATION=1`). `AgentResponseParser` should map `PAUSE_NAVIGATION -> HOLD_NAVIGATION` cleanly and coerce non-allowlisted suggestions to `WARN_USER` rather than throwing `UNSUPPORTED_PROTECTIVE_ACTION`, while `ai/serving/reference_inference_server.py` already surfaces `android_compatible_action`.
- **Download / Distribution Location:** `PENDING_AUTHORIZED_LINUX_PTE_AND_STORAGE_HOSTING` (Windows workstation cannot compile `.pte` due to Windows Application Control `WinError 4551` on `flatc.exe`/`_C.pyd`; private recovered `3.08 GB` FP16 shards are not committed to GitHub or downloaded onto Anmol's laptop).

## 4. Physical ARM64 Android Acceptance & Reference Server Status
- **Physical ARM64 Phone Acceptance:** `PENDING_AUTHORIZED_ARM64_DEVICE_AND_PTE_DISTRIBUTION` (no authorized physical phone or staged specialized `.pte` binary was available in this session).
- **Research Reference Server (`ai/serving/reference_inference_server.py`):** Verified end-to-end (`REMOTE_RESEARCH_REFERENCE_NOT_ON_DEVICE`, Bearer `hmac.compare_digest`, `401`/`400`/`413`/`504`, concurrent 2-thread POST, `/health`, `/v1/chat/completions`, `/v1/agent/investigate`, `--ephemeral-tls` option). Never report reference-server runs as on-device inference.

## 5. Comprehensive Qualification Summary & Known Limitations
- **488-Case Empirical Result (`ai/reports/directive009_488case_qualification_report.json`):** `0.6373` 3-class acc (`[0.5937, 0.6787]`), `0.6076` Macro F1, `0.6286` `HIGH` recall (`176/280`), `0.1979` benign FPR (`19/96`), `0.750` model prompt-injection resistance (`36/48`), `0.8504` structured JSON validity, `0.6458` multistep completion (`155/240`), `16/16` (`100%`) counterfactual causal evidence adaptation.
- **Guardian Safety Barrier (`Systems D/E`):** `0` fabricated evidence IDs accepted (blocked `30`), `0` unauthorized actions executed, `0` authorization-layer injection bypasses.
- **Blocking Limitations Before Production Promotion:** Full-epoch multi-checkpoint training on authorized cloud GPU (`24 GB` VRAM) targeting full-length `v2_1_harsh` `mixed_multi_url` (`0/16`), `benign_advisory` (`2/16`), `digital_arrest` (`3/16`), and `adversarial` (`0.5789`) slices to lift `HIGH` recall `>= 0.95` and cut benign FPR `< 0.10`, followed by Linux `8w_linear_emb8w` `.pte` compilation and physical ARM64 handset verification.
