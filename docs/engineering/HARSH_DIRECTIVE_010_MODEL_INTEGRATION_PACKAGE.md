# SuSagi Guardian V3 — Directive 010 Model Integration & Governance Package (Harsh -> Anmol)

**Governance Status:** `RESEARCH_REFERENCE` / `EXPORT_INCOMPLETE` (`recommended_primary_candidate = null`). Do NOT promote to autonomous production activation until episode `valid_args` reaches `>= 0.99`, historical 488-case model-only safety targets pass, an authorized Linux build produces a runnable private-weight `.pte`, and physical ARM64 handset acceptance passes. Deploy `LLAMA_3_2_1B_SPINQUANT` rollback baseline or research-mode reference inference server (`REMOTE_RESEARCH_REFERENCE_NOT_ON_DEVICE`).

## 1. Frozen Directive 010 Candidate Identity & Checksums
- **Candidate ID:** `qwen2.5-1.5b-qlora-v32-dir010` (`Exp E`, resumed from preserved V3.1 adapter `3ff41d78...`, 120 optimizer steps = 1.0 full epoch over 960 full V21 multi-step trajectories up to `1,243` tokens via `AssistantSlicedLossTrainer`, peak allocated VRAM `2,519.78` MB).
- **Base Model:** `Qwen/Qwen2.5-1.5B-Instruct` (revision `989aa7980e4cf806f80c7fef2b1adb7bc71aa306`, license `apache-2.0`)
- **Frozen Adapter Artifact:** `artifacts/checkpoints/qwen2.5-1.5b-qlora-v32-dir010/adapter_model.safetensors` (`36,981,072` bytes)
  - SHA-256: `44acec43edc18fce106e5af164c0e97cd54b7e10068ec835d7e5eba7ca2deeb0`
- **QLoRA-Faithful Merged FP16 Artifact (`dequantize_4bit(W_nf4) + scaling*(B@A)`):** `artifacts/merged/qwen2.5-1.5b-v32-dir010-qlora-fp16/model.safetensors` (`3,087,466,808` bytes / `2,944.44` MB)
  - SHA-256: `9cdd9e543ed1a19ce1bb4bf39ba62f30b030102ac6899821a65f6b4b55809b78`
- **Preserved Directive 009 Baseline (untouched):** `artifacts/checkpoints/qwen2.5-1.5b-qlora-v31-recovered-v2` (`3ff41d78e9ef4fff28fd32417960c6439c4d3a05647d3965abdb7e15e77dbec2`) and `ai/dataset/sgi_agentic_v3_1/`.
- **Provenance & Governance Manifests:**
  - `ai/reports/frozen_15b_dir010_candidate_manifest.json`
  - `ai/reports/merged_15b_dir010_manifest.json`
  - `ai/reports/sgi_model_handover_manifest_v1.json`

## 2. Dataset Provenance (`sgi_agentic_v3_2`)
- **Dataset Revision:** `sgi_agentic_v3.2.0-candidate` (`ai/dataset/sgi_agentic_v3_2/manifest.json`)
  - `train.jsonl` (`1,628` rows, `407` per language, `848` multistep): `d2efeacf153d78ada236a34347c4c66e1c30545ab0064939c560d6d6c3934c48`
  - `val.jsonl` (`368` rows, `92` per language, `172` multistep): `2f0861abc03c1d8d4fa3862c9df4923c5da10161a23d6215560c1727d82f4d9f`
  - `locked_eval.jsonl` (`224` entity-disjoint rows, `56` per language, `144` multistep): `aacd7d62b2481a18fe864a7761eaca75d927a631cba3cae35cc78961071953c5`
- **Audit Results:** `0` schema errors, `0` tool argument errors, `0` evidence grounding errors, `0` cross-split family overlaps, `0` near-duplicate/historical benchmark leaks, `0` label/tool contradictions across all splits.

## 3. Tokenizer, Contract, Runtime & Quantization Compatibility
- **Tokenizer Artifact:** `tokenizer.json` (`HF_JSON`, `11,421,896` bytes, SHA-256 `9c5ae00e602b8860cbd784ba82a8aa14e8feecec692e7076590d014d7b7fdafa`)
- **Chat Template & Stop Tokens:** `QWEN2_CHATML`; stop tokens `<|im_end|>` (`151645`), `<|endoftext|>` (`151643`)
- **Recommended Runtime & ABI:** `org.pytorch:executorch-android:1.5.1` (`arm64-v8a`), context limit `2048` (`1024`/`1280`+ safe on native ExecuTorch)
- **Quantization Parity (`32` stratified `locked_eval` cases, `ai/reports/dir010_15b_quantization_eval_report.json`):**
  - `fp16_reference`: `2,944.4` MB, `0.9688` acc, `0.9582` Macro F1, `1.0` `HIGH` recall, `0.0` benign FPR, `1.0` JSON validity, `1.0` multistep completion.
  - `8w_linear_only`: `2,142.49` MB (`-27.24%`), `0.0` mean next-token KL, `0.994784` cosine, `8/8` top-1, `0.9688` acc, `0.9582` F1, `1.0` `HIGH` recall, `0.0` FPR.
  - **`8w_linear_emb8w` (Recommended Mobile Recipe):** `1,920.5` MB (`-34.77%`), `0.0` mean next-token KL, `0.994631` cosine, `8/8` top-1, **`0.9688` acc, `0.9582` F1, `1.0` `HIGH` recall, `0.0` FPR, `1.0` JSON validity**.
  - **`4w_g32_emb8w` (REJECTED):** `1,371.39` MB, `0.671255` cosine, collapsed to **`0.4062` acc / `0.25` `HIGH` recall / `0.50` JSON validity**.
- **Linux `.pte` & Physical Phone Status:** `EXPORT_INCOMPLETE` — Windows Application Control (`WinError 4551`) blocks local `.pte` build (`flatc.exe`/`portable_lib._C`); `.github/workflows/linux-executorch-export.yml` verifies public `0.5B`/`1.5B` `8w` `.pte` + native C++ continuation, while private `3.08 GB` FP16 weights await authorized private storage hosting before Linux CI/cloud `.pte` compilation and ARM64 device acceptance.

## 4. Measured Qualification & Combined Guardian Results (`ai/reports/directive010_final_qualification_report.json`)
- **Fresh Untouched `locked_eval_224` (`224` cases):**
  - Model-only (`unconstrained`): `0.9777` acc (`95% CI [0.9488, 0.9904]`), `0.9632` Macro F1, `1.0` `HIGH` recall (`112/112`, `0` dangerous `LOW` misses), `0.0` benign FPR (`0/80`), `0.9062` `UNKNOWN` recall (`29/32`), `1.0` prompt injection (`16/16`), `1.0` JSON validity (`224/224`), `1.0` multistep completion (`144/144`), `0.9241` valid args (`0.9539` per call — sole failed gate against `>= 0.99`).
  - Combined Guardian (`Safety Floor + Deterministic + LLM + Evidence Reflector + Auth`): `0.9777` acc, `1.0` `HIGH` recall, `0.0` dangerous `LOW` rate, `0.0` benign FPR, **`4` genuine LLM-only `HIGH` catches where deterministic rules predicted `LOW`** (`LLM` won `9/11` disagreements), `0` fabricated evidence accepted, `0` unauthorized autonomous actions.
- **Historical `488`-Case Regression vs Directive 009:**
  - Model-only: `0.8996` acc (`+26.23%` from `0.6373`), `0.8723` Macro F1 (`+26.47%`), `0.9286` `HIGH` recall (`+30.00%`), `0.0625` benign FPR (`-13.54%`), `0.9775` JSON validity (`+12.71%`), `0.9458` multistep (`+30.00%`), `0` fabricated evidence (`30 -> 0`), `0` repeated tool loops; Hindi acc `0.5082 -> 0.9180`, `mixed_multi_url` `0/16 -> 16/16`, `digital_arrest` `3/16 -> 16/16`, `benign_advisory` `2/16 -> 16/16`; `16/16` counterfactual causal evidence flips.
  - Combined Guardian on `488` cases: `0.9406` acc, `1.0` `HIGH` recall (`280/280`, `10` genuine LLM-only catches where deterministic predicted `LOW`), `0` fabricated evidence accepted, `0` unauthorized actions, `0` authorization-policy injection bypasses.
- **Research Reference Server Launch (`REMOTE_RESEARCH_REFERENCE_NOT_ON_DEVICE`):**
  ```powershell
  python ai/serving/reference_inference_server.py --host 127.0.0.1 --port 8787 --ephemeral-tls --adapter-dir artifacts/checkpoints/qwen2.5-1.5b-qlora-v32-dir010
  ```
