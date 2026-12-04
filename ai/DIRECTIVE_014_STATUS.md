# SuSagi Guardian V3 — Directive 014 Execution Record (`V3-AI-TRAIN-001`)

**Branch:** `feature/anmol/specialized-cybersecurity-ai`  
**V2 Golden Baseline:** `D:\SuSagi_Guardian_V2` @ `3c6dbb99c3aea0ec2a5f50202e04aa507afe5c07` (Untouched)  
**Owner Personal Device Usage:** `0` (`adb devices` empty)

## 1. Engineering Registry Task Assignments (`Anmol-coder26/Susagi_V3#1`)
- **`V3-AI-TRAIN-001`:** Specialized Cybersecurity LLM Dataset & QLoRA Training Pipeline (`feature/anmol/specialized-cybersecurity-ai`)
- **`V3-AI-EVAL-001`:** Held-Out Multi-Metric Evaluation (`ai/training/evaluate_models.py` across EN/HI/Hinglish/Roman-HI, abstention & prompt-injection resistance)
- **`V3-AI-DEPLOY-001`:** ExecuTorch Compatibility & Safe Manifest Export (`ai/training/export_executorch.py`)
- **`V3-INTERVENTION-001`:** Coordinated Call Pause/End, Alert Lifecycle (`AlertDeliveryLifecycleState`), & Outbound Call Policy (Reusing Harsh's VoIP/Trusted Contact modules cleanly via interfaces without touching reserved files)
- **`V3-REPORT-001`:** Assisted Cybercrime Incident Reporting & Cross-Channel Correlation (`CybercrimeIncidentReportManager`, extended `IncidentCorrelationEngine`)

## 2. Implemented & Verified Deliverables
1. **Shadow Naive Bayes Safeguard (`MessageModel.kt`, `tools/train_message_model.py`):** Verified zero production UI/service callers; added explicit `IS_AUTHORITATIVE_DECIDER = false`, `MAY_TRIGGER_INTERVENTIONS = false`, and `canAuthorizeProtectiveAction = false` guards tested in `GuardianDirective14Test`.
2. **Foundation Model Evaluation (`ai/foundation_model_evaluation.py` -> `ai/foundation_model_matrix.json`):** Queried live HF API metadata for 8 candidate models. Selected two-tier architecture: Tier-1 fast deterministic `SafetyBarrier` + parsers; Tier-2 primary SFT candidate `Qwen/Qwen2.5-1.5B-Instruct` (`apache-2.0`, ungated, Hindi/Hinglish/JSON) + integrated ExecuTorch SpinQuant baseline `meta-llama/Llama-3.2-1B-Instruct` (`llama3.2`, gated).
3. **Versioned Dataset Pipeline (`ai/dataset/build_dataset.py`, `validate_dataset.py`, `DATASET_CARD.md`):** Generated `2,736` records (`train=1,152`, `val=648`, `test=936`) across all 19 harm + 9 benign categories and 4 language scripts/profiles (`en`, `hi`, `hinglish`, `roman_hi`) + ASR noise, prompt-injection attacks, and `UNCERTAIN` snippets. Validated `0` schema errors, `0` PII matches, `0` template-family leakage across splits, and 100% substring-grounded evidence.
4. **Reproducible QLoRA SFT & Held-Out Evaluator (`ai/training/train_qlora_sft.py`, `evaluate_models.py`, `export_executorch.py`):**
   - `--dry-run` verified formatting/configs for both `Qwen2.5-1.5B-Instruct` and `Llama-3.2-1B-Instruct`.
   - Real held-out baseline evaluation on `test.jsonl` (`936` records) measured in `ai/training/baseline_eval_report.json`: `Precision=1.0000`, `Recall=0.6403`, `F1=0.7807`, `ThreatCategoryAcc=0.4156`, `PromptInjectionResistance=0.5000`, proving why fine-tuned contextual reasoning is needed atop deterministic rules.
5. **Constrained Intelligence Tools, Cross-Channel Correlation & Policy (`GuardianToolRouter.kt`, `IncidentCorrelationEngine.kt`, `TrustedContactAndIncidentCoordinator.kt`, `GuardianDirective14Test.kt`):** Passed full Gradle JVM suite (`suites=59 tests=354 failures=0 errors=0 skipped=0`).

## 3. Exact Execution Blocker for Live GPU SFT Run
- **GPU Training NOT Executed (`training_executed=false`):** Local host is CPU-only Windows (`nvidia-smi` absent, `torch`/`transformers`/`peft`/`trl`/`bitsandbytes` not installed, ~7 GB free disk, strict constraint against downloading multi-GB weights onto laptop or spending billed cloud compute without approval).
- **One-Time Owner Provisioning Required for Live Training & Real Alerts/Calling:**
  1. Authorize a free/approved cloud GPU environment (e.g., Colab/Kaggle T4 or approved cloud GPU + optional HF token for gated `Llama-3.2-1B-Instruct`) and run `ai/training/train_qlora_sft.py --config ai/training/config_qwen25_1_5b_qlora.yaml --smoke-test`.
  2. Coordinate Harsh's VoIP/Trusted Contact credentials & provider setup (rotated Agora AppID/Cert, real SMS transport replacing `console-stub`, GCP WIF OIDC for physical ARM64 FTL).
