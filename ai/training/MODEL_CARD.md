# Model Card — SuSagi Guardian V3 Specialized Cybersecurity Model Pipeline

## 1. Selected Foundation Candidates & Architecture Decision
| Candidate | HF Status / License | Params | Role | ExecuTorch Mobile Compatibility |
| :--- | :--- | :--- | :--- | :--- |
| **`Qwen/Qwen2.5-1.5B-Instruct`** (`989aa7980e4c`) | `gated=false`, `apache-2.0` | `1.54B` | **Primary SFT Fine-Tune Candidate** (strongest native Hindi/Hinglish + structured JSON under ~1.05 GB INT4) | Requires verifying `.pte` export compatibility against packaged `executorch-android` AAR before replacing shipping Llama model |
| **`meta-llama/Llama-3.2-1B-Instruct`** (`9213176726f5`) | `gated=manual`, `llama3.2` | `1.24B` | **Already-Integrated ExecuTorch Baseline** | SpinQuant `.pte` (`1.08 GB`, `software-mansion/Llama-3.2-ExecuTorch`) already validated with `LlmModule` symbols (`XnnpackBackend`, `quantized_decomposed`, SDPA) |
| **`Qwen/Qwen2.5-3B-Instruct`** / **`Llama-3.2-3B-Instruct`** | `license=other` / `llama3.2` | `3.0B+` | **High-RAM / Server Benchmark** | Too large (~3.8–5.0 GB peak RAM) for concurrent mid-tier Android execution alongside Agora RTC + Whisper |
| **`google/gemma-3-1b-it`** / **`SmolLM2-1.7B`** / **`Phi-3.5-mini`** | `gemma` (`manual`) / `apache-2.0` / `mit` | `1.0B–3.8B` | Secondary Evaluated Alternatives | Gemma3 needs MediaPipe/newer AAR; SmolLM2 lacks Devanagari depth; Phi-3.5 too heavy for 6 GB devices |

## 2. Two-Tier Runtime Architecture
- **Tier 1 (Always-On Deterministic Filter):** `SafetyBarrier`, `PaymentFields`, URL/QR inspection, and Whisper windowing run in `<15 ms` without invoking generative inference on benign/quiet frames.
- **Tier 2 (Contextual Security Explainer):** Specialized LLM invoked strictly through constrained `GuardianToolRouter`, never overriding verified deterministic evidence or triggering call termination solo.

## 3. Training Execution Status (Honest Reporting)
- **Local Host (`Windows`, Python `3.12.3`, CPU-only, `nvidia-smi=MISSING`, ~7 GB free):** QLoRA training **has not been executed** yet due to absence of authorized GPU compute (`torch`/`transformers`/`peft`/`trl`/`bitsandbytes` not installed locally, and policy prohibits downloading GB checkpoints onto the owner's laptop or enabling paid cloud compute without approval).
- **Verified Locally:** Dataset generation (`2,736` records, `0` schema/leakage/PII errors), `--dry-run` prompt/config verification, and `evaluate_models.py` held-out deterministic baseline (`936` test examples).
- **Required Next Action for Live SFT Run:** Run `ai/training/train_qlora_sft.py --config ai/training/config_qwen25_1_5b_qlora.yaml --smoke-test` (then full 2-epoch run) on an authorized cloud GPU (e.g., Colab/Kaggle T4 or approved cloud VM), followed by `evaluate_models.py` comparing Untuned Base vs Prompt-Engineered vs Fine-Tuned vs Fine-Tuned+RAG.
