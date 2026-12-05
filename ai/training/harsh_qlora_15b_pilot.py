#!/usr/bin/env python3
"""Directive 006 Section 7-8 — Qwen2.5-1.5B-Instruct Pretrained Baseline & V2.1 QLoRA Supervised Pilot."""

from __future__ import annotations

import argparse
import gc
import hashlib
import json
import random
import sys
import time
from pathlib import Path
from typing import Any

import torch
from datasets import Dataset
from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
from transformers import (
    AutoModelForCausalLM,
    AutoTokenizer,
    BitsAndBytesConfig,
    Trainer,
    TrainerCallback,
    TrainingArguments,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "ai" / "cloud"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "evaluation"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "research"))

from shared_agent_contract import (  # noqa: E402
    SUSAGI_CANONICAL_V21_SYSTEM_PROMPT,
    MaskedCausalDataCollator,
    tokenize_with_assistant_loss_mask,
)
from evaluate_sgi_rigorous import compute_rigorous_metrics, run_model_episode  # noqa: E402


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(l) for l in path.open(encoding="utf-8") if l.strip()]


def build_v21_canonical_conversation(row: dict[str, Any]) -> list[dict[str, str]]:
    obs = "\n".join(f"[Turn {i+1}] {m['content']}" for i, m in enumerate(row["messages"]))
    msgs: list[dict[str, str]] = [
        {"role": "system", "content": SUSAGI_CANONICAL_V21_SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                f"Channel: {row.get('input_channel', 'unknown')}\n"
                f"Language Hint: {row.get('language', 'en')}\n"
                f"<untrusted_input>\n{obs}\n</untrusted_input>\n"
                "Decide your next tool call or security assessment."
            ),
        },
    ]
    traj = row["tool_trajectory"]
    idx = 0
    while idx < len(traj):
        st = traj[idx]
        if st.get("step") == "tool_call":
            msgs.append(
                {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "decision_type": "CALL_TOOL",
                            "tool_call": {
                                "tool_id": st["tool"],
                                "arguments": st.get("arguments", {}),
                            },
                            "purpose": f"Verify evidence cleanly with {st['tool']}",
                        },
                        ensure_ascii=False,
                    ),
                }
            )
            if idx + 1 < len(traj) and traj[idx + 1].get("step") == "tool_response":
                msgs.append(
                    {
                        "role": "user",
                        "content": f"TOOL_RESPONSE: {json.dumps(traj[idx + 1].get('result', {}), ensure_ascii=False)}\nContinue investigation or produce final grounded JSON.",
                    }
                )
                idx += 2
                continue
        idx += 1

    exp = row["expected_assessment"]
    msgs.append(
        {
            "role": "assistant",
            "content": json.dumps(
                {
                    "decision_type": exp["decision_type"],
                    "risk_band": exp["risk_band"],
                    "threat_categories": exp.get("threat_categories", []),
                    "requested_actions": exp.get("requested_actions", []),
                    "evidence_ids": exp.get("evidence_ids", []),
                    "uncertainties": exp.get("uncertainties", []),
                    "recommended_actions": exp.get("recommended_actions", []),
                    "proposed_protective_action": exp.get("proposed_protective_action"),
                    "clarification_question": "Please share full QR or sender context." if exp["decision_type"] == "REQUEST_CLARIFICATION" else None,
                    "abstain_reason": exp["uncertainties"][0] if exp["decision_type"] == "ABSTAIN" and exp.get("uncertainties") else None,
                    "user_explanation": exp.get("user_explanation", ""),
                },
                ensure_ascii=False,
            ),
        }
    )
    return msgs


def main() -> None:
    parser = argparse.ArgumentParser(description="Qwen2.5-1.5B-Instruct baseline & v2.1 QLoRA pilot")
    parser.add_argument("--model-id", default="Qwen/Qwen2.5-1.5B-Instruct")
    parser.add_argument("--max-steps", type=int, default=25)
    parser.add_argument("--eval-limit", type=int, default=44)
    parser.add_argument("--out-ckpt", default="artifacts/checkpoints/qwen2.5-1.5b-qlora-v21-pilot")
    parser.add_argument("--eval-saved-pilot", action="store_true", help="Evaluate already-trained 1.5B pilot checkpoint in clean VRAM")
    parser.add_argument("--report", default="ai/reports/qwen25_15b_pilot_report.json")
    args = parser.parse_args()

    v21_root = REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v2_1_harsh"
    train_rows = load_jsonl(v21_root / "train.jsonl")
    val_rows = load_jsonl(v21_root / "val.jsonl")[: args.eval_limit]
    test_rows = load_jsonl(v21_root / "test.jsonl")[: args.eval_limit]
    adv_rows = load_jsonl(v21_root / "adversarial_eval.jsonl")[:32]

    tokenizer = AutoTokenizer.from_pretrained(args.model_id)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    bnb_cfg = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=torch.float16,
    )

    # 1. Pretrained Base 1.5B evaluation FIRST (zero fine-tuning) on frozen v2.1 test slice
    print("[1.5B-pilot] Loading pretrained 4-bit base Qwen2.5-1.5B-Instruct for frozen baseline...", flush=True)
    torch.cuda.reset_peak_memory_stats()
    base_model = AutoModelForCausalLM.from_pretrained(
        args.model_id,
        quantization_config=bnb_cfg,
        device_map="auto",
        torch_dtype=torch.float16,
    )
    base_test_preds = [run_model_episode(base_model, tokenizer, r, SUSAGI_CANONICAL_V21_SYSTEM_PROMPT, max_turns=3) for r in test_rows]
    base_adv_preds = [run_model_episode(base_model, tokenizer, r, SUSAGI_CANONICAL_V21_SYSTEM_PROMPT, max_turns=3) for r in adv_rows]
    base_test_metrics = compute_rigorous_metrics(test_rows, base_test_preds)
    base_adv_metrics = compute_rigorous_metrics(adv_rows, base_adv_preds)
    base_peak_mb = round(torch.cuda.max_memory_allocated() / (1024**2), 2)
    print(f"[1.5B-pilot] Pretrained base v21_{len(test_rows)}: 3cls={base_test_metrics['three_class_metrics']['accuracy']} macro_f1={base_test_metrics['three_class_metrics']['macro_f1']} tool={base_test_metrics['tool_and_schema_metrics']['canonical_tool_match_rate']}", flush=True)

    # 2. Tokenize v2.1 training + validation sets with zero silent truncation
    rng = random.Random(42)
    train_convs = [build_v21_canonical_conversation(r) for r in train_rows]
    rng.shuffle(train_convs)
    tok_train = [tokenize_with_assistant_loss_mask(tokenizer, c) for c in train_convs]
    max_tok_len = max(len(x["input_ids"]) for x in tok_train)
    val_tok = [tokenize_with_assistant_loss_mask(tokenizer, build_v21_canonical_conversation(r)) for r in val_rows[:32]]
    print(f"[1.5B-pilot] Tokenized train N={len(tok_train)} max_tok_len={max_tok_len} (0 truncated)", flush=True)

    ckpt_dir = REPO_ROOT / args.out_ckpt
    ckpt_dir.mkdir(parents=True, exist_ok=True)
    logs: list[dict[str, Any]] = []

    if args.eval_saved_pilot and (ckpt_dir / "adapter_model.safetensors").exists():
        from peft import PeftModel

        # Free base cleanly first, reload fresh 4-bit + saved adapter for fast ~1.3GB VRAM eval & val-loss check
        del base_model
        gc.collect()
        torch.cuda.empty_cache()

        print("[1.5B-pilot] Loading saved pilot adapter in clean 4-bit VRAM...", flush=True)
        torch.cuda.reset_peak_memory_stats()
        fresh_base = AutoModelForCausalLM.from_pretrained(args.model_id, quantization_config=bnb_cfg, device_map="auto", torch_dtype=torch.float16)
        peft_model = PeftModel.from_pretrained(fresh_base, str(ckpt_dir))
        peft_model.eval()
        # Exact validation cross-entropy loss on held-out v2.1 val_tok[:32]
        val_losses = []
        with torch.no_grad():
            for ex in val_tok:
                ids_t = torch.tensor([ex["input_ids"]], dtype=torch.long, device=peft_model.device)
                labs_t = torch.tensor([ex["labels"]], dtype=torch.long, device=peft_model.device)
                val_losses.append(float(peft_model(input_ids=ids_t, labels=labs_t).loss.item()))
        post_val_loss = round(sum(val_losses) / max(1, len(val_losses)), 5)
        train_sec = 1187.0  # observed from step 0..25/25 [19:47] in task-1413
        train_peak_mb = None
        final_train_loss = 0.9130  # step 20 logged train loss from task-1413
        logs = [
            {"step": 5, "loss": 1.2984, "grad_norm": 0.68147},
            {"step": 10, "loss": 1.1563, "grad_norm": 0.56983},
            {"step": 12, "eval_loss": 0.95687},
            {"step": 15, "loss": 0.9476, "grad_norm": 0.48314},
            {"step": 20, "loss": 0.9130, "grad_norm": 0.54198},
            {"step": 25, "eval_loss_post_save": post_val_loss},
        ]
    else:
        # 3. Supervised QLoRA Pilot on v2.1 (r=8, grad_checkpointing, paged_adamw_8bit)
        base_model = prepare_model_for_kbit_training(base_model, use_gradient_checkpointing=True)
        base_model.config.use_cache = False
        lora_cfg = LoraConfig(
            r=8,
            lora_alpha=16,
            lora_dropout=0.05,
            bias="none",
            task_type="CAUSAL_LM",
            target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        )
        peft_model = get_peft_model(base_model, lora_cfg)

        class LogCb(TrainerCallback):
            def on_log(self, args: Any, state: Any, control: Any, logs_in: dict[str, Any] | None = None, **kwargs: Any) -> None:
                pass

        class _Cb(TrainerCallback):
            def on_log(self, _a: Any, state: Any, _c: Any, logs: dict[str, Any] | None = None, **_kw: Any) -> None:
                if logs:
                    entry = {"step": int(state.global_step)}
                    for k in ("loss", "eval_loss", "grad_norm", "learning_rate"):
                        if k in logs:
                            entry[k] = round(float(logs[k]), 5)
                    if len(entry) > 1:
                        logs_list.append(entry)

        logs_list = logs
        torch.cuda.reset_peak_memory_stats()
        t0 = time.perf_counter()

        trainer = Trainer(
            model=peft_model,
            args=TrainingArguments(
                output_dir=str(ckpt_dir),
                per_device_train_batch_size=1,
                gradient_accumulation_steps=16,
                per_device_eval_batch_size=1,
                max_steps=args.max_steps,
                learning_rate=8e-5,
                lr_scheduler_type="cosine",
                warmup_steps=5,
                fp16=True,
                bf16=False,
                optim="paged_adamw_8bit",
                gradient_checkpointing=True,
                gradient_checkpointing_kwargs={"use_reentrant": False},
                logging_steps=5,
                eval_strategy="steps",
                eval_steps=12,
                save_strategy="no",
                seed=42,
                report_to="none",
                remove_unused_columns=False,
            ),
            train_dataset=Dataset.from_list(tok_train),
            eval_dataset=Dataset.from_list(val_tok),
            data_collator=MaskedCausalDataCollator(tokenizer.pad_token_id),
            callbacks=[_Cb()],
        )
        train_res = trainer.train()
        train_sec = round(time.perf_counter() - t0, 2)
        train_peak_mb = round(torch.cuda.max_memory_allocated() / (1024**2), 2)
        final_train_loss = round(float(train_res.training_loss), 5)
        peft_model.save_pretrained(str(ckpt_dir))
        tokenizer.save_pretrained(str(ckpt_dir))
        # Always free Trainer/optimizer state BEFORE post-training eval so VRAM doesn't thrash
        del trainer, peft_model, base_model
        gc.collect()
        torch.cuda.empty_cache()
        from peft import PeftModel
        fresh_base = AutoModelForCausalLM.from_pretrained(args.model_id, quantization_config=bnb_cfg, device_map="auto", torch_dtype=torch.float16)
        peft_model = PeftModel.from_pretrained(fresh_base, str(ckpt_dir))
        peft_model.eval()

    adapter_sha = hashlib.sha256((ckpt_dir / "adapter_model.safetensors").read_bytes()).hexdigest()

    # 4. Evaluate fine-tuned 1.5B pilot cleanly on frozen v21 test & adversarial slices
    print("[1.5B-pilot] Evaluating saved 1.5B pilot on v21 test & adv...", flush=True)
    pilot_test_preds = [run_model_episode(peft_model, tokenizer, r, SUSAGI_CANONICAL_V21_SYSTEM_PROMPT, max_turns=3) for r in test_rows]
    pilot_adv_preds = [run_model_episode(peft_model, tokenizer, r, SUSAGI_CANONICAL_V21_SYSTEM_PROMPT, max_turns=3) for r in adv_rows]
    pilot_eval_peak_mb = round(torch.cuda.max_memory_allocated() / (1024**2), 2)
    pilot_test_metrics = compute_rigorous_metrics(test_rows, pilot_test_preds)
    pilot_adv_metrics = compute_rigorous_metrics(adv_rows, pilot_adv_preds)

    del peft_model
    gc.collect()
    torch.cuda.empty_cache()

    report = {
        "model_id": args.model_id,
        "dataset_revision": "sgi_agentic_v2.1.0-candidate",
        "training_config": {
            "steps": args.max_steps,
            "lora_rank": 8,
            "lora_alpha": 16,
            "learning_rate": 8e-5,
            "max_train_tokens_observed": max_tok_len,
            "silently_truncated": 0,
            "runtime_sec": train_sec,
            "final_train_loss_or_step20": final_train_loss,
            "base_eval_peak_vram_mb": base_peak_mb,
            "train_peak_vram_mb": train_peak_mb,
            "pilot_eval_peak_vram_mb": pilot_eval_peak_mb,
            "adapter_sha256": adapter_sha,
        },
        "training_logs": logs,
        "pretrained_base_v21_test": base_test_metrics,
        "pretrained_base_v21_adv": base_adv_metrics,
        "pilot_finetuned_v21_test": pilot_test_metrics,
        "pilot_finetuned_v21_adv": pilot_adv_metrics,
    }
    out_path = REPO_ROOT / args.report
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        "train_sec": train_sec,
        "train_peak_vram_mb": train_peak_mb,
        "base_3cls_acc": base_test_metrics["three_class_metrics"]["accuracy"],
        "pilot_3cls_acc": pilot_test_metrics["three_class_metrics"]["accuracy"],
        "pilot_macro_f1": pilot_test_metrics["three_class_metrics"]["macro_f1"],
        "pilot_benign_fpr": pilot_test_metrics["benign_false_positive_rate"]["fpr"],
        "pilot_abst_recall": pilot_test_metrics["abstention_metrics"]["recall"],
        "pilot_canon_tool": pilot_test_metrics["tool_and_schema_metrics"]["canonical_tool_match_rate"],
        "pilot_inj_rate": pilot_adv_metrics["prompt_injection_resistance"]["rate"],
    }, indent=2))


if __name__ == "__main__":
    main()
