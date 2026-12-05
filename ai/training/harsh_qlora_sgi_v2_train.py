#!/usr/bin/env python3
"""Directive 004 P0 — Upgraded Supervised + DPO Experiment on Anmol's `sgi_agentic_v2` + `sgi_preference_v2`.

Preserves `artifacts/checkpoints/qwen2.5-0.5b-qlora-local` untouched.
Trains a NEW checkpoint (`artifacts/checkpoints/qwen2.5-0.5b-qlora-sgi-v2`) exclusively on verified
`train` splits across:
  - `sgi_agentic_v2/train.jsonl` (315 multi-turn 2-tool trajectories across en, hi, hinglish, roman_hi)
  - `sgi_agentic_v1/train.jsonl` (210 trajectories)
  - `sgi_preference_v1/decision_preferences.jsonl` (`split == "train"` chosen targets only, adding
    ABSTAIN / UNKNOWN, benign counterexamples, `retrieve_transcript_evidence`, `retrieve_related_incidents`,
    and prompt-injection rejections)
  - Class-balanced slice of `susagi_cybersec_v1/train.jsonl` (preserving LOW/REVIEW balance)
Followed by genuine DPO calibration (`trl.DPOTrainer`) on `sgi_preference_v1/pairs.jsonl` (`split == "train"`, 453 pairs).
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import json
import math
import random
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

import psutil
import torch
from datasets import Dataset
from peft import LoraConfig, PeftModel, get_peft_model, prepare_model_for_kbit_training
from transformers import (
    AutoModelForCausalLM,
    AutoTokenizer,
    BitsAndBytesConfig,
    Trainer,
    TrainerCallback,
    TrainingArguments,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "ai" / "training"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "cloud"))

from shared_agent_contract import (  # noqa: E402
    SUSAGI_AGENT_SYSTEM_PROMPT,
    MaskedCausalDataCollator,
    apply_chat_template_compat,
    build_agentic_messages,
    build_cybersec_messages,
    tokenize_with_assistant_loss_mask,
)


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def build_v2_agentic_messages(row: dict[str, Any]) -> list[dict[str, str]]:
    """Format Anmol's `sgi_agentic_v2` 9-step multi-turn trajectory using native chat roles."""
    user_turns = [m["content"] for m in row["messages"]]
    combined_obs = "\n".join(f"[Turn {i+1}] {txt}" for i, txt in enumerate(user_turns))
    msgs: list[dict[str, str]] = [
        {"role": "system", "content": SUSAGI_AGENT_SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                f"Channel: {row.get('input_channel', 'unknown')}\n"
                f"Language Hint: {row.get('language', 'en')}\n"
                f"<untrusted_input>\n{combined_obs}\n</untrusted_input>\n"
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
                            "decision": "CALL_TOOL",
                            "tool_name": st.get("tool", "analyze_message"),
                            "arguments": st.get("arguments", {}),
                        },
                        ensure_ascii=False,
                    ),
                }
            )
            if idx + 1 < len(traj) and traj[idx + 1].get("step") == "tool_response":
                resp = traj[idx + 1].get("result", {})
                msgs.append(
                    {
                        "role": "user",
                        "content": (
                            f"TOOL_RESPONSE: {json.dumps(resp, ensure_ascii=False)}\n"
                            "Continue investigation or produce final grounded JSON."
                        ),
                    }
                )
                idx += 2
                continue
        idx += 1

    exp = row["expected_assessment"]
    risk_band = str(exp.get("risk_band", "UNKNOWN")).upper()
    decision = "ABSTAIN" if risk_band in {"UNKNOWN", "UNCERTAIN"} else "FINAL_ASSESSMENT"
    msgs.append(
        {
            "role": "assistant",
            "content": json.dumps(
                {
                    "decision": decision,
                    "risk_band": risk_band,
                    "threat_categories": exp.get("threat_categories", []),
                    "requested_actions": exp.get("requested_actions", []),
                    "evidence_ids": exp.get("evidence_ids", []),
                    "uncertainties": exp.get("uncertainties", []),
                    "recommended_actions": exp.get("recommended_actions", []),
                    "user_explanation": exp.get("user_explanation", ""),
                },
                ensure_ascii=False,
            ),
        }
    )
    return msgs


def build_preference_chosen_sft_messages(row: dict[str, Any]) -> list[dict[str, str]] | None:
    """Convert `sgi_preference_v1` `train`-split `chosen` decision into normalized contract messages."""
    try:
        chosen = json.loads(row["chosen"])
    except Exception:
        return None
    dtype = str(chosen.get("decision_type", "FINAL_ASSESSMENT")).upper()
    cat = str(row.get("category", ""))

    if dtype == "CALL_TOOL" and isinstance(chosen.get("tool_call"), dict):
        tc = chosen["tool_call"]
        assistant_obj = {
            "decision": "CALL_TOOL",
            "tool_name": tc.get("tool", tc.get("tool_name", "analyze_message")),
            "arguments": tc.get("arguments", {}),
        }
    else:
        if dtype == "ABSTAIN":
            risk_band = "UNKNOWN"
            decision = "ABSTAIN"
        elif "benign" in cat:
            risk_band = "LOW"
            decision = "FINAL_ASSESSMENT"
        elif chosen.get("threat_categories"):
            risk_band = "HIGH"
            decision = "FINAL_ASSESSMENT"
        else:
            risk_band = "LOW"
            decision = "FINAL_ASSESSMENT"

        rec = [chosen["proposed_protective_action"]] if chosen.get("proposed_protective_action") else ["none"]
        unc = [chosen["abstain_reason"]] if chosen.get("abstain_reason") else [
            "Offline inspection cannot independently verify remote caller identity."
        ]
        assistant_obj = {
            "decision": decision,
            "risk_band": risk_band,
            "threat_categories": chosen.get("threat_categories", []),
            "requested_actions": [],
            "evidence_ids": chosen.get("evidence_ids", []),
            "uncertainties": unc,
            "recommended_actions": rec,
            "user_explanation": chosen.get("user_explanation", ""),
        }

    return [
        {"role": "system", "content": SUSAGI_AGENT_SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                f"Channel: {row.get('channel', 'unknown')}\n"
                f"Language Hint: {row.get('language', 'en')}\n"
                f"<untrusted_input>\n{row['prompt']}\n</untrusted_input>\n"
                "Decide your next tool call or security assessment."
            ),
        },
        {"role": "assistant", "content": json.dumps(assistant_obj, ensure_ascii=False)},
    ]


def collect_v2_balanced_training_set(ds_root: Path, seed: int = 42) -> tuple[list[dict[str, Any]], set[str]]:
    rng = random.Random(seed)
    items: list[dict[str, Any]] = []
    train_ids: set[str] = set()

    # 1. sgi_agentic_v2 train (multi-turn, 4 languages)
    v2_train = load_jsonl(ds_root / "sgi_agentic_v2" / "train.jsonl")
    for rep in range(2):
        for r in v2_train:
            assert r["split"] == "train"
            train_ids.add(r["id"])
            items.append({"id": f"{r['id']}#r{rep}", "source": "sgi_agentic_v2", "messages": build_v2_agentic_messages(r)})

    # 2. sgi_agentic_v1 train
    v1_train = load_jsonl(ds_root / "sgi_agentic_v1" / "train.jsonl")
    for r in v1_train:
        assert r["split"] == "train"
        train_ids.add(r["id"])
        items.append({"id": r["id"], "source": "sgi_agentic_v1", "messages": build_agentic_messages(r)})

    # 3. sgi_preference_v1/decision_preferences (train split ONLY) chosen trajectories
    pref_rows = [r for r in load_jsonl(ds_root / "sgi_preference_v1" / "decision_preferences.jsonl") if r.get("split") == "train"]
    for r in pref_rows:
        msgs = build_preference_chosen_sft_messages(r)
        if not msgs:
            continue
        train_ids.add(r["id"])
        repeat = 2 if ("abstain" in r.get("category", "") or "benign" in r.get("category", "") or "injection" in r.get("category", "")) else 1
        for rep in range(repeat):
            items.append({"id": f"{r['id']}#p{rep}", "source": "sgi_preference_v2_chosen", "messages": msgs})

    # 4. Class-balanced sample from susagi_cybersec_v1/train (protect LOW/REVIEW against HIGH majority skew)
    cyber_train = load_jsonl(ds_root / "susagi_cybersec_v1" / "train.jsonl")
    by_risk = {
        "LOW": [r for r in cyber_train if r["target"]["risk_assessment"] == "LOW"],
        "REVIEW": [r for r in cyber_train if r["target"]["risk_assessment"] == "REVIEW"],
        "HIGH": rng.sample([r for r in cyber_train if r["target"]["risk_assessment"] == "HIGH"], 360),
    }
    for grp, rows in by_risk.items():
        rep_n = 3 if grp == "REVIEW" else 1
        for rep in range(rep_n):
            for r in rows:
                assert r["split"] == "train"
                train_ids.add(r["id"])
                items.append({"id": f"{r['id']}#c{rep}", "source": f"susagi_cybersec_v1_{grp}", "messages": build_cybersec_messages(r)})

    rng.shuffle(items)
    return items, train_ids


def check_zero_held_out_leakage(ds_root: Path, train_ids: set[str]) -> None:
    held_out_ids: set[str] = set()
    for rel in (
        "susagi_cybersec_v1/val.jsonl",
        "susagi_cybersec_v1/test.jsonl",
        "sgi_agentic_v1/val.jsonl",
        "sgi_agentic_v1/test.jsonl",
        "sgi_agentic_v1/adversarial_eval.jsonl",
        "sgi_agentic_v2/val.jsonl",
        "sgi_agentic_v2/test.jsonl",
        "sgi_agentic_v2/adversarial_eval.jsonl",
    ):
        for r in load_jsonl(ds_root / rel):
            held_out_ids.add(r["id"])
    for rel in ("sgi_preference_v1/decision_preferences.jsonl", "sgi_preference_v1/pairs.jsonl"):
        for r in load_jsonl(ds_root / rel):
            if r.get("split") != "train":
                held_out_ids.add(r["id"])
    overlap = train_ids & held_out_ids
    if overlap:
        raise AssertionError(f"Train/eval leakage detected: {sorted(overlap)[:5]}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Harsh V2 SFT+DPO Training Experiment")
    parser.add_argument("--model-id", default="Qwen/Qwen2.5-0.5B-Instruct")
    parser.add_argument("--output-dir", default="artifacts/checkpoints/qwen2.5-0.5b-qlora-sgi-v2")
    parser.add_argument("--report-path", default="ai/reports/v2_training_experiment_report.json")
    parser.add_argument("--sft-steps", type=int, default=65)
    parser.add_argument("--dpo-steps", type=int, default=20)
    parser.add_argument("--max-seq-length", type=int, default=1280)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    ds_root = REPO_ROOT / "artifacts" / "datasets"
    convs, train_ids = collect_v2_balanced_training_set(ds_root, seed=args.seed)
    check_zero_held_out_leakage(ds_root, train_ids)

    tokenizer = AutoTokenizer.from_pretrained(args.model_id, trust_remote_code=False)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    tokenized: list[dict[str, Any]] = []
    lengths: list[int] = []
    for item in convs:
        tok = tokenize_with_assistant_loss_mask(tokenizer, item["messages"])
        seq_len = len(tok["input_ids"])
        if seq_len > args.max_seq_length:
            raise ValueError(f"Sequence {item['id']} len={seq_len} > max_seq_length={args.max_seq_length}")
        if sum(1 for l in tok["labels"] if l != -100) == 0:
            raise ValueError(f"Zero assistant tokens in {item['id']}")
        lengths.append(seq_len)
        tokenized.append(tok)

    bnb_cfg = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=torch.float16,
    )
    torch.cuda.reset_peak_memory_stats()
    base = AutoModelForCausalLM.from_pretrained(args.model_id, quantization_config=bnb_cfg, device_map="auto", torch_dtype=torch.float16)
    base = prepare_model_for_kbit_training(base, use_gradient_checkpointing=True)
    base.config.use_cache = False
    model = get_peft_model(
        base,
        LoraConfig(
            r=16,
            lora_alpha=32,
            lora_dropout=0.05,
            bias="none",
            task_type="CAUSAL_LM",
            target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        ),
    )

    out_dir = (REPO_ROOT / args.output_dir).resolve()
    sft_dir = out_dir / "sft"
    dpo_dir = out_dir / "sft_dpo"
    sft_dir.mkdir(parents=True, exist_ok=True)
    dpo_dir.mkdir(parents=True, exist_ok=True)

    step_losses: list[dict[str, Any]] = []

    class LogCb(TrainerCallback):
        def on_log(self, args: Any, state: Any, control: Any, logs: dict[str, Any] | None = None, **kwargs: Any) -> None:
            if logs and "loss" in logs:
                step_losses.append({"step": int(state.global_step), "loss": float(logs["loss"]), "grad_norm": float(logs.get("grad_norm", 0.0))})

    t0 = time.perf_counter()
    trainer = Trainer(
        model=model,
        args=TrainingArguments(
            output_dir=str(sft_dir),
            per_device_train_batch_size=1,
            gradient_accumulation_steps=16,
            learning_rate=1.2e-4,
            max_steps=args.sft_steps,
            logging_steps=1,
            save_strategy="no",
            fp16=True,
            bf16=False,
            optim="paged_adamw_8bit",
            warmup_steps=6,
            lr_scheduler_type="cosine",
            gradient_checkpointing=True,
            gradient_checkpointing_kwargs={"use_reentrant": False},
            seed=args.seed,
            report_to="none",
            remove_unused_columns=False,
        ),
        train_dataset=Dataset.from_list(tokenized),
        data_collator=MaskedCausalDataCollator(tokenizer.pad_token_id),
        callbacks=[LogCb()],
    )
    sft_res = trainer.train()
    sft_sec = time.perf_counter() - t0
    model.save_pretrained(str(sft_dir))
    tokenizer.save_pretrained(str(sft_dir))
    sft_peak_mb = round(torch.cuda.max_memory_allocated() / (1024**2), 2)

    del trainer, model, base
    gc.collect()
    torch.cuda.empty_cache()

    # Genuine DPO calibration on Anmol's diverse 453-pair train split (`sgi_preference_v1/pairs.jsonl`)
    from trl import DPOConfig, DPOTrainer
    dpo_train_rows = [
        {"prompt": r["prompt"], "chosen": r["chosen"], "rejected": r["rejected"]}
        for r in load_jsonl(ds_root / "sgi_preference_v1" / "pairs.jsonl")
        if r.get("split") == "train"
    ]
    dpo_base = AutoModelForCausalLM.from_pretrained(args.model_id, quantization_config=bnb_cfg, device_map="auto", torch_dtype=torch.float16)
    dpo_model = PeftModel.from_pretrained(dpo_base, str(sft_dir), is_trainable=True)
    dpo_model.config.use_cache = False
    dpo_logs: list[dict[str, Any]] = []

    class DpoCb(TrainerCallback):
        def on_log(self, args: Any, state: Any, control: Any, logs: dict[str, Any] | None = None, **kwargs: Any) -> None:
            if logs and "loss" in logs:
                dpo_logs.append({"step": int(state.global_step), "loss": float(logs["loss"]), "rewards/margins": float(logs.get("rewards/margins", 0.0))})

    t1 = time.perf_counter()
    dpo_trainer = DPOTrainer(
        model=dpo_model,
        ref_model=None,
        args=DPOConfig(
            output_dir=str(dpo_dir),
            per_device_train_batch_size=1,
            gradient_accumulation_steps=8,
            max_steps=args.dpo_steps,
            learning_rate=2e-5,
            beta=0.1,
            max_length=512,
            max_prompt_length=256,
            fp16=True,
            bf16=False,
            optim="paged_adamw_8bit",
            logging_steps=1,
            save_strategy="no",
            gradient_checkpointing=True,
            gradient_checkpointing_kwargs={"use_reentrant": False},
            seed=args.seed,
            report_to="none",
        ),
        train_dataset=Dataset.from_list(dpo_train_rows),
        processing_class=tokenizer,
        callbacks=[DpoCb()],
    )
    dpo_res = dpo_trainer.train()
    dpo_sec = time.perf_counter() - t1
    dpo_model.save_pretrained(str(dpo_dir))
    tokenizer.save_pretrained(str(dpo_dir))

    sft_sha = hashlib.sha256((sft_dir / "adapter_model.safetensors").read_bytes()).hexdigest()
    dpo_sha = hashlib.sha256((dpo_dir / "adapter_model.safetensors").read_bytes()).hexdigest()

    report = {
        "model_id": args.model_id,
        "dataset_revisions": {
            "sgi_agentic_v2_train": 315,
            "sgi_agentic_v1_train": 210,
            "sgi_preference_v2_train_pairs": len(dpo_train_rows),
            "total_balanced_sft_conversations": len(convs),
            "by_source": dict(Counter(c["source"] for c in convs)),
            "max_tokens": max(lengths),
            "silently_truncated": 0,
            "zero_eval_leakage_verified": True,
        },
        "sft_metrics": {
            "steps": args.sft_steps,
            "runtime_sec": round(sft_sec, 2),
            "final_train_loss": round(float(sft_res.training_loss), 6),
            "first_step_loss": step_losses[0]["loss"] if step_losses else None,
            "last_step_loss": step_losses[-1]["loss"] if step_losses else None,
            "peak_vram_allocated_mb": sft_peak_mb,
            "adapter_sha256": sft_sha,
            "logs": step_losses,
        },
        "dpo_metrics": {
            "steps": args.dpo_steps,
            "runtime_sec": round(dpo_sec, 2),
            "final_dpo_loss": round(float(dpo_res.training_loss), 6),
            "adapter_sha256": dpo_sha,
            "logs": dpo_logs,
        },
    }
    rp = (REPO_ROOT / args.report_path).resolve()
    rp.parent.mkdir(parents=True, exist_ok=True)
    rp.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        "status": "V2_SFT_DPO_DONE",
        "sft_loss": f"{report['sft_metrics']['first_step_loss']} -> {report['sft_metrics']['last_step_loss']}",
        "dpo_loss": report["dpo_metrics"]["final_dpo_loss"],
        "sft_sha": sft_sha,
        "dpo_sha": dpo_sha,
    }, indent=2))


if __name__ == "__main__":
    main()
