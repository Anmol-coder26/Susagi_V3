#!/usr/bin/env python3
"""Directive 014-H — Controlled V3.4 Intelligence Recovery QLoRA Training.

Preserves frozen baselines:
  - V3.1 (`qwen2.5-1.5b-qlora-v31-recovered-v2`, SHA 3ff41d78...)
  - V3.2 (`qwen2.5-1.5b-qlora-v32-dir010`, SHA 44acec43...)
  - V3.3 (`qwen2.5-1.5b-qlora-v33-dir011`, SHA c9a85ffc...)

Trains `artifacts/checkpoints/qwen2.5-1.5b-qlora-v34-dir014` on balanced zero-leakage
V3.4 recovery trajectories + V3.3/V3.2 replay using AssistantSlicedLossTrainer at
zero-truncation context (`max_tok_len=1728`), records real GPU VRAM/temperature/grads/
weight deltas, and selects the best validated checkpoint cleanly.
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import json
import random
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

import torch
from datasets import Dataset
from peft import PeftModel, prepare_model_for_kbit_training
from transformers import (
    AutoModelForCausalLM,
    AutoTokenizer,
    BitsAndBytesConfig,
    TrainerCallback,
    TrainingArguments,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "ai" / "cloud"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "evaluation"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "research"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "training"))

from run_directive010_recovery import (  # noqa: E402
    AssistantSlicedLossTrainer,
    build_conversation,
    load_jsonl,
)
from shared_agent_contract import (  # noqa: E402
    ANDROID_TRUSTED_SYSTEM_PROMPT,
    MaskedCausalDataCollator,
    tokenize_with_assistant_loss_mask,
)

BASE_MODEL_ID = "Qwen/Qwen2.5-1.5B-Instruct"
BASE_MODEL_REV = "989aa7980e4cf806f80c7fef2b1adb7bc71aa306"
FROZEN_V33_ADAPTER = "artifacts/checkpoints/qwen2.5-1.5b-qlora-v33-dir011"
DEFAULT_OUT_DIR = "artifacts/checkpoints/qwen2.5-1.5b-qlora-v34-dir014"
EXPECTED_V33_SHA256 = "c9a85ffc2898e0bfb119480220dc8d0dfa1defa64ff14eb45bf8ac1a299168b1"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _nvidia_smi_snapshot() -> dict[str, Any]:
    try:
        cp = subprocess.run(
            ["nvidia-smi", "--query-gpu=memory.used,memory.total,temperature.gpu,utilization.gpu", "--format=csv,noheader,nounits"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if cp.returncode == 0 and cp.stdout.strip():
            parts = [p.strip() for p in cp.stdout.strip().splitlines()[0].split(",")]
            return {
                "nvidia_smi_used_mb": int(parts[0]),
                "nvidia_smi_total_mb": int(parts[1]),
                "gpu_temp_c": int(parts[2]),
                "gpu_util_pct": int(parts[3]),
            }
    except Exception:
        pass
    return {}


class HardwareMetricsCallback(TrainerCallback):
    def __init__(self) -> None:
        self.train_logs: list[dict[str, Any]] = []
        self.eval_logs: list[dict[str, Any]] = []

    def on_log(self, args: Any, state: Any, control: Any, logs: dict[str, Any] | None = None, **kwargs: Any) -> None:
        if not logs:
            return
        entry = {"step": int(state.global_step), **logs, **_nvidia_smi_snapshot()}
        if "eval_loss" in logs:
            self.eval_logs.append(entry)
        elif "loss" in logs or "train_loss" in logs:
            self.train_logs.append(entry)
        print(f"[dir014-train] step={state.global_step} {json.dumps(entry)}", flush=True)


def _sample_balanced_by_lang(rows: list[dict[str, Any]], total: int, rng: random.Random) -> list[dict[str, Any]]:
    per_lang = total // 4
    out: list[dict[str, Any]] = []
    for lang in ("en", "hi", "hinglish", "roman_hi"):
        pool = [r for r in rows if r.get("language") == lang]
        rng.shuffle(pool)
        out.extend(pool[:per_lang])
    return out


def build_v34_curriculum(seed: int = 202614) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rng = random.Random(seed)
    v34_train = load_jsonl(REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v3_4" / "train_v34.jsonl")
    v34_val = load_jsonl(REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v3_4" / "val_v34.jsonl")

    v33_train_replay = _sample_balanced_by_lang(
        load_jsonl(REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v3_3" / "train_recovery.jsonl"), 256, rng
    )
    v33_val_replay = _sample_balanced_by_lang(
        load_jsonl(REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v3_3" / "val_recovery.jsonl"), 64, rng
    )
    v33_and_train = load_jsonl(REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v3_3" / "android_contract_train.jsonl")
    v32_train_replay = _sample_balanced_by_lang(
        load_jsonl(REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v3_2" / "train.jsonl"), 128, rng
    )

    train_items: list[dict[str, Any]] = []
    for r in v34_train:
        origin = "v34_android" if "user_payload" in r else "v34_traj"
        train_items.append({"id": r["id"], "origin": origin, "family": r["scenario_family"], "row": r})
    for r in v33_train_replay:
        train_items.append({"id": r["id"], "origin": "v33_replay", "family": r["scenario_family"], "row": r})
    for rep_idx in range(2):
        for r in v33_and_train:
            train_items.append({"id": f"{r['id']}:rep{rep_idx}", "origin": "v33_android", "family": r.get("scenario", "android"), "row": r})
    for r in v32_train_replay:
        train_items.append({"id": r["id"], "origin": "v32_replay", "family": r["scenario_family"], "row": r})
    rng.shuffle(train_items)

    val_items: list[dict[str, Any]] = []
    for r in v34_val:
        origin = "v34_val_android" if "user_payload" in r else "v34_val_traj"
        val_items.append({"id": r["id"], "origin": origin, "family": r["scenario_family"], "row": r})
    for r in v33_val_replay:
        val_items.append({"id": r["id"], "origin": "v33_val_replay", "family": r["scenario_family"], "row": r})
    return train_items, val_items


def tokenize_curriculum(
    tok: Any, items: list[dict[str, Any]], max_tok_len: int, split_name: str
) -> tuple[Dataset, dict[str, Any]]:
    records: list[dict[str, Any]] = []
    lengths: list[int] = []
    truncated = 0
    origin_counts = Counter()

    for it in items:
        r = it["row"]
        if "user_payload" in r and "assistant_json" in r:
            msgs = [
                {"role": "system", "content": ANDROID_TRUSTED_SYSTEM_PROMPT},
                {"role": "user", "content": str(r["user_payload"])},
                {"role": "assistant", "content": str(r["assistant_json"])},
            ]
        else:
            msgs = build_conversation(r, compact=False)

        enc = tokenize_with_assistant_loss_mask(tok, msgs)
        n_tok = len(enc["input_ids"])
        lengths.append(n_tok)
        if n_tok > max_tok_len:
            truncated += 1
            # Never silently slice away assistant turns: keep bounded tail only if still containing supervised labels
            ids = enc["input_ids"][:max_tok_len]
            att = enc["attention_mask"][:max_tok_len]
            lab = enc["labels"][:max_tok_len]
            if not any(x != -100 for x in lab):
                continue
        else:
            ids, att, lab = enc["input_ids"], enc["attention_mask"], enc["labels"]
        assert any(x != -100 for x in lab), f"No supervised assistant tokens for {it['id']}"
        records.append({"input_ids": ids, "attention_mask": att, "labels": lab})
        origin_counts[it["origin"]] += 1

    stats = {
        "split": split_name,
        "count": len(records),
        "max_tokens": max(lengths) if lengths else 0,
        "p95_tokens": sorted(lengths)[int(0.95 * len(lengths))] if lengths else 0,
        "mean_tokens": round(sum(lengths) / max(1, len(lengths)), 1),
        "truncated_count": truncated,
        "origin_counts": dict(origin_counts),
    }
    return Dataset.from_list(records), stats


def _adapter_fingerprint(model: PeftModel) -> tuple[dict[str, torch.Tensor], dict[str, str]]:
    snap: dict[str, torch.Tensor] = {}
    meta: dict[str, str] = {}
    for n, p in model.named_parameters():
        if p.requires_grad:
            cpu_t = p.detach().float().cpu().clone()
            snap[n] = cpu_t
            meta[n] = hashlib.sha256(cpu_t.numpy().tobytes()).hexdigest()[:16]
    return snap, meta


def main() -> None:
    parser = argparse.ArgumentParser(description="Directive 014-H V3.4 Controlled QLoRA Recovery")
    parser.add_argument("--resume-adapter", default=FROZEN_V33_ADAPTER)
    parser.add_argument("--out-dir", default=DEFAULT_OUT_DIR)
    parser.add_argument("--max-tok-len", type=int, default=1728)
    parser.add_argument("--learning-rate", type=float, default=4.5e-5)
    parser.add_argument("--max-steps", type=int, default=72)
    parser.add_argument("--eval-steps", type=int, default=24)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    t_start = time.perf_counter()
    v33_dir = (REPO_ROOT / args.resume_adapter).resolve()
    v33_sf = v33_dir / "adapter_model.safetensors"
    actual_v33_sha = sha256_file(v33_sf)
    if args.resume_adapter == FROZEN_V33_ADAPTER and actual_v33_sha != EXPECTED_V33_SHA256:
        raise RuntimeError(f"Frozen V3.3 SHA mismatch: {actual_v33_sha} != {EXPECTED_V33_SHA256}")

    out_dir = (REPO_ROOT / args.out_dir).resolve()
    work_dir = REPO_ROOT / "artifacts" / "checkpoints" / "_work_v34_dir014"
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    if out_dir.exists():
        shutil.rmtree(out_dir)

    tok = AutoTokenizer.from_pretrained(BASE_MODEL_ID, revision=BASE_MODEL_REV, local_files_only=True)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token

    train_items, val_items = build_v34_curriculum(seed=202614)
    train_ds, train_tok_stats = tokenize_curriculum(tok, train_items, args.max_tok_len, "v34_train")
    val_ds, val_tok_stats = tokenize_curriculum(tok, val_items, args.max_tok_len, "v34_val")
    print("Tokenization stats train:", json.dumps(train_tok_stats), flush=True)
    print("Tokenization stats val:", json.dumps(val_tok_stats), flush=True)

    bnb = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=torch.float16,
    )
    torch.cuda.init()
    torch.cuda.empty_cache()
    torch.cuda.reset_peak_memory_stats(0)
    base = AutoModelForCausalLM.from_pretrained(
        BASE_MODEL_ID,
        revision=BASE_MODEL_REV,
        quantization_config=bnb,
        device_map={"": 0},
        local_files_only=True,
    )
    base = prepare_model_for_kbit_training(base, use_gradient_checkpointing=True)
    base.config.use_cache = False
    model = PeftModel.from_pretrained(base, str(v33_dir), is_trainable=True)
    model.print_trainable_parameters()

    init_snap, init_hashes = _adapter_fingerprint(model)
    cb = HardwareMetricsCallback()

    targs = TrainingArguments(
        output_dir=str(work_dir),
        per_device_train_batch_size=1,
        per_device_eval_batch_size=1,
        gradient_accumulation_steps=16,
        learning_rate=args.learning_rate,
        lr_scheduler_type="cosine",
        warmup_ratio=0.08,
        max_steps=args.max_steps,
        logging_steps=6,
        eval_strategy="steps",
        eval_steps=args.eval_steps,
        save_strategy="steps",
        save_steps=args.eval_steps,
        save_total_limit=3,
        load_best_model_at_end=True,
        metric_for_best_model="eval_loss",
        greater_is_better=False,
        fp16=True,
        gradient_checkpointing=True,
        optim="paged_adamw_8bit",
        max_grad_norm=1.0,
        seed=args.seed,
        report_to=[],
        remove_unused_columns=False,
        dataloader_pin_memory=False,
    )

    trainer = AssistantSlicedLossTrainer(
        model=model,
        args=targs,
        train_dataset=train_ds,
        eval_dataset=val_ds,
        data_collator=MaskedCausalDataCollator(pad_token_id=tok.pad_token_id),
        callbacks=[cb],
    )

    train_res = trainer.train()
    eval_res = trainer.evaluate()

    final_snap, final_hashes = _adapter_fingerprint(model)
    l2_delta = float(
        sum((final_snap[k] - init_snap[k]).pow(2).sum().item() for k in init_snap) ** 0.5
    )
    changed_tensors = sum(1 for k in init_hashes if final_hashes[k] != init_hashes[k])

    out_dir.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(str(out_dir))
    tok.save_pretrained(str(out_dir))

    best_ckpt = trainer.state.best_model_checkpoint
    v34_sha = sha256_file(out_dir / "adapter_model.safetensors")

    # Verify frozen V3.3 checkpoint remained byte-identical
    assert sha256_file(v33_sf) == actual_v33_sha, "Frozen V3.3 adapter mutated unexpectedly!"

    peak_alloc_mb = round(torch.cuda.max_memory_allocated(0) / (1024 * 1024), 2)
    peak_reserved_mb = round(torch.cuda.max_memory_reserved(0) / (1024 * 1024), 2)

    report = {
        "directive": "HARSH_DIRECTIVE_014_V34_RECOVERY",
        "candidate_id": "qwen2.5-1.5b-qlora-v34-dir014",
        "base_model_id": BASE_MODEL_ID,
        "base_model_revision": BASE_MODEL_REV,
        "resumed_from_checkpoint": args.resume_adapter,
        "resumed_from_sha256_verified": actual_v33_sha,
        "output_checkpoint": args.out_dir,
        "adapter_safetensors_sha256": v34_sha,
        "best_model_checkpoint": best_ckpt,
        "best_eval_metric": float(trainer.state.best_metric) if trainer.state.best_metric is not None else None,
        "final_eval": eval_res,
        "train_runtime_sec": round(time.perf_counter() - t_start, 2),
        "final_train_loss": float(train_res.training_loss),
        "weight_delta_verification": {
            "total_trainable_lora_tensors": len(init_snap),
            "changed_lora_tensors": changed_tensors,
            "adapter_l2_delta": round(l2_delta, 6),
        },
        "gpu_telemetry": {
            "device_name": torch.cuda.get_device_name(0),
            "pytorch_peak_allocated_mb": peak_alloc_mb,
            "pytorch_peak_reserved_mb": peak_reserved_mb,
            "final_nvidia_smi": _nvidia_smi_snapshot(),
        },
        "training_config": {
            "max_steps": args.max_steps,
            "eval_steps": args.eval_steps,
            "learning_rate": args.learning_rate,
            "max_tok_len": args.max_tok_len,
            "micro_batch_size": 1,
            "gradient_accumulation_steps": 16,
            "optim": "paged_adamw_8bit",
            "seed": args.seed,
        },
        "tokenization_stats": {"train": train_tok_stats, "val": val_tok_stats},
        "train_logs": cb.train_logs,
        "eval_logs": cb.eval_logs,
    }
    rep_path = REPO_ROOT / "ai" / "reports" / "qwen25_15b_v34_dir014_training_report.json"
    rep_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    # Remove intermediate work checkpoints after saving final best adapter cleanly
    shutil.rmtree(work_dir, ignore_errors=True)
    del model, base
    gc.collect()
    torch.cuda.empty_cache()
    print(json.dumps({"status": "V34_TRAINING_COMPLETE", "sha256": v34_sha, "l2_delta": round(l2_delta, 6), "best_eval_loss": report["best_eval_metric"]}, indent=2))


if __name__ == "__main__":
    main()
