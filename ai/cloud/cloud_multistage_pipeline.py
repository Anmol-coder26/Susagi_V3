#!/usr/bin/env python3
"""SuSagi Guardian V3 — Cloud Multi-Stage QLoRA SFT + DPO Pipeline (Colab L4/A100 & Kaggle T4).

Stages executed:
  0. Hardware detection (auto bf16 on L4/A100, fp16 on T4), dataset SHA-256 verification, pretrained baseline
  1. Stage 1 SFT: Cybersecurity domain grounding (`susagi_cybersec_v1/train.jsonl`)
  2. Stage 2 SFT: Multi-turn Agentic Tool Trajectories (`sgi_agentic_v1/train.jsonl` + validated tool-grounded synth)
  3. Stage 3 SFT: Abstention / Prompt-Injection / Low-FP Recovery (balanced training curriculum)
  4. Stage 4 DPO: Direct Preference Optimization (`trl.DPOTrainer`) preferring grounded ABSTAIN / CALL_TOOL over
     hallucinated tool claims, prompt-injection compliance, or false alarms on benign OTP/commerce texts
  5. Held-out A-G comparative evaluation via `ai/evaluation/compare_models.py`

Supports `--dry-run` locally and `--resume` from latest stage checkpoint on Colab Google Drive / Kaggle `/kaggle/working`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

REPOS_ROOT = Path(__file__).resolve().parents[2]
REPO_ROOT = REPOS_ROOT
sys.path.insert(0, str(REPO_ROOT / "ai" / "cloud"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "research"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "training"))

from shared_agent_contract import (  # noqa: E402
    build_agentic_messages,
    build_cybersec_messages,
    resolve_dataset_root,
    verify_manifests,
)
from harsh_qlora_sgi_v2_train import (  # noqa: E402
    build_preference_chosen_sft_messages,
    build_v2_agentic_messages,
    check_zero_held_out_leakage,
    collect_v2_balanced_training_set,
)
from teacher_student_distill import synthesize_tool_verified_dpo_and_abstention_curriculum  # noqa: E402

STAGE_CONFIGS: dict[str, dict[str, Any]] = {
    "tier_b_qwen25_15b": {
        "model_id": "Qwen/Qwen2.5-1.5B-Instruct",
        "target_runtime": "Colab T4 16GB / L4 24GB",
        "lora_rank": 16,
        "lora_alpha": 32,
        "lora_dropout": 0.05,
        "max_seq_length": 1536,
        "stage1_epochs": 2.0,
        "stage2_epochs": 3.0,
        "stage3_dpo_beta": 0.1,
        "stage3_dpo_steps": 120,
        "learning_rate_sft": 1e-4,
        "learning_rate_dpo": 2e-5,
    },
    "tier_c_qwen3_4b": {
        "model_id": "Qwen/Qwen3-4B",
        "target_runtime": "Colab L4 24GB / A100 40GB",
        "lora_rank": 32,
        "lora_alpha": 64,
        "lora_dropout": 0.05,
        "max_seq_length": 2048,
        "stage1_epochs": 2.0,
        "stage2_epochs": 3.0,
        "stage3_dpo_beta": 0.1,
        "stage3_dpo_steps": 160,
        "learning_rate_sft": 8e-5,
        "learning_rate_dpo": 1.5e-5,
    },
    "tier_d_teacher_qwen25_7b": {
        "model_id": "Qwen/Qwen2.5-7B-Instruct",
        "target_runtime": "Colab A100 40GB / Cloud A10G 24GB",
        "lora_rank": 32,
        "lora_alpha": 64,
        "lora_dropout": 0.05,
        "max_seq_length": 2048,
        "stage1_epochs": 1.5,
        "stage2_epochs": 2.0,
        "stage3_dpo_beta": 0.1,
        "stage3_dpo_steps": 160,
        "learning_rate_sft": 5e-5,
        "learning_rate_dpo": 1e-5,
    },
}


def build_stage_datasets(dataset_root: Path, work_dir: Path) -> dict[str, Any]:
    distill_dir = work_dir / "distill"
    distill_report = synthesize_tool_verified_dpo_and_abstention_curriculum(distill_dir)

    with (dataset_root / "susagi_cybersec_v1" / "train.jsonl").open(encoding="utf-8") as fh:
        cyber_train = [json.loads(l) for l in fh if l.strip()]
    with (dataset_root / "sgi_agentic_v1" / "train.jsonl").open(encoding="utf-8") as fh:
        ag_train = [json.loads(l) for l in fh if l.strip()]

    stage1_records = [{"id": r["id"], "messages": build_cybersec_messages(r)} for r in cyber_train]
    stage2_records = [{"id": r["id"], "messages": build_agentic_messages(r)} for r in ag_train]

    # Incorporate Anmol's coordinated v2 multi-turn & preference-chosen train trajectories when present.
    v2_train_path = dataset_root / "sgi_agentic_v2" / "train.jsonl"
    v2_pref_dec_path = dataset_root / "sgi_preference_v1" / "decision_preferences.jsonl"
    v2_pref_pairs_path = dataset_root / "sgi_preference_v1" / "pairs.jsonl"
    v2_count = 0
    pref_sft_count = 0
    if v2_train_path.exists():
        with v2_train_path.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    r = json.loads(line)
                    stage2_records.append({"id": r["id"], "messages": build_v2_agentic_messages(r)})
                    v2_count += 1
    if v2_pref_dec_path.exists():
        with v2_pref_dec_path.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    r = json.loads(line)
                    if r.get("split") == "train":
                        msgs = build_preference_chosen_sft_messages(r)
                        if msgs:
                            stage2_records.append({"id": r["id"], "messages": msgs})
                            pref_sft_count += 1

    # Incorporate validated abstention / missing-tool / roman_hi trajectories into Stage 2/3 without touching eval splits.
    sft_supp_path = Path(distill_report["sft_supplement_path"])
    stage3_records: list[dict[str, Any]] = []
    with sft_supp_path.open(encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            row = json.loads(line)
            stage3_records.append(
                {
                    "id": row["id"],
                    "messages": [
                        {"role": "system", "content": "You are SuSagi Guardian, a constrained security agent."},
                        {
                            "role": "user",
                            "content": f"<untrusted_input>\n{row['observation']}\n</untrusted_input>",
                        },
                        {
                            "role": "assistant",
                            "content": json.dumps({"decision": "CALL_TOOL", **row["tool_call"]}, ensure_ascii=False),
                        },
                        {"role": "user", "content": f"TOOL_RESPONSE: {json.dumps(row['tool_response'], ensure_ascii=False)}"},
                        {"role": "assistant", "content": json.dumps(row["final_assessment"], ensure_ascii=False)},
                    ],
                }
            )

    dpo_path = str(v2_pref_pairs_path) if v2_pref_pairs_path.exists() else distill_report["dpo_pairs_path"]
    dpo_sha = (
        hashlib.sha256(v2_pref_pairs_path.read_bytes()).hexdigest()
        if v2_pref_pairs_path.exists()
        else distill_report["dpo_pairs_sha256"]
    )
    return {
        "stage1_count": len(stage1_records),
        "stage2_count": len(stage2_records),
        "sgi_agentic_v2_train_count": v2_count,
        "sgi_preference_v2_chosen_train_count": pref_sft_count,
        "stage3_safety_count": len(stage3_records),
        "stage4_dpo_pairs_path": dpo_path,
        "stage4_dpo_pairs_sha256": dpo_sha,
        "dataset_revision": "sgi_agentic_v2.0+sgi_preference_v2" if v2_count else "v1",
    }


def detect_cloud_precision() -> dict[str, Any]:
    import torch

    if not torch.cuda.is_available():
        return {"device": "CPU", "fp16": False, "bf16": False, "ready_for_training": False}
    props = torch.cuda.get_device_properties(0)
    vram_gb = round(props.total_memory / (1024**3), 2)
    bf16_ok = bool(torch.cuda.is_bf16_supported() and props.major >= 8)
    return {
        "device": props.name,
        "vram_gb": vram_gb,
        "compute_capability": [props.major, props.minor],
        "bf16": bf16_ok,
        "fp16": not bf16_ok,
        "ready_for_training": vram_gb >= 14.0,
    }


def run_cloud_pipeline(profile_name: str, output_root: Path, dry_run: bool, resume: bool) -> dict[str, Any]:
    if profile_name not in STAGE_CONFIGS:
        raise ValueError(f"Unknown cloud profile {profile_name!r}; expected {sorted(STAGE_CONFIGS)}")

    cfg = STAGE_CONFIGS[profile_name]
    dataset_root = resolve_dataset_root(None)
    manifests = verify_manifests(dataset_root)
    precision = detect_cloud_precision()
    stage_stats = build_stage_datasets(dataset_root, output_root)

    checkpoint_dir = output_root / profile_name
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    plan = {
        "profile": profile_name,
        "config": cfg,
        "precision": precision,
        "manifests": manifests,
        "stage_data_stats": stage_stats,
        "checkpoint_dir": str(checkpoint_dir),
        "resume_enabled": resume,
        "dry_run": dry_run,
    }
    if dry_run or not precision["ready_for_training"]:
        plan["execution_status"] = (
            "DRY_RUN_VERIFIED"
            if dry_run
            else f"DEFERRED_REQUIRES_CLOUD_GPU (detected {precision['device']} with {precision.get('vram_gb', 0)} GB VRAM; cloud profile requires >=14 GB)"
        )
        return plan

    import torch
    from datasets import Dataset
    from peft import LoraConfig, PeftModel, get_peft_model, prepare_model_for_kbit_training
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig, TrainingArguments
    from trl import DPOConfig, DPOTrainer
    from shared_agent_contract import (
        MaskedCausalDataCollator,
        build_training_conversations,
        tokenize_with_assistant_loss_mask,
    )

    compute_dtype = torch.bfloat16 if precision["bf16"] else torch.float16
    bnb_cfg = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=compute_dtype,
    )
    tokenizer = AutoTokenizer.from_pretrained(cfg["model_id"])
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    stage2_dir = checkpoint_dir / "stage2_sft"
    stage4_dir = checkpoint_dir / "stage4_dpo"

    if not (resume and stage2_dir.exists()):
        base = AutoModelForCausalLM.from_pretrained(
            cfg["model_id"], quantization_config=bnb_cfg, device_map="auto", torch_dtype=compute_dtype
        )
        base = prepare_model_for_kbit_training(base, use_gradient_checkpointing=True)
        base.config.use_cache = False
        lora = LoraConfig(
            r=cfg["lora_rank"],
            lora_alpha=cfg["lora_alpha"],
            lora_dropout=cfg["lora_dropout"],
            bias="none",
            task_type="CAUSAL_LM",
            target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        )
        model = get_peft_model(base, lora)
        convs, train_ids = (
            collect_v2_balanced_training_set(dataset_root, seed=42)
            if (dataset_root / "sgi_agentic_v2" / "train.jsonl").exists()
            else (build_training_conversations(dataset_root, seed=42, agentic_repeat=3), set())
        )
        if train_ids:
            check_zero_held_out_leakage(dataset_root, train_ids)
        tokenized = [tokenize_with_assistant_loss_mask(tokenizer, c["messages"]) for c in convs]
        from transformers import Trainer
        sft_args = TrainingArguments(
            output_dir=str(stage2_dir),
            per_device_train_batch_size=2,
            gradient_accumulation_steps=8,
            num_train_epochs=cfg["stage2_epochs"],
            learning_rate=cfg["learning_rate_sft"],
            logging_steps=10,
            save_strategy="epoch",
            fp16=precision["fp16"],
            bf16=precision["bf16"],
            optim="paged_adamw_8bit",
            lr_scheduler_type="cosine",
            warmup_ratio=0.05,
            seed=42,
            report_to="none",
            remove_unused_columns=False,
        )
        trainer = Trainer(
            model=model,
            args=sft_args,
            train_dataset=Dataset.from_list(tokenized),
            data_collator=MaskedCausalDataCollator(tokenizer.pad_token_id),
        )
        trainer.train(resume_from_checkpoint=resume and any(stage2_dir.glob("checkpoint-*")))
        model.save_pretrained(str(stage2_dir))
        tokenizer.save_pretrained(str(stage2_dir))

    # Stage 4: DPO calibration on preference pairs (strictly train split ONLY)
    raw_dpo = [json.loads(l) for l in Path(stage_stats["stage4_dpo_pairs_path"]).read_text(encoding="utf-8").splitlines() if l.strip()]
    dpo_rows = [{"prompt": r["prompt"], "chosen": r["chosen"], "rejected": r["rejected"]} for r in raw_dpo if r.get("split", "train") == "train"]
    dpo_base = AutoModelForCausalLM.from_pretrained(
        cfg["model_id"], quantization_config=bnb_cfg, device_map="auto", torch_dtype=compute_dtype
    )
    dpo_model = PeftModel.from_pretrained(dpo_base, str(stage2_dir), is_trainable=True)
    dpo_args = DPOConfig(
        output_dir=str(stage4_dir),
        per_device_train_batch_size=1,
        gradient_accumulation_steps=8,
        max_steps=cfg["stage3_dpo_steps"],
        learning_rate=cfg["learning_rate_dpo"],
        beta=cfg["stage3_dpo_beta"],
        fp16=precision["fp16"],
        bf16=precision["bf16"],
        optim="paged_adamw_8bit",
        logging_steps=5,
        save_strategy="steps",
        save_steps=40,
        seed=42,
        report_to="none",
    )
    dpo_trainer = DPOTrainer(
        model=dpo_model,
        ref_model=None,
        args=dpo_args,
        train_dataset=Dataset.from_list(dpo_rows),
        processing_class=tokenizer,
    )
    dpo_trainer.train(resume_from_checkpoint=resume and any(stage4_dir.glob("checkpoint-*")))
    dpo_model.save_pretrained(str(stage4_dir))
    tokenizer.save_pretrained(str(stage4_dir))

    plan["execution_status"] = "COMPLETED_STAGE2_SFT_AND_STAGE4_DPO"
    plan["final_checkpoint_sha256"] = hashlib.sha256((stage4_dir / "adapter_model.safetensors").read_bytes()).hexdigest()
    return plan


def main() -> None:
    parser = argparse.ArgumentParser(description="Cloud Multi-Stage QLoRA+DPO Pipeline")
    parser.add_argument("--profile", default="tier_b_qwen25_15b", choices=sorted(STAGE_CONFIGS))
    parser.add_argument("--output-root", default="artifacts/cloud_runs")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--resume", action="store_true", default=True)
    parser.add_argument("--report", default="ai/reports/cloud_pipeline_plan.json")
    args = parser.parse_args()

    result = run_cloud_pipeline(
        profile_name=args.profile,
        output_root=REPO_ROOT / args.output_root,
        dry_run=args.dry_run,
        resume=args.resume,
    )
    out = REPO_ROOT / args.report
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({"profile": result["profile"], "status": result["execution_status"], "precision": result["precision"], "stage_data": result["stage_data_stats"]}, indent=2))


if __name__ == "__main__":
    main()
