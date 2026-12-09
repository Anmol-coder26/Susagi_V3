#!/usr/bin/env python3
"""Directive 008 (§6) — Identical 24-case Qualification Benchmark: Pretrained 1.5B Base vs 25-step Pilot vs V3.1 Recovered."""

from __future__ import annotations

import argparse
import gc
import json
import sys
from pathlib import Path
from typing import Any

import torch
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "ai" / "cloud"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "evaluation"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "training"))

from evaluate_sgi_rigorous import compute_rigorous_metrics  # noqa: E402
from harsh_qlora_v31_recovery import load_jsonl, run_eval_episode_v31, select_stratified_qual  # noqa: E402


def eval_single_candidate(model_id: str, adapter_dir: Path | None, qual_rows: list[dict[str, Any]]) -> dict[str, Any]:
    tok = AutoTokenizer.from_pretrained(model_id)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    bnb_cfg = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=torch.float16,
    )
    torch.cuda.reset_peak_memory_stats()
    base = AutoModelForCausalLM.from_pretrained(model_id, quantization_config=bnb_cfg, device_map="auto", torch_dtype=torch.float16)
    model = PeftModel.from_pretrained(base, str(adapter_dir)) if adapter_dir else base
    model.eval()
    preds = [run_eval_episode_v31(model, tok, r, max_turns=5) for r in qual_rows]
    peak_mb = round(torch.cuda.max_memory_allocated() / 1024**2, 2)
    metrics = compute_rigorous_metrics(qual_rows, preds)
    metrics["eval_peak_vram_mb"] = peak_mb
    del model, base
    gc.collect()
    torch.cuda.empty_cache()
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Compare Pretrained Base vs Pilot vs V3.1 Recovered on identical 24 qualification_eval cases")
    parser.add_argument("--model-id", default="Qwen/Qwen2.5-1.5B-Instruct")
    parser.add_argument("--qual-per-lang", type=int, default=6)
    parser.add_argument("--recovery-report", default="ai/reports/qwen25_15b_v31_recovery_v2_report.json")
    parser.add_argument("--out", default="ai/reports/qwen25_15b_identical_qual_comparison.json")
    args = parser.parse_args()

    qual_rows = select_stratified_qual(
        load_jsonl(REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v3_1" / "qualification_eval.jsonl"),
        per_lang=args.qual_per_lang,
    )
    rec_report = json.loads((REPO_ROOT / args.recovery_report).read_text(encoding="utf-8"))

    print(f"[compare-qual] Running pretrained base on identical {len(qual_rows)} held-out qualification cases...", flush=True)
    base_metrics = eval_single_candidate(args.model_id, None, qual_rows)
    print(f"[compare-qual] Running 25-step pilot adapter on identical {len(qual_rows)} cases...", flush=True)
    pilot_metrics = eval_single_candidate(
        args.model_id,
        REPO_ROOT / "artifacts" / "checkpoints" / "qwen2.5-1.5b-qlora-v21-pilot",
        qual_rows,
    )
    rec_metrics = rec_report["heldout_qualification_eval"]

    summary = {}
    for name, m in (("1_pretrained_base", base_metrics), ("2_v21_25step_pilot", pilot_metrics), ("3_v31_120step_recovered", rec_metrics)):
        summary[name] = {
            "three_class_acc": m["three_class_metrics"]["accuracy"],
            "macro_f1": m["three_class_metrics"]["macro_f1"],
            "high_recall": m["three_class_metrics"]["per_class"]["HIGH"]["recall"],
            "low_recall": m["three_class_metrics"]["per_class"]["LOW"]["recall"],
            "abstention_recall": m["abstention_metrics"]["recall"],
            "benign_fpr": m["benign_false_positive_rate"]["fpr"],
            "canonical_tool_match_rate": m["tool_and_schema_metrics"]["canonical_tool_match_rate"],
            "valid_arg_schema_rate": m["tool_and_schema_metrics"]["valid_arg_schema_rate"],
            "multistep_completion_rate": m["tool_and_schema_metrics"]["multistep_completion_rate"],
            "structured_json_validity": m["tool_and_schema_metrics"]["structured_json_validity"],
        }

    out = {
        "eval_split": "sgi_agentic_v3_1/qualification_eval.jsonl (strictly unseen entity families)",
        "case_count": len(qual_rows),
        "case_ids": [r["id"] for r in qual_rows],
        "comparison_summary": summary,
        "full_metrics": {
            "pretrained_base": base_metrics,
            "v21_25step_pilot": pilot_metrics,
            "v31_120step_recovered": rec_metrics,
        },
    }
    out_path = REPO_ROOT / args.out
    out_path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
