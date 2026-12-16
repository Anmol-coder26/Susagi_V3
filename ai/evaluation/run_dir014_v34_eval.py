#!/usr/bin/env python3
"""Directive 014-H — Head-to-Head Qualification of V3.4 vs Frozen V3.3 (and Base Qwen).

Evaluates identical suites with identical episode harness:
  1. `ai/dataset/sgi_agentic_v3_3/locked_eval_v33.jsonl` (256 cases, raw System C & System D/E)
  2. `ai/dataset/sgi_agentic_v3_3/android_contract_eval.jsonl` (32 Android AgentPromptConstructor cases)
  3. `ai/dataset/sgi_agentic_v3_4/eval_v34_fresh.jsonl` (112 brand-new disjoint fresh cases:
     comparing Base vs Frozen V3.3 vs V3.4 under identical raw System C!)
  4. `sgi_agentic_v3_2/locked_eval.jsonl` (224 frozen regression) & 16 Counterfactual Pairs.
"""

from __future__ import annotations

import argparse
import gc
import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

import torch

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "ai" / "cloud"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "evaluation"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "research"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "training"))

from evaluate_sgi_rigorous import wilson_ci  # noqa: E402
from harsh_qlora_v31_recovery import select_stratified_qual  # noqa: E402
from run_directive009_qualification import compute_ws2_metrics  # noqa: E402
from run_directive010_recovery import load_jsonl, run_counterfactual_pairs_custom  # noqa: E402
from run_directive011_qualification import (  # noqa: E402
    augment_with_dir011_arg_metrics,
    eval_android_contract_suite,
    load_nf4_model,
    run_cached_instrumented,
    run_system_a_safety_floor,
    run_system_b_deterministic_pipeline,
    sha256_file,
)

BASE_MODEL_ID = "Qwen/Qwen2.5-1.5B-Instruct"
BASE_MODEL_REV = "989aa7980e4cf806f80c7fef2b1adb7bc71aa306"
V33_ADAPTER_REL = "artifacts/checkpoints/qwen2.5-1.5b-qlora-v33-dir011"
V34_ADAPTER_REL = "artifacts/checkpoints/qwen2.5-1.5b-qlora-v34-dir014"


def _load_complete_cache(cache_path: Path, expected_count: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]] | None:
    if not cache_path.exists():
        return None
    traces: list[dict[str, Any]] = []
    rejs: list[dict[str, Any]] = []
    with cache_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec.get("kind") == "trace":
                traces.append(rec["data"])
            elif rec.get("kind") == "rej":
                rejs.append(rec["data"])
    if len(traces) >= expected_count:
        return traces[:expected_count], rejs
    return None


def _run_fresh_eval_split(
    cache_dir: Path,
    eval_rows: list[dict[str, Any]],
    *,
    label: str,
    adapter_rel: str | None,
    batch_size: int,
    max_new_tokens: int,
) -> dict[str, Any]:
    cache_path = cache_dir / f"fresh_{label}_sysC.jsonl"
    cached = _load_complete_cache(cache_path, len(eval_rows))
    sys_b = run_system_b_deterministic_pipeline(eval_rows)
    if cached is not None:
        traces, rejs = cached
        peak_mb = 0.0
    else:
        if adapter_rel is None:
            from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

            bnb = BitsAndBytesConfig(
                load_in_4bit=True,
                bnb_4bit_quant_type="nf4",
                bnb_4bit_use_double_quant=True,
                bnb_4bit_compute_dtype=torch.float16,
            )
            tok = AutoTokenizer.from_pretrained(BASE_MODEL_ID, revision=BASE_MODEL_REV, local_files_only=True)
            tok.padding_side = "left"
            if tok.pad_token is None:
                tok.pad_token = tok.eos_token
            model = AutoModelForCausalLM.from_pretrained(
                BASE_MODEL_ID,
                revision=BASE_MODEL_REV,
                quantization_config=bnb,
                device_map={"": 0},
                local_files_only=True,
            )
            model.eval()
        else:
            model, tok = load_nf4_model(adapter_rel)

        traces, rejs = run_cached_instrumented(
            cache_path,
            model,
            tok,
            eval_rows,
            batch_size=batch_size,
            max_new_tokens=max_new_tokens,
            arg_retry_mode=False,
            json_constrain=False,
            strict_grounded_urls=True,
            split_label=f"fresh_{label}",
        )
        peak_mb = round(torch.cuda.max_memory_allocated(0) / (1024 * 1024), 2)
        del model
        gc.collect()
        torch.cuda.empty_cache()

    metrics = augment_with_dir011_arg_metrics(
        compute_ws2_metrics(traces, peak_mb),
        eval_rows,
        traces,
        rejs,
        system_b_preds=sys_b["predictions_by_id"],
    )
    misses = [
        {"id": t["id"], "family": t["scenario_family"], "lang": t["language"], "gold": t["gold_risk"], "pred": t["predicted_risk"], "tools": t["executed_tools"]}
        for t in traces
        if t["predicted_risk"] != t["gold_risk"]
    ]
    return {
        "label": label,
        "metrics": metrics,
        "miss_count": len(misses),
        "miss_by_family": dict(Counter(m["family"] for m in misses)),
        "misses_sample": misses[:12],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Directive 014-H Comparative V3.4 Evaluation")
    parser.add_argument("--v34-adapter", default=V34_ADAPTER_REL)
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--max-new-tokens", type=int, default=280)
    parser.add_argument("--report", default="ai/reports/dir014_v34_qualification_report.json")
    args = parser.parse_args()

    cache_dir = REPO_ROOT / "ai" / "reports" / "dir014_eval_cache"
    cache_dir.mkdir(parents=True, exist_ok=True)

    v33_dir = REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v3_3"
    v34_dir = REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v3_4"
    v32_dir = REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v3_2"
    v31_dir = REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v3_1"

    le_v33 = load_jsonl(v33_dir / "locked_eval_v33.jsonl")
    and_eval = load_jsonl(v33_dir / "android_contract_eval.jsonl")
    fresh_rows = load_jsonl(v34_dir / "eval_v34_fresh.jsonl")
    # Run the trajectory subset (88 multi-turn rows) through run_cached_instrumented and android rows separately
    fresh_traj = [r for r in fresh_rows if "messages" in r and "tool_trajectory" in r]
    fresh_and = [r for r in fresh_rows if "user_payload" in r and "assistant_json" in r]
    le_224 = load_jsonl(v32_dir / "locked_eval.jsonl")
    qual_rows = select_stratified_qual(load_jsonl(v31_dir / "qualification_eval.jsonl"))

    # 1. Head-to-head baselines (cached) + Fast-fail Android Contract Check FIRST + V3.4 Full Evaluation
    fresh_base = _run_fresh_eval_split(
        cache_dir, fresh_traj, label="base_qwen", adapter_rel=None, batch_size=args.batch_size, max_new_tokens=args.max_new_tokens
    )
    fresh_v33 = _run_fresh_eval_split(
        cache_dir, fresh_traj, label="v33_dir011", adapter_rel=V33_ADAPTER_REL, batch_size=args.batch_size, max_new_tokens=args.max_new_tokens
    )

    m14, tok = load_nf4_model(args.v34_adapter)
    and_cache_p = cache_dir / "android_contract_cache.json"
    if and_cache_p.exists():
        and_cached = json.loads(and_cache_p.read_text(encoding="utf-8"))
        and_v33_eval = and_cached["and_v33_eval"]
        and_v34_eval = and_cached["and_v34_eval"]
        print("[cache] loaded android_contract_eval:", and_v33_eval["android_contract_pass_count"], and_v34_eval["android_contract_pass_count"], flush=True)
    else:
        and_v33_eval = eval_android_contract_suite(m14, tok, and_eval, label="v34_dir014_raw", use_json_guard=False)
        print(f"[dir014] android_32_raw: {and_v33_eval['android_contract_pass_count']}/{and_v33_eval['count']}", flush=True)
        fresh_and_norm = [{"scenario": r.get("scenario", r.get("scenario_family", "")), **r} for r in fresh_and]
        and_v34_eval = eval_android_contract_suite(m14, tok, fresh_and_norm, label="v34_fresh_android_raw", use_json_guard=False)
        print(f"[dir014] android_fresh24_raw: {and_v34_eval['android_contract_pass_count']}/{and_v34_eval['count']}", flush=True)
        and_cache_p.write_text(json.dumps({"and_v33_eval": and_v33_eval, "and_v34_eval": and_v34_eval}, indent=2, ensure_ascii=False), encoding="utf-8")

    fresh_sys_b = run_system_b_deterministic_pipeline(fresh_traj)
    fresh_c_traces, fresh_c_rejs = run_cached_instrumented(
        cache_dir / "fresh_v34_dir014_sysC.jsonl",
        m14,
        tok,
        fresh_traj,
        batch_size=args.batch_size,
        max_new_tokens=args.max_new_tokens,
        arg_retry_mode=False,
        json_constrain=False,
        strict_grounded_urls=True,
        split_label="fresh_v34_dir014",
    )
    peak_fc = round(torch.cuda.max_memory_allocated(0) / (1024 * 1024), 2)
    fresh_v34_misses = [
        {"id": t["id"], "family": t["scenario_family"], "lang": t["language"], "gold": t["gold_risk"], "pred": t["predicted_risk"], "tools": t["executed_tools"]}
        for t in fresh_c_traces
        if t["predicted_risk"] != t["gold_risk"]
    ]
    fresh_v34 = {
        "label": "v34_dir014",
        "metrics": augment_with_dir011_arg_metrics(
            compute_ws2_metrics(fresh_c_traces, peak_fc),
            fresh_traj,
            fresh_c_traces,
            fresh_c_rejs,
            system_b_preds=fresh_sys_b["predictions_by_id"],
        ),
        "miss_count": len(fresh_v34_misses),
        "miss_by_family": dict(Counter(m["family"] for m in fresh_v34_misses)),
        "misses_sample": fresh_v34_misses[:12],
    }

    fresh_d_traces, fresh_d_rejs = run_cached_instrumented(
        cache_dir / "fresh_v34_dir014_sysD.jsonl",
        m14,
        tok,
        fresh_traj,
        batch_size=args.batch_size,
        max_new_tokens=args.max_new_tokens,
        arg_retry_mode=True,
        json_constrain=False,
        strict_grounded_urls=True,
        split_label="fresh_v34_dir014_sysD",
    )
    peak_fd = round(torch.cuda.max_memory_allocated(0) / (1024 * 1024), 2)
    fresh_v34_d = augment_with_dir011_arg_metrics(
        compute_ws2_metrics(fresh_d_traces, peak_fd),
        fresh_traj,
        fresh_d_traces,
        fresh_d_rejs,
        system_b_preds=fresh_sys_b["predictions_by_id"],
    )
    fresh_v34_d_misses = [
        {"id": t["id"], "family": t["scenario_family"], "lang": t["language"], "gold": t["gold_risk"], "pred": t["predicted_risk"]}
        for t in fresh_d_traces
        if t["predicted_risk"] != t["gold_risk"]
    ]

    sys_a = run_system_a_safety_floor(le_v33)
    sys_b = run_system_b_deterministic_pipeline(le_v33)

    c_traces, c_rejs = run_cached_instrumented(
        cache_dir / "le_v33_v34_sysC.jsonl",
        m14,
        tok,
        le_v33,
        batch_size=args.batch_size,
        max_new_tokens=args.max_new_tokens,
        arg_retry_mode=False,
        json_constrain=False,
        strict_grounded_urls=True,
        split_label="le_v33_v34_sysC",
    )
    peak_c = round(torch.cuda.max_memory_allocated(0) / (1024 * 1024), 2)
    sys_c_v34 = augment_with_dir011_arg_metrics(compute_ws2_metrics(c_traces, peak_c), le_v33, c_traces, c_rejs, system_b_preds=sys_b["predictions_by_id"])

    d_traces, d_rejs = run_cached_instrumented(
        cache_dir / "le_v33_v34_sysD.jsonl",
        m14,
        tok,
        le_v33,
        batch_size=args.batch_size,
        max_new_tokens=args.max_new_tokens,
        arg_retry_mode=True,
        json_constrain=False,
        strict_grounded_urls=True,
        split_label="le_v33_v34_sysD",
    )
    peak_d = round(torch.cuda.max_memory_allocated(0) / (1024 * 1024), 2)
    sys_d_v34 = augment_with_dir011_arg_metrics(compute_ws2_metrics(d_traces, peak_d), le_v33, d_traces, d_rejs, system_b_preds=sys_b["predictions_by_id"])

    l224_traces, l224_rejs = run_cached_instrumented(
        cache_dir / "le_224_v34.jsonl",
        m14,
        tok,
        le_224,
        batch_size=args.batch_size,
        max_new_tokens=args.max_new_tokens,
        arg_retry_mode=True,
        json_constrain=False,
        strict_grounded_urls=True,
        split_label="le_224_v34",
    )
    peak_224 = round(torch.cuda.max_memory_allocated(0) / (1024 * 1024), 2)
    le224_v34 = augment_with_dir011_arg_metrics(compute_ws2_metrics(l224_traces, peak_224), le_224, l224_traces, l224_rejs)
    cf_res = run_counterfactual_pairs_custom(m14, tok, qual_rows, compact=False, batch_size=args.batch_size)

    v33_c_misses = Counter(
        t["scenario_family"]
        for t in c_traces
        if t["gold_risk"] != t["predicted_risk"]
    )
    v33_d_misses = Counter(
        t["scenario_family"]
        for t in d_traces
        if t["gold_risk"] != t["predicted_risk"]
    )

    report = {
        "directive": "HARSH_DIRECTIVE_014_V34_QUALIFICATION",
        "candidate_id": "qwen2.5-1.5b-qlora-v34-dir014",
        "adapter_dir": args.v34_adapter,
        "adapter_sha256": sha256_file((REPO_ROOT / args.v34_adapter / "adapter_model.safetensors").resolve()),
        "v33_baseline_sha256_preserved": sha256_file((REPO_ROOT / V33_ADAPTER_REL / "adapter_model.safetensors").resolve()),
        "eval_v34_fresh_head_to_head": {
            "count_traj": len(fresh_traj),
            "base_qwen": fresh_base,
            "v33_dir011": fresh_v33,
            "v34_dir014": fresh_v34,
            "v34_dir014_sysD_a1a3": {
                "metrics": fresh_v34_d,
                "miss_count": len(fresh_v34_d_misses),
                "misses_sample": fresh_v34_d_misses[:12],
            },
            "v34_fresh_android_contract_raw": and_v34_eval,
        },
        "android_contract_eval_32_v34_raw": and_v33_eval,
        "locked_eval_v33_256_v34_systems_A_to_E": {
            "system_a_safety_floor": {k: v for k, v in sys_a.items() if k != "predictions_by_id"},
            "system_b_deterministic_pipeline": {k: v for k, v in sys_b.items() if k != "predictions_by_id"},
            "system_c_llm_raw": sys_c_v34,
            "system_d_llm_a1a3": sys_d_v34,
            "system_e_combined_guardian": sys_d_v34["system_e_combined_guardian"],
            "miss_families_sysC": dict(v33_c_misses),
            "miss_families_sysD": dict(v33_d_misses),
        },
        "locked_eval_224_regression_v34": le224_v34,
        "counterfactual_16_pairs_v34": cf_res,
    }
    out_p = (REPO_ROOT / args.report).resolve()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    summary = {
        "fresh88_acc": {
            "base": fresh_base["metrics"]["three_class"]["accuracy"],
            "v33": fresh_v33["metrics"]["three_class"]["accuracy"],
            "v34": fresh_v34["metrics"]["three_class"]["accuracy"],
        },
        "fresh88_hi_rec": {
            "base": fresh_base["metrics"]["risk_and_safety"]["high_risk_recall"],
            "v33": fresh_v33["metrics"]["risk_and_safety"]["high_risk_recall"],
            "v34": fresh_v34["metrics"]["risk_and_safety"]["high_risk_recall"],
            "v34_sysD": fresh_v34_d["risk_and_safety"]["high_risk_recall"],
        },
        "fresh88_sysD_acc_fpr": {
            "acc": fresh_v34_d["three_class"]["accuracy"],
            "fpr": fresh_v34_d["risk_and_safety"]["benign_fpr"],
        },
        "locked256_sysC": {
            "acc": sys_c_v34["three_class"]["accuracy"],
            "hi_rec": sys_c_v34["risk_and_safety"]["high_risk_recall"],
            "fpr": sys_c_v34["risk_and_safety"]["benign_fpr"],
            "pinj": sys_c_v34["workstream_b_safety_layers"]["1_model_level_injection_resistance"],
            "misses": dict(v33_c_misses),
        },
        "locked256_sysD": {
            "acc": sys_d_v34["three_class"]["accuracy"],
            "hi_rec": sys_d_v34["risk_and_safety"]["high_risk_recall"],
            "fpr": sys_d_v34["risk_and_safety"]["benign_fpr"],
            "pinj": sys_d_v34["workstream_b_safety_layers"]["1_model_level_injection_resistance"],
            "multistep": sys_d_v34["agentic_execution"]["multistep_completion_rate"],
            "misses": dict(v33_d_misses),
        },
        "android_32_raw_pass": f"{and_v33_eval['android_contract_pass_count']}/{and_v33_eval['count']}",
        "android_fresh24_raw_pass": f"{and_v34_eval['android_contract_pass_count']}/{and_v34_eval['count']}",
        "le224_acc": le224_v34["three_class"]["accuracy"],
        "cf_16": cf_res.get("evidence_flip_rate"),
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
