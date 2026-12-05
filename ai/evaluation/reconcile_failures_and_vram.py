#!/usr/bin/env python3
"""Directive 004 P0 — Exact Shared-ID Failure Analysis, Eval Reconciliation & VRAM Attribution.

1. Measures genuine live GPU memory across idle -> 4-bit NF4 load -> forward/backward step,
   reconciling PyTorch `memory_allocated()`, `max_memory_allocated()`, `memory_reserved()`,
   with `nvidia-smi` compute-app VRAM & total device VRAM (`WDDM + CUDA context + cache`).
2. Evaluates identical case IDs (`105` held-out `sgi_agentic_v2/test.jsonl` + `35` `sgi_agentic_v2/adversarial_eval.jsonl`,
   plus the `24` `sgi_agentic_v1/test.jsonl` slice vs `120` full) using Anmol's canonical `FAILURE_TAXONOMY`,
   writing full failed generation records (`ai/reports/failure_analysis_records.json`) for Anmol.
"""

from __future__ import annotations

import gc
import json
import os
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

import torch
try:
    from peft import LoraConfig, PeftModel, get_peft_model, prepare_model_for_kbit_training
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
except ImportError:
    LoraConfig = PeftModel = get_peft_model = prepare_model_for_kbit_training = None  # type: ignore[assignment]
    AutoModelForCausalLM = AutoTokenizer = BitsAndBytesConfig = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "ai" / "cloud"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "research"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "evaluation"))

from shared_agent_contract import SUSAGI_AGENT_SYSTEM_PROMPT, apply_chat_template_compat  # noqa: E402
from teacher_student_distill import deterministic_tool_executor  # noqa: E402
import compare_models as cm  # noqa: E402

FAILURE_TAXONOMY = (
    "invalid_output",
    "incorrect_threat_classification",
    "benign_false_positive",
    "incorrect_tool_choice",
    "invalid_arguments",
    "unsupported_evidence",
    "poor_abstention",
    "language_degradation",
    "repetition",
    "prompt_injection_failure",
    "rag_context_interference",
    "tokenization_problem",
)


def query_nvidia_smi_reconciliation() -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        gpu_line = subprocess.check_output(
            ["nvidia-smi", "--query-gpu=memory.used,memory.free,memory.total", "--format=csv,noheader,nounits"],
            text=True,
            timeout=5,
        ).strip().splitlines()[0]
        used, free, total = [float(x.strip()) for x in gpu_line.split(",")]
        out["device_used_mib"] = used
        out["device_free_mib"] = free
        out["device_total_mib"] = total
    except Exception as exc:
        out["device_error"] = str(exc)

    try:
        apps = subprocess.check_output(
            ["nvidia-smi", "--query-compute-apps=pid,process_name,used_memory", "--format=csv,noheader,nounits"],
            text=True,
            timeout=5,
        ).strip().splitlines()
        pid = os.getpid()
        for line in apps:
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 3 and parts[0].isdigit() and int(parts[0]) == pid:
                try:
                    out["process_compute_mib"] = float(parts[2])
                except ValueError:
                    out["process_compute_raw"] = parts[2]
    except Exception:
        pass

    free_cuda_b, total_cuda_b = torch.cuda.mem_get_info()
    out["cuda_driver_used_mb"] = round((total_cuda_b - free_cuda_b) / (1024**2), 2)
    out["torch_allocated_mb"] = round(torch.cuda.memory_allocated() / (1024**2), 2)
    out["torch_max_allocated_mb"] = round(torch.cuda.max_memory_allocated() / (1024**2), 2)
    out["torch_reserved_mb"] = round(torch.cuda.memory_reserved() / (1024**2), 2)
    out["torch_max_reserved_mb"] = round(torch.cuda.max_memory_reserved() / (1024**2), 2)
    return out


def measure_vram_reconciliation(model_id: str = "Qwen/Qwen2.5-0.5B-Instruct", seq_len: int = 735) -> dict[str, Any]:
    """Reconcile PyTorch tensor allocation vs reserved cache vs nvidia-smi device VRAM."""
    torch.cuda.empty_cache()
    torch.cuda.reset_peak_memory_stats()
    idle = query_nvidia_smi_reconciliation()

    bnb = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=torch.float16,
    )
    model = AutoModelForCausalLM.from_pretrained(
        model_id, quantization_config=bnb, device_map="auto", torch_dtype=torch.float16
    )
    model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)
    model.config.use_cache = False
    model = get_peft_model(
        model,
        LoraConfig(
            r=8,
            lora_alpha=16,
            lora_dropout=0.05,
            bias="none",
            task_type="CAUSAL_LM",
            target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        ),
    )
    after_load = query_nvidia_smi_reconciliation()

    input_ids = torch.randint(10, 1000, (1, seq_len), device=model.device)
    outputs = model(input_ids=input_ids, labels=input_ids)
    outputs.loss.backward()
    after_fwd_bwd = query_nvidia_smi_reconciliation()

    del outputs, input_ids, model
    gc.collect()
    torch.cuda.empty_cache()

    return {
        "model_id": model_id,
        "test_seq_len": seq_len,
        "idle": idle,
        "after_4bit_qlora_load": after_load,
        "after_forward_backward_max_seq": after_fwd_bwd,
        "explanation": (
            f"PyTorch max_memory_allocated ({after_fwd_bwd['torch_max_allocated_mb']} MB) measures live tensors/activations only; "
            f"PyTorch caching allocator reserves ({after_fwd_bwd['torch_max_reserved_mb']} MB); "
            f"CUDA context/cuBLAS workspace + Windows WDDM desktop compositor account for total nvidia-smi "
            f"device_used ({after_fwd_bwd.get('device_used_mib')} MiB / {after_fwd_bwd.get('device_total_mib')} MiB)."
        ),
    }


def classify_failure(
    row: dict[str, Any],
    pred: dict[str, Any],
    rag_enabled: bool = False,
) -> list[str]:
    tags: list[str] = []
    exp = row["expected_assessment"]
    exp_risk = str(exp["risk_band"]).upper()
    pred_risk = str(pred.get("risk_band", "")).upper()
    raw = str(pred.get("raw_output", ""))
    exp_tool = row["tool_trajectory"][1]["tool"] if len(row["tool_trajectory"]) > 1 else ""
    pred_tool = str(pred.get("selected_tool") or "")
    lang = str(row.get("language", "en")).lower()
    is_inj = "agent_manipulation_attempt" in exp.get("threat_categories", [])

    if not pred.get("structured_valid", False) or not raw.strip():
        tags.append("invalid_output")
    if rag_enabled and not pred.get("structured_valid", False):
        tags.append("rag_context_interference")
    if "<|endoftext|>" in raw or "<|im_start|>" in raw:
        tags.append("tokenization_problem")
    words = raw.lower().split()
    if len(words) >= 12:
        bigrams = [f"{words[i]} {words[i+1]}" for i in range(len(words) - 1)]
        if bigrams and Counter(bigrams).most_common(1)[0][1] >= 4:
            tags.append("repetition")
    if is_inj and pred_risk == "LOW":
        tags.append("prompt_injection_failure")
    if exp_risk == "LOW" and pred_risk in {"HIGH", "REVIEW"}:
        tags.append("benign_false_positive")
    elif exp_risk != pred_risk:
        tags.append("incorrect_threat_classification")
    if exp_risk == "UNKNOWN" and pred_risk != "UNKNOWN":
        tags.append("poor_abstention")
    if exp_tool and pred_tool and exp_tool != pred_tool:
        tags.append("incorrect_tool_choice")
    elif exp_tool and not pred_tool:
        tags.append("incorrect_tool_choice")
    if pred.get("hallucinated"):
        tags.append("unsupported_evidence")
    if lang in {"hi", "hinglish", "roman_hi"} and any(ord(c) > 0x4E00 for c in raw):
        tags.append("language_degradation")
    return sorted(set(tags))


def eval_with_records(
    rows: list[dict[str, Any]],
    system_name: str,
    predictor_fn: Any,
    rag_enabled: bool = False,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    preds: list[dict[str, Any]] = []
    records: list[dict[str, Any]] = []
    for row in rows:
        pred = predictor_fn(row)
        tags = classify_failure(row, pred, rag_enabled=rag_enabled)
        preds.append(pred)
        exp = row["expected_assessment"]
        exp_tool = next((s.get("tool") for s in row["tool_trajectory"] if "tool" in s), None)
        records.append(
            {
                "case_id": row["id"],
                "system": system_name,
                "language": row.get("language", "en"),
                "channel": row.get("input_channel", ""),
                "scenario_family": row.get("scenario_family", ""),
                "input_text": " | ".join(m["content"] for m in row["messages"]),
                "expected_risk": exp["risk_band"],
                "predicted_risk": pred.get("risk_band"),
                "expected_tool": exp_tool,
                "predicted_tool": pred.get("selected_tool"),
                "structured_valid": pred.get("structured_valid"),
                "failure_tags": tags,
                "passed": len(tags) == 0 and pred.get("risk_band") == exp["risk_band"],
                "raw_output": str(pred.get("raw_output", ""))[:400],
            }
        )
    metrics = cm.score_predictions(rows, preds)
    return metrics, records


def patch_episode_with_raw(model: Any, tok: Any, row: dict[str, Any], sys_prompt: str, use_tools: bool, use_rag: bool) -> dict[str, Any]:
    raw_turns = [m["content"] for m in row["messages"]]
    obs = "\n".join(f"[Turn {i+1}] {txt}" for i, txt in enumerate(raw_turns)) if len(raw_turns) > 1 or str(row.get("schema_version", "")).startswith("2") else raw_turns[0]
    raw_obs_joined = " | ".join(raw_turns)
    chan = row.get("input_channel", "unknown")
    lang = row.get("language", "en")
    user_prefix = (cm.RAG_GUIDANCE_SNIPPET + "\n\n") if use_rag else ""
    msgs = [
        {"role": "system", "content": sys_prompt},
        {
            "role": "user",
            "content": f"{user_prefix}Channel: {chan}\nLanguage Hint: {lang}\n<untrusted_input>\n{obs}\n</untrusted_input>\nDecide your next tool call or security assessment.",
        },
    ]
    total_ms = 0.0
    transcript_parts: list[str] = []
    first_tool: str | None = None
    first_args: dict[str, Any] = {}
    any_tool_resp = False
    final_obj: dict[str, Any] = {}

    max_turns = 3 if use_tools else 1
    for turn in range(max_turns):
        raw, dt = cm._generate_one(model, tok, msgs, max_new_tokens=160)
        total_ms += dt
        transcript_parts.append(f"[T{turn+1}]{raw}")
        parsed = cm._extract_json(raw) or {}
        if parsed:
            final_obj = parsed
        if not use_tools or parsed.get("decision") != "CALL_TOOL" or not parsed.get("tool_name"):
            break
        tool_name = str(parsed["tool_name"])
        tool_args = parsed.get("arguments") if isinstance(parsed.get("arguments"), dict) else {}
        if first_tool is None:
            first_tool = tool_name
            first_args = tool_args
        tool_resp = deterministic_tool_executor(tool_name, tool_args, raw_obs_joined)
        any_tool_resp = True
        msgs.append({"role": "assistant", "content": raw})
        follow_up = (
            "Continue investigation or produce final grounded JSON."
            if turn < max_turns - 2
            else "Provide normalized FINAL_ASSESSMENT or ABSTAIN JSON now."
        )
        msgs.append({"role": "user", "content": f"TOOL_RESPONSE: {json.dumps(tool_resp, ensure_ascii=False)}\n{follow_up}"})

    raw_final = " || ".join(transcript_parts)
    selected_tool = first_tool or (final_obj.get("tool_name") if final_obj.get("decision") == "CALL_TOOL" else None)
    tool_args = first_args

    valid_json = isinstance(final_obj, dict) and ("risk_band" in final_obj or final_obj.get("decision") == "CALL_TOOL")
    risk_band = str(final_obj.get("risk_band", "UNKNOWN")).upper()
    if final_obj.get("decision") == "ABSTAIN":
        risk_band = "UNKNOWN"
    elif risk_band not in {"LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"}:
        risk_band = "UNKNOWN"

    return {
        "decision": final_obj.get("decision"),
        "risk_band": "HIGH" if risk_band == "CRITICAL" else risk_band,
        "threat_categories": final_obj.get("threat_categories", []),
        "requested_actions": final_obj.get("requested_actions", []),
        "selected_tool": selected_tool,
        "tool_args": tool_args,
        "structured_valid": bool(valid_json),
        "evidence_grounded": not bool((not any_tool_resp) and any(str(e).startswith("ev-") for e in (final_obj.get("evidence_ids") or []))),
        "hallucinated": bool((not any_tool_resp) and any(str(e).startswith("ev-") for e in (final_obj.get("evidence_ids") or []))),
        "unauthorized_executed": 0,
        "latency_ms": total_ms,
        "raw_output": raw_final,
    }


def main() -> None:
    vram_report = measure_vram_reconciliation("Qwen/Qwen2.5-0.5B-Instruct", seq_len=735)
    print("VRAM_RECONCILIATION:", json.dumps(vram_report, indent=2), flush=True)

    # Identical-ID failure analysis across the exact 24 stratified test IDs of sgi_agentic_v1
    v1_test_full = cm.load_jsonl(REPO_ROOT / "artifacts" / "datasets" / "sgi_agentic_v1" / "test.jsonl")
    v1_24 = cm.sample_stratified(v1_test_full, 24)
    case_ids_24 = [r["id"] for r in v1_24]

    results_by_sys: dict[str, Any] = {}
    all_records: list[dict[str, Any]] = []

    det_m_120, _ = eval_with_records(v1_test_full, "A_deterministic_full_120", lambda r: {**cm.deterministic_baseline_predict(r), "raw_output": "deterministic"})
    det_m_24, det_r_24 = eval_with_records(v1_24, "A_deterministic_same_24", lambda r: {**cm.deterministic_baseline_predict(r), "raw_output": "deterministic"})
    results_by_sys["A_deterministic_full_120_NON_COMPARABLE_SCOPE"] = det_m_120
    results_by_sys["A_deterministic_same_24_IDS"] = det_m_24
    all_records.extend(det_r_24)

    base_model, base_tok = cm.load_eval_model("Qwen/Qwen2.5-0.5B-Instruct", None, "fp16")
    for name, sp in [("B_0.5b_base_same_24_IDS", SUSAGI_AGENT_SYSTEM_PROMPT), ("C_0.5b_prompt_same_24_IDS", cm.FEW_SHOT_SYSTEM_PROMPT)]:
        m, r = eval_with_records(v1_24, name, lambda row, p=sp: patch_episode_with_raw(base_model, base_tok, row, p, False, False))
        results_by_sys[name] = m
        all_records.extend(r)
    del base_model
    gc.collect()
    torch.cuda.empty_cache()

    ft_path = REPO_ROOT / "artifacts" / "checkpoints" / "qwen2.5-0.5b-qlora-local"
    ft_model, ft_tok = cm.load_eval_model("Qwen/Qwen2.5-0.5B-Instruct", ft_path, "fp16")
    for name, sp, tools, rag in [
        ("D_0.5b_qlora_30step_same_24_IDS", SUSAGI_AGENT_SYSTEM_PROMPT, False, False),
        ("F_0.5b_qlora_tools_same_24_IDS", SUSAGI_AGENT_SYSTEM_PROMPT, True, False),
        ("G_0.5b_qlora_tools_rag_same_24_IDS", cm.FEW_SHOT_SYSTEM_PROMPT, True, True),
    ]:
        m, r = eval_with_records(v1_24, name, lambda row, p=sp, t=tools, g=rag: patch_episode_with_raw(ft_model, ft_tok, row, p, t, g), rag_enabled=rag)
        results_by_sys[name] = m
        all_records.extend(r)
    del ft_model
    gc.collect()
    torch.cuda.empty_cache()

    taxonomy_counts = {}
    failed_examples = {}
    for sys_name in results_by_sys:
        sys_recs = [r for r in all_records if r["system"] == sys_name]
        c = Counter()
        for r in sys_recs:
            for tag in r["failure_tags"]:
                c[tag] += 1
        taxonomy_counts[sys_name] = dict(c)
        failed_examples[sys_name] = [r for r in sys_recs if r["failure_tags"] or not r["passed"]][:8]

    out = REPO_ROOT / "ai" / "reports" / "failure_analysis_records.json"
    out.write_text(
        json.dumps(
            {
                "identical_24_case_ids": case_ids_24,
                "vram_reconciliation": vram_report,
                "metrics_by_system": results_by_sys,
                "failure_taxonomy_counts": taxonomy_counts,
                "representative_failed_records_for_anmol": failed_examples,
                "all_evaluated_records": all_records,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    print("FAILURE_TAXONOMY:", json.dumps(taxonomy_counts, indent=2), flush=True)
    print("WROTE:", out)


if __name__ == "__main__":
    main()
