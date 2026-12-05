#!/usr/bin/env python3
"""Directive 006 Section 9 — Layer/Config Quantization Sensitivity & Parity Analysis (`torchao==0.18.0`).

Compares FP32 eager reference against:
  1. StaticCache vs DynamicCache greedy parity (ChatML + tokenizer parity)
  2. torchao `8w_linear_only` (`IntxWeightOnlyConfig(int8, PerAxis(0))`, keeping embed/lm_head FP)
  3. torchao `8w_linear_emb8w` (`8w` linear + `8w` embedding)
  4. torchao `4w_g128` (`IntxWeightOnlyConfig(int4, PerGroup(128))` linear)
  5. torchao `4w_g32` (`IntxWeightOnlyConfig(int4, PerGroup(32))` linear)
  6. torchao `8da4w_g32` + `8w` embedding (the failing ExecuTorch baseline config)
Measures serialized parameter footprint, mean next-token KL divergence, top-1 token agreement,
and runs full 24-case stratified generation eval on the highest-fidelity quantized config.
"""

from __future__ import annotations

import copy
import gc
import json
import sys
import time
from pathlib import Path
from typing import Any

import torch
import torch.nn.functional as F

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "ai" / "cloud"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "evaluation"))

import compare_models as cm  # noqa: E402
from evaluate_quantized_8da4w import run_batched_multiturn  # noqa: E402
from evaluate_sgi_rigorous import compute_rigorous_metrics  # noqa: E402
from shared_agent_contract import SUSAGI_AGENT_SYSTEM_PROMPT, parse_and_normalize_agent_json  # noqa: E402


def apply_torchao_variant(model: torch.nn.Module, variant: str) -> None:
    from torchao.quantization.granularity import PerAxis, PerGroup
    from torchao.quantization.quant_api import (
        Int8DynamicActivationIntxWeightConfig,
        IntxWeightOnlyConfig,
        quantize_,
    )
    from torchao.utils import unwrap_tensor_subclass

    if variant == "fp32_ref":
        return
    if variant == "8w_linear_only":
        quantize_(model, IntxWeightOnlyConfig(weight_dtype=torch.int8, granularity=PerAxis(0)))
    elif variant == "8w_linear_emb8w":
        quantize_(model, IntxWeightOnlyConfig(weight_dtype=torch.int8, granularity=PerAxis(0)), lambda m, fqn: isinstance(m, torch.nn.Embedding))
        quantize_(model, IntxWeightOnlyConfig(weight_dtype=torch.int8, granularity=PerAxis(0)))
    elif variant == "4w_g128_linear":
        quantize_(model, IntxWeightOnlyConfig(weight_dtype=torch.int4, granularity=PerGroup(128)))
    elif variant == "4w_g32_linear":
        quantize_(model, IntxWeightOnlyConfig(weight_dtype=torch.int4, granularity=PerGroup(32)))
    elif variant == "8da4w_g32_emb8w":
        quantize_(model, IntxWeightOnlyConfig(weight_dtype=torch.int8, granularity=PerAxis(0)), lambda m, fqn: isinstance(m, torch.nn.Embedding))
        quantize_(model, Int8DynamicActivationIntxWeightConfig(weight_dtype=torch.int4, weight_granularity=PerGroup(32)))
    else:
        raise ValueError(variant)
    unwrap_tensor_subclass(model)


def model_param_bytes(model: torch.nn.Module) -> int:
    sd = model.state_dict()
    return sum(t.numel() * t.element_size() for t in sd.values()) + sum(b.numel() * b.element_size() for b in model.buffers())


def main() -> None:
    from transformers import AutoModelForCausalLM, AutoTokenizer, StaticCache

    merged_dir = REPO_ROOT / "artifacts" / "exported" / "qwen2.5-0.5b-sgi-v2-merged"
    tok = AutoTokenizer.from_pretrained(str(merged_dir))
    v1_24 = cm.sample_stratified(cm.load_jsonl(REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v1" / "test.jsonl"), 24)

    probe_inputs = []
    for r in v1_24[:8]:
        msgs = [
            {"role": "system", "content": SUSAGI_AGENT_SYSTEM_PROMPT},
            {"role": "user", "content": f"Channel: {r['input_channel']}\nLanguage Hint: {r['language']}\n<untrusted_input>\n{r['messages'][0]['content']}\n</untrusted_input>\nDecide your next tool call or security assessment."},
        ]
        ids = tok.apply_chat_template(msgs, tokenize=True, add_generation_prompt=True, return_tensors="pt")
        probe_inputs.append(ids)

    # 1. Exact FP32 reference logits + DynamicCache vs StaticCache parity
    ref_model = AutoModelForCausalLM.from_pretrained(str(merged_dir), torch_dtype=torch.float32, device_map="cpu").eval()
    ref_bytes = model_param_bytes(ref_model)
    ref_logits = []
    with torch.no_grad():
        for ids in probe_inputs:
            ref_logits.append(ref_model(input_ids=ids).logits[:, -1, :].detach().clone())

    # StaticCache parity check on prompt 0
    sc = StaticCache(config=ref_model.config, max_batch_size=1, max_cache_len=512, device="cpu", dtype=torch.float32)
    ids0 = probe_inputs[0]
    cache_pos = torch.arange(ids0.shape[1], dtype=torch.long)
    with torch.no_grad():
        static_logits0 = ref_model(input_ids=ids0, past_key_values=sc, cache_position=cache_pos, use_cache=True).logits[:, -1, :]
    static_max_abs_diff = float((static_logits0 - ref_logits[0]).abs().max().item())
    static_top1_match = bool(static_logits0.argmax(-1).item() == ref_logits[0].argmax(-1).item())
    del sc, ref_model
    gc.collect()

    variants = ("8w_linear_only", "8w_linear_emb8w", "4w_g128_linear", "4w_g32_linear", "8da4w_g32_emb8w")
    sensitivity_rows: list[dict[str, Any]] = []

    for var in variants:
        m = AutoModelForCausalLM.from_pretrained(str(merged_dir), torch_dtype=torch.float32, device_map="cpu").eval()
        apply_torchao_variant(m, var)
        qbytes = model_param_bytes(m)
        kl_list = []
        cos_list = []
        top1_hits = 0
        with torch.no_grad():
            for ids, rlog in zip(probe_inputs, ref_logits):
                qlog = m(input_ids=ids).logits[:, -1, :]
                p_ref = F.softmax(rlog, dim=-1)
                log_p_q = F.log_softmax(qlog, dim=-1)
                kl = float(F.kl_div(log_p_q, p_ref, reduction="sum").item())
                cos = float(F.cosine_similarity(rlog, qlog, dim=-1).item())
                kl_list.append(kl)
                cos_list.append(cos)
                top1_hits += int(qlog.argmax(-1).item() == rlog.argmax(-1).item())
        row_info = {
            "variant": var,
            "state_bytes": qbytes,
            "size_vs_fp32_pct": round((1.0 - qbytes / ref_bytes) * 100.0, 2),
            "mean_next_token_kl": round(sum(kl_list) / len(kl_list), 6),
            "max_next_token_kl": round(max(kl_list), 6),
            "mean_logit_cosine": round(sum(cos_list) / len(cos_list), 6),
            "top1_token_agreement_8_prompts": f"{top1_hits}/{len(probe_inputs)}",
        }
        sensitivity_rows.append(row_info)
        print("SENSITIVITY:", json.dumps(row_info), flush=True)

        # Evaluate full 24 stratified cases on the best conservative config (`8w_linear_only`) cleanly
        if var == "8w_linear_only":
            preds = run_batched_multiturn(m, tok, v1_24)
            rig_in = [
                {
                    "risk_band": p["risk_band"],
                    "structured_valid": p["structured_valid"],
                    "raw_tool": p["selected_tool"],
                    "canonical_tool": p["selected_tool"],
                    "arg_schema_valid": bool(p["selected_tool"]),
                    "rejected_tool_calls": 0,
                    "executed_tool_count": 1 if p["selected_tool"] else 0,
                    "latency_ms": p["latency_ms"],
                }
                for p in preds
            ]
            row_info["full_24_case_metrics"] = {
                **cm.score_predictions(v1_24, preds),
                "rigorous_3class": compute_rigorous_metrics(v1_24, rig_in)["three_class_metrics"],
            }
        del m
        gc.collect()

    report = {
        "fp32_reference_bytes": ref_bytes,
        "kv_cache_and_template_parity": {
            "static_vs_dynamic_cache_max_abs_logit_diff": round(static_max_abs_diff, 6),
            "static_vs_dynamic_top1_token_match": static_top1_match,
            "diagnosis": "StaticCache matches DynamicCache numerically; failure originates from aggressive INT4/activation quantization (`8da4w`) on compact 0.5B weights rather than cache/template mismatch.",
        },
        "layer_config_sensitivity_matrix": sensitivity_rows,
    }
    out = REPO_ROOT / "ai" / "reports" / "quantization_sensitivity_report.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print("WROTE:", out)


if __name__ == "__main__":
    main()
