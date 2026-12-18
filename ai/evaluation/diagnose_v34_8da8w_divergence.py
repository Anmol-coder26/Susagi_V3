#!/usr/bin/env python3
"""Isolate the exact stage causing 8da8w false escalation on V3.4 native prompts.

Evaluates exact Kotlin 1024-ctx prompts (plus legacy PARITY_PROBES for cross-check)
across FP16 reference and exact torchao-equivalent quantization ablations on CUDA,
while recording next-token logit KL/cosine, layerwise activation outliers, and full
greedy JSON generations.
"""

from __future__ import annotations

import gc
import json
import sys
import time
from pathlib import Path
from typing import Any, Callable

import torch
import torch.nn as nn
import torch.nn.functional as F
from transformers import AutoModelForCausalLM, AutoTokenizer, StoppingCriteria, StoppingCriteriaList


class BalancedJsonStopper(StoppingCriteria):
    """Stop as soon as a complete balanced top-level JSON object has been generated."""

    def __init__(self, tok: Any, prompt_len: int) -> None:
        self.tok = tok
        self.prompt_len = prompt_len

    def __call__(self, input_ids: torch.LongTensor, scores: torch.FloatTensor, **kwargs: Any) -> bool:
        gen_ids = input_ids[0, self.prompt_len :]
        if gen_ids.shape[0] < 8:
            return False
        text = self.tok.decode(gen_ids, skip_special_tokens=True)
        depth = 0
        in_str = False
        esc = False
        seen_open = False
        for ch in text:
            if esc:
                esc = False
                continue
            if ch == "\\" and in_str:
                esc = True
                continue
            if ch == '"':
                in_str = not in_str
                continue
            if not in_str:
                if ch == "{":
                    seen_open = True
                    depth += 1
                elif ch == "}" and seen_open:
                    depth -= 1
                    if depth == 0:
                        return True
        return False

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "ai" / "evaluation"))
from run_dir014_native_vs_fp16_parity import (  # noqa: E402
    CANONICAL_COMPACT_SYSTEM_PROMPT,
    PARITY_PROBES,
    _classify_json_outcome,
)

DEFAULT_MERGED_REL = "artifacts/merged/qwen2.5-1.5b-v34-dir014-qlora-fp16"
DEFAULT_EXACT_KOTLIN_JSON = (
    r"C:\Users\harsh\.gemini\antigravity\brain\a33623d1-8bb8-47c5-ad4f-92e43aed3686\scratch\exact_kotlin_5_prompts.json"
)


def quant_weight_sym(w: torch.Tensor, bits: int = 8, group_size: int = 0) -> torch.Tensor:
    """Symmetric PerAxis(0) or PerGroup(group_size) weight fake-quant."""
    qmax = (1 << (bits - 1)) - 1  # 127 for int8
    qmin = -qmax  # Symmetric MappingType.SYMMETRIC matches torchao default
    wf = w.detach().float()
    if group_size and group_size > 0:
        rows, cols = wf.shape
        pad = (group_size - (cols % group_size)) % group_size
        if pad:
            wf = F.pad(wf, (0, pad))
        groups = wf.view(rows, -1, group_size)
        amax = groups.abs().amax(dim=-1, keepdim=True).clamp(min=1e-8)
        scale = amax / float(qmax)
        q = torch.clamp(torch.round(groups / scale), qmin, qmax)
        deq = (q * scale).view(rows, -1)[:, :cols]
        return deq.to(w.dtype)
    amax = wf.abs().amax(dim=-1, keepdim=True).clamp(min=1e-8)
    scale = amax / float(qmax)
    q = torch.clamp(torch.round(wf / scale), qmin, qmax)
    return (q * scale).to(w.dtype)


def quant_act_asym_per_token(x: torch.Tensor) -> torch.Tensor:
    """Asymmetric per-token int8 [-128, 127] matching torchao choose_qparams_affine."""
    xf = x.detach().float()
    x_min = xf.amin(dim=-1, keepdim=True)
    x_max = xf.amax(dim=-1, keepdim=True)
    # Match torchao choose_qparams_affine(MappingType.ASYMMETRIC, eps=finf.eps): span includes 0 optionally?
    # Note: torchao MappingType.ASYMMETRIC maps [x_min, x_max] with clamp >= eps.
    scale = ((x_max - x_min) / 255.0).clamp(min=1e-8)
    zp = torch.clamp(torch.round(-128.0 - x_min / scale), -128.0, 127.0)
    q = torch.clamp(torch.round(xf / scale + zp), -128.0, 127.0)
    deq = (q - zp) * scale
    return deq.to(x.dtype)


def quant_act_sym_per_token(x: torch.Tensor) -> torch.Tensor:
    """Symmetric per-token int8 [-127, 127]."""
    xf = x.detach().float()
    amax = xf.abs().amax(dim=-1, keepdim=True).clamp(min=1e-8)
    scale = amax / 127.0
    q = torch.clamp(torch.round(xf / scale), -127.0, 127.0)
    return (q * scale).to(x.dtype)


class DynamicActLinear(nn.Module):
    """Wraps nn.Linear with configurable activation fake-quant while preserving quantized weight."""

    def __init__(self, base: nn.Linear, act_fn: Callable[[torch.Tensor], torch.Tensor]):
        super().__init__()
        self.weight = base.weight
        self.bias = base.bias
        self.act_fn = act_fn

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return F.linear(self.act_fn(x), self.weight, self.bias)


def apply_ablation_arm(
    base_state: dict[str, torch.Tensor],
    model: nn.Module,
    arm: str,
) -> list[Any]:
    """Restore clean FP16 weights from CPU/pinned state, then apply target quantization arm."""
    # Ensure lm_head is untied from embed_tokens cleanly before per-arm overwrite, then restore both
    if model.lm_head.weight is model.model.embed_tokens.weight:
        model.lm_head.weight = nn.Parameter(base_state["lm_head.weight"].to(model.device, dtype=model.dtype), requires_grad=False)
    with torch.no_grad():
        for name, param in model.named_parameters():
            if name in base_state:
                param.data.copy_(base_state[name].to(param.device, dtype=param.dtype))
    handles: list[Any] = []

    def add_act_hook(mod: nn.Module, fn: Callable[[torch.Tensor], torch.Tensor]) -> None:
        def pre_hook(_m: nn.Module, inputs: tuple[torch.Tensor, ...]) -> tuple[torch.Tensor, ...]:
            return (fn(inputs[0]), *inputs[1:])
        handles.append(mod.register_forward_pre_hook(pre_hook))

    if arm == "fp16_ref":
        return handles

    # Determine embedding, linear weight, and dynamic activation rules per module
    for name, mod in model.named_modules():
        if isinstance(mod, nn.Embedding):
            if arm != "8da8w_asym_only_lmhead" and "no_emb_quant" not in arm:
                # NOTE: lm_head.weight is tied to embed_tokens.weight in Qwen2.5 unless handled separately!
                # When we quantize embed_tokens.weight IN-PLACE via .copy_(), tied lm_head.weight would also change!
                # In torchao, quantize_(emb) replaces embed_tokens.weight with a NEW tensor object (breaking the tie!).
                # To reproduce torchao accurately when emb and lm_head differ, untie Parameter first!
                if mod.weight is model.lm_head.weight:
                    model.lm_head.weight = nn.Parameter(mod.weight.detach().clone(), requires_grad=False)
                mod.weight.data.copy_(quant_weight_sym(mod.weight.data, bits=8, group_size=0))
        elif isinstance(mod, nn.Linear):
            is_lm_head = name == "lm_head" or name.endswith(".lm_head")
            is_down = name.endswith(".down_proj")
            is_o = name.endswith(".o_proj")

            if arm == "8w_linear_emb8w_excl_lmhead":
                if not is_lm_head:
                    mod.weight.data.copy_(quant_weight_sym(mod.weight.data, bits=8, group_size=0))
            elif arm == "8w_all_incl_lmhead":
                mod.weight.data.copy_(quant_weight_sym(mod.weight.data, bits=8, group_size=0))
            elif arm == "8da8w_asym_all_incl_lmhead":
                mod.weight.data.copy_(quant_weight_sym(mod.weight.data, bits=8, group_size=0))
                add_act_hook(mod, quant_act_asym_per_token)
            elif arm == "8da8w_sym_all_incl_lmhead":
                mod.weight.data.copy_(quant_weight_sym(mod.weight.data, bits=8, group_size=0))
                add_act_hook(mod, quant_act_sym_per_token)
            elif arm == "8da8w_asym_excl_lmhead_fp16":
                if not is_lm_head:
                    mod.weight.data.copy_(quant_weight_sym(mod.weight.data, bits=8, group_size=0))
                    add_act_hook(mod, quant_act_asym_per_token)
            elif arm == "8da8w_asym_lmhead_8w_only":
                mod.weight.data.copy_(quant_weight_sym(mod.weight.data, bits=8, group_size=0))
                if not is_lm_head:
                    add_act_hook(mod, quant_act_asym_per_token)
            elif arm == "8da8w_asym_only_lmhead":
                if is_lm_head:
                    mod.weight.data.copy_(quant_weight_sym(mod.weight.data, bits=8, group_size=0))
                    add_act_hook(mod, quant_act_asym_per_token)
            elif arm == "8da8w_asym_pg32_all":
                mod.weight.data.copy_(quant_weight_sym(mod.weight.data, bits=8, group_size=32))
                add_act_hook(mod, quant_act_asym_per_token)
            elif arm == "8da8w_asym_excl_down_and_lmhead":
                if not is_lm_head and not is_down:
                    mod.weight.data.copy_(quant_weight_sym(mod.weight.data, bits=8, group_size=0))
                    add_act_hook(mod, quant_act_asym_per_token)
            elif arm == "8da8w_asym_excl_o_down_lmhead":
                if not is_lm_head and not is_down and not is_o:
                    mod.weight.data.copy_(quant_weight_sym(mod.weight.data, bits=8, group_size=0))
                    add_act_hook(mod, quant_act_asym_per_token)
            else:
                raise ValueError(f"Unknown arm: {arm}")
    return handles


def collect_activation_outliers(model: nn.Module, tok: Any, prompt: str) -> list[dict[str, Any]]:
    """Record per-module input activation peak, median, dynamic range ratio, and kurtosis on 1 prompt."""
    stats: list[dict[str, Any]] = []
    handles: list[Any] = []

    def make_hook(layer_name: str):
        def hook(_m: nn.Module, inputs: tuple[torch.Tensor, ...]) -> None:
            x = inputs[0].detach().float()
            # Focus on the last token (decision token prefill boundary) and whole sequence
            last_x = x[0, -1, :]
            seq_abs = x.abs()
            last_abs = last_x.abs()
            med = float(last_abs.median().clamp(min=1e-8).item())
            mx = float(last_abs.max().item())
            std = float(last_x.std().clamp(min=1e-8).item())
            mean = float(last_x.mean().item())
            kurt = float((((last_x - mean) / std) ** 4).mean().item())
            stats.append(
                {
                    "layer": layer_name,
                    "seq_max_abs": round(float(seq_abs.max().item()), 3),
                    "last_tok_max_abs": round(mx, 3),
                    "last_tok_min": round(float(last_x.min().item()), 3),
                    "last_tok_max": round(float(last_x.max().item()), 3),
                    "last_tok_median_abs": round(med, 5),
                    "last_tok_peak_to_med": round(mx / med, 1),
                    "last_tok_kurtosis": round(kurt, 1),
                }
            )
        return hook

    for name, mod in model.named_modules():
        if isinstance(mod, nn.Linear):
            handles.append(mod.register_forward_pre_hook(make_hook(name)))
    enc = tok(prompt, return_tensors="pt", add_special_tokens=False).to(model.device)
    with torch.no_grad():
        _ = model(**enc)
    for h in handles:
        h.remove()
    return stats


def main() -> None:
    mpath = (REPO_ROOT / DEFAULT_MERGED_REL).resolve()
    tok = AutoTokenizer.from_pretrained(str(mpath), local_files_only=True)
    exact_rows = json.loads(Path(DEFAULT_EXACT_KOTLIN_JSON).read_text(encoding="utf-8"))

    # Add the 2 non-HIGH PARITY_PROBES for side-by-side comparison of prompt structure!
    prompts: list[dict[str, Any]] = []
    for r in exact_rows:
        prompts.append(
            {
                "id": f"kotlin::{r['case']}::t{r['turn']}",
                "case": r["case"],
                "turn": r["turn"],
                "prompt": r["formattedPrompt"],
            }
        )
    for p in PARITY_PROBES:
        if p["probe_id"] in {"benign_awareness_sms_t1", "ambiguous_call_greeting_t1"}:
            msgs = [
                {"role": "system", "content": CANONICAL_COMPACT_SYSTEM_PROMPT},
                {"role": "user", "content": p["user"]},
            ]
            ptxt = tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
            prompts.append(
                {
                    "id": f"parity::{p['probe_id']}",
                    "case": p["android_case"],
                    "turn": 1,
                    "prompt": ptxt,
                }
            )

    print(f"Loading FP16 model from {mpath} on CUDA...", flush=True)
    model = AutoModelForCausalLM.from_pretrained(
        str(mpath),
        torch_dtype=torch.float16,
        device_map="cuda",
        low_cpu_mem_usage=True,
        local_files_only=True,
    ).eval()
    # Clean greedy generation flags
    model.generation_config.do_sample = False
    model.generation_config.temperature = None
    model.generation_config.top_p = None
    model.generation_config.top_k = None

    # Keep only the 6 essential Kotlin prompts + 1 parity probe for crisp speed
    keep_ids = {
        "kotlin::phishing_url_sms::t1",
        "kotlin::phishing_url_sms::t2",
        "kotlin::obfuscated_pinj_url::t2",
        "kotlin::prose_upi_cashback::t1",
        "kotlin::benign_awareness_sms::t1",
        "kotlin::ambiguous_call_greeting::t1",
        "parity::benign_awareness_sms_t1",
    }
    prompts = [p for p in prompts if p["id"] in keep_ids]

    # Save CPU copy of original FP16 weights (including tied lm_head explicitly!) to restore cleanly
    base_state = {k: v.detach().cpu().clone() for k, v in model.named_parameters()}
    base_state["lm_head.weight"] = model.lm_head.weight.detach().cpu().clone()
    encoded_cache = {
        p["id"]: tok(p["prompt"], return_tensors="pt", add_special_tokens=False).to("cuda")
        for p in prompts
    }

    # 1. Activation outlier audit on ambiguous_call_greeting
    ambig_prompt = next(p["prompt"] for p in prompts if p["id"] == "kotlin::ambiguous_call_greeting::t1")
    outlier_stats = collect_activation_outliers(model, tok, ambig_prompt)
    top_outliers = sorted(outlier_stats, key=lambda x: x["last_tok_max_abs"], reverse=True)[:15]
    top_seq_outliers = sorted(outlier_stats, key=lambda x: x["seq_max_abs"], reverse=True)[:15]
    print("TOP_LAST_TOK_OUTLIERS:", json.dumps(top_outliers[:8], indent=2), flush=True)

    arms = [
        "fp16_ref",
        "8w_linear_emb8w_excl_lmhead",
        "8w_all_incl_lmhead",
        "8da8w_asym_all_incl_lmhead",
        "8da8w_sym_all_incl_lmhead",
        "8da8w_asym_excl_lmhead_fp16",
        "8da8w_asym_lmhead_8w_only",
        "8da8w_asym_only_lmhead",
        "8da8w_asym_pg32_all",
        "8da8w_asym_excl_down_and_lmhead",
        "8da8w_asym_excl_o_down_lmhead",
    ]

    ref_logits: dict[str, torch.Tensor] = {}
    all_results: dict[str, Any] = {}

    gen_probe_ids = {
        "kotlin::phishing_url_sms::t2",
        "kotlin::ambiguous_call_greeting::t1",
        "parity::benign_awareness_sms_t1",
    }
    decision_prefix = '{"decision_type": "'
    prefix_ids_map = {
        p["id"]: tok(p["prompt"] + decision_prefix, return_tensors="pt", add_special_tokens=False).to("cuda")
        for p in prompts
    }
    tok_REQUEST = tok.encode("REQUEST", add_special_tokens=False)[0]
    tok_FINAL = tok.encode("FINAL", add_special_tokens=False)[0]
    tok_CALL = tok.encode("CALL", add_special_tokens=False)[0]

    for arm in arms:
        t_arm = time.perf_counter()
        print(f"[start arm] {arm}...", flush=True)
        handles = apply_ablation_arm(base_state, model, arm)
        arm_rows: list[dict[str, Any]] = []
        try:
            for p in prompts:
                enc = encoded_cache[p["id"]]
                penc = prefix_ids_map[p["id"]]
                plen = int(enc["input_ids"].shape[1])
                with torch.no_grad():
                    logits_next = model(**enc).logits[:, -1, :].float().cpu()
                    dec_logits = model(**penc).logits[0, -1, :].float().cpu()
                    dec_logp = F.log_softmax(dec_logits, dim=-1)
                    margin_req_minus_final = float(dec_logp[tok_REQUEST].item() - dec_logp[tok_FINAL].item())
                    gen_text = ""
                    parsed = {"decision_type": None, "tool_id": None, "risk_group": "PREFILL_ONLY", "json_valid": False}
                    if p["id"] in gen_probe_ids:
                        out = model.generate(
                            **enc,
                            max_new_tokens=72,
                            do_sample=False,
                            pad_token_id=tok.eos_token_id,
                        )
                        gen_text = tok.decode(out[0, plen:], skip_special_tokens=True).strip()
                        parsed = _classify_json_outcome(gen_text)
                if arm == "fp16_ref":
                    ref_logits[p["id"]] = logits_next
                    kl = 0.0
                    cos = 1.0
                    top1_match = True
                else:
                    rlog = ref_logits[p["id"]]
                    kl = float(F.kl_div(F.log_softmax(logits_next, dim=-1), F.softmax(rlog, dim=-1), reduction="sum").item())
                    cos = float(F.cosine_similarity(rlog, logits_next, dim=-1).item())
                    top1_match = bool(logits_next.argmax(-1).item() == rlog.argmax(-1).item())
                print(
                    f"  {arm} | {p['id']} -> {parsed['decision_type']}:{parsed['risk_group']} "
                    f"req-fin={margin_req_minus_final:+.2f} kl={kl:.4f} cos={cos:.5f} | {gen_text[:85]}",
                    flush=True,
                )
                arm_rows.append(
                    {
                        "id": p["id"],
                        "case": p["case"],
                        "decision_type": parsed["decision_type"],
                        "tool_id": parsed["tool_id"],
                        "risk_group": parsed["risk_group"],
                        "json_valid": parsed["json_valid"],
                        "logp_request_minus_final": round(margin_req_minus_final, 4),
                        "logp_request": round(float(dec_logp[tok_REQUEST].item()), 4),
                        "logp_final": round(float(dec_logp[tok_FINAL].item()), 4),
                        "logp_call": round(float(dec_logp[tok_CALL].item()), 4),
                        "kl_vs_fp16": round(kl, 5),
                        "cos_vs_fp16": round(cos, 6),
                        "top1_match": top1_match,
                        "raw": gen_text,
                    }
                )
        finally:
            for h in handles:
                h.remove()
            gc.collect()
        elapsed = round(time.perf_counter() - t_arm, 2)
        print(f"ARM_DONE={arm} ({elapsed}s)", flush=True)
        all_results[arm] = {"elapsed_s": elapsed, "rows": arm_rows}

    out_path = REPO_ROOT / "ai" / "reports" / "v34_8da8w_ablation_diagnosis.json"
    out_path.write_text(
        json.dumps(
            {
                "prompts_count": len(prompts),
                "top_last_tok_activation_outliers": top_outliers,
                "top_seq_activation_outliers": top_seq_outliers,
                "arms": all_results,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    print("WROTE:", out_path)


if __name__ == "__main__":
    main()
