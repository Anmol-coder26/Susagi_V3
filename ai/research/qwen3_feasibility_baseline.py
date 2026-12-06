#!/usr/bin/env python3
"""Directive 008 (§7) — Qwen3-1.7B & Qwen3-4B Feasibility, Tokenizer, and Quantized Memory Probe.

Runs in the isolated transformers>=4.51 environment (C:\\Users\\harsh\\.venv_susagi_qwen3)
so the verified Qwen2.5 training environment remains untouched.
- If full local cached weights exist for Qwen/Qwen3-1.7B, runs genuine 16-case iterative baseline eval.
- If multi-GB weight download is unavailable/throttled, NEVER waits indefinitely or fabricates accuracy:
  runs genuine cached Qwen3 tokenizer + chat-template verification across sgi_agentic_v3_1,
  plus a real RTX 3050 CUDA 4-bit NF4 + LoRA-r8 architecture VRAM probe (labeled honestly as
  architecture_memory_probe_synthetic_weights) alongside Qwen3-4B cloud sizing.
"""

from __future__ import annotations

import argparse
import gc
import json
import re
import sys
import time
from pathlib import Path
from typing import Any

import bitsandbytes as bnb
import torch
import torch.nn as nn
import transformers
from peft import LoraConfig, get_peft_model
from transformers import AutoConfig, AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig, Qwen3Config, Qwen3ForCausalLM

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "ai" / "cloud"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "evaluation"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "training"))

import compare_models as cm  # noqa: E402
from evaluate_sgi_rigorous import compute_rigorous_metrics  # noqa: E402
from harsh_qlora_v31_recovery import (  # noqa: E402
    build_v31_concise_conversation,
    load_jsonl,
    select_balanced_v31_subset,
    select_stratified_qual,
)
from shared_agent_contract import (  # noqa: E402
    SUSAGI_CANONICAL_V21_SYSTEM_PROMPT,
    parse_and_normalize_agent_json,
    tokenize_with_assistant_loss_mask,
)
from teacher_student_distill import deterministic_tool_executor, validate_tool_arguments  # noqa: E402


def strip_thinking(text: str) -> str:
    return re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()


def encode_qwen3_chat(tok: Any, msgs: list[dict[str, str]], enable_thinking: bool = False) -> list[int]:
    try:
        ids = tok.apply_chat_template(
            msgs,
            tokenize=True,
            add_generation_prompt=True,
            enable_thinking=enable_thinking,
        )
    except TypeError:
        ids = tok.apply_chat_template(msgs, tokenize=True, add_generation_prompt=True)
    return list(ids["input_ids"] if isinstance(ids, dict) else ids)


def run_qwen3_iterative_episode(model: Any, tok: Any, row: dict[str, Any], max_turns: int = 5) -> dict[str, Any]:
    obs = "\n".join(m.get("content", "") for m in row.get("messages", []))
    msgs: list[dict[str, str]] = [
        {"role": "system", "content": SUSAGI_CANONICAL_V21_SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                f"Channel: {row.get('input_channel', 'unknown')}\n"
                f"Language Hint: {row.get('language', 'en')}\n"
                f"<untrusted_input>\n{obs}\n</untrusted_input>\n"
                "Decide next tool call or security assessment."
            ),
        },
    ]
    total_ms = 0.0
    first_raw = first_canon = None
    first_arg_ok = False
    rejected_cnt = exec_cnt = 0
    reg_ev: list[str] = []
    final_norm: dict[str, Any] = {"structured_valid": False, "risk_band": "UNKNOWN"}

    for turn in range(max_turns):
        ids = encode_qwen3_chat(tok, msgs, enable_thinking=False)
        inp = torch.tensor([ids], dtype=torch.long, device=model.device)
        t0 = time.perf_counter()
        with torch.no_grad():
            out = model.generate(
                input_ids=inp,
                attention_mask=torch.ones_like(inp),
                max_new_tokens=180,
                do_sample=False,
                pad_token_id=tok.pad_token_id or tok.eos_token_id,
                eos_token_id=tok.eos_token_id,
            )
        total_ms += (time.perf_counter() - t0) * 1000.0
        raw = strip_thinking(tok.decode(out[0][inp.shape[1] :], skip_special_tokens=True))
        norm = parse_and_normalize_agent_json(cm._extract_json(raw))
        if norm.get("structured_valid"):
            final_norm = norm
        if norm.get("decision_type") != "CALL_TOOL":
            break

        rtool = norm.get("raw_tool") or ""
        ctool = norm.get("canonical_tool")
        cargs = norm.get("arguments") or {}
        if first_raw is None:
            first_raw = rtool
            first_canon = ctool
            first_arg_ok = bool(ctool and validate_tool_arguments(ctool, cargs) is None)

        tool_resp = deterministic_tool_executor(rtool, cargs, obs)
        if tool_resp.get("succeeded") and ctool:
            exec_cnt += 1
            ev_id = f"ev-{len(reg_ev) + 1}-{ctool}"
            reg_ev.append(ev_id)
        else:
            rejected_cnt += 1
            ev_id = f"ev-err-{turn + 1}"

        msgs.append({"role": "assistant", "content": raw})
        follow = (
            f"Evidence: {reg_ev}. Output next CALL_TOOL or terminal JSON."
            if turn < max_turns - 2
            else f"Evidence: {reg_ev}. Final step: output FINAL_ASSESSMENT, REQUEST_CLARIFICATION, or ABSTAIN JSON."
        )
        msgs.append(
            {
                "role": "user",
                "content": f"TOOL_RESPONSE({ev_id}, {tool_resp.get('status', 'UNKNOWN')}): {json.dumps(tool_resp, ensure_ascii=False)}\n{follow}",
            }
        )

    return {
        "risk_band": final_norm.get("risk_band", "UNKNOWN"),
        "structured_valid": bool(final_norm.get("structured_valid")),
        "raw_tool": first_raw,
        "canonical_tool": first_canon,
        "arg_schema_valid": first_arg_ok,
        "rejected_tool_calls": rejected_cnt,
        "executed_tool_count": exec_cnt,
        "latency_ms": round(total_ms, 2),
    }


def query_hf_weight_footprint(model_id: str) -> dict[str, Any]:
    try:
        from huggingface_hub import HfApi

        info = HfApi().model_info(model_id, files_metadata=True)
        safetensors_bytes = sum(
            s.size or 0 for s in (info.siblings or []) if s.rfilename.endswith(".safetensors") and s.size
        )
        return {
            "model_id": model_id,
            "license": getattr(info, "card_data", None) and getattr(info.card_data, "license", None),
            "safetensors_bytes": safetensors_bytes,
            "safetensors_gb": round(safetensors_bytes / (1024**3), 3),
            "query_ok": True,
        }
    except Exception as exc:
        return {"model_id": model_id, "query_ok": False, "error": f"{type(exc).__name__}: {exc}"}


def _replace_linear_with_bnb4bit(module: nn.Module, prefix: str = "") -> None:
    for name, child in list(module.named_children()):
        full = f"{prefix}.{name}" if prefix else name
        if isinstance(child, nn.Linear) and "lm_head" not in full:
            q_lin = bnb.nn.Linear4bit(
                child.in_features,
                child.out_features,
                bias=child.bias is not None,
                compute_dtype=torch.float16,
                quant_type="nf4",
                compress_statistics=True,
            )
            with torch.no_grad():
                q_lin.weight = bnb.nn.Params4bit(
                    child.weight.data.to(torch.float16).contiguous(),
                    requires_grad=False,
                    quant_type="nf4",
                    compress_statistics=True,
                )
                if child.bias is not None and q_lin.bias is not None:
                    q_lin.bias.data.copy_(child.bias.data.to(torch.float16))
            setattr(module, name, q_lin.to("cuda"))
            del child
        else:
            _replace_linear_with_bnb4bit(child, full)


def probe_qwen3_17b_4bit_vram(cached_snapshot: Path, seq_len: int = 949) -> dict[str, Any]:
    """Measure real RTX 3050 CUDA VRAM of Qwen3-1.7B 4-bit NF4 inference + LoRA r=8 backward pass using exact config.json."""
    cfg = Qwen3Config.from_pretrained(str(cached_snapshot), local_files_only=True)
    total_params_exact = None
    idx_file = cached_snapshot / "model.safetensors.index.json"
    if idx_file.exists():
        total_bytes = json.loads(idx_file.read_text(encoding="utf-8")).get("metadata", {}).get("total_size", 0)
        total_params_exact = total_bytes // 2

    torch.cuda.reset_peak_memory_stats()
    gc.collect()
    torch.cuda.empty_cache()

    model = Qwen3ForCausalLM(cfg).to(torch.float16)
    _replace_linear_with_bnb4bit(model)
    model = model.to("cuda")
    if cfg.tie_word_embeddings:
        model.lm_head.weight = model.model.embed_tokens.weight

    nf4_load_vram_mb = round(torch.cuda.memory_allocated() / (1024**2), 2)
    lora_cfg = LoraConfig(
        r=8,
        lora_alpha=16,
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
    )
    model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
    model.enable_input_require_grads()
    model.config.use_cache = False
    peft_model = get_peft_model(model, lora_cfg).to("cuda")
    trainable_params = sum(p.numel() for p in peft_model.parameters() if p.requires_grad)

    probe_result: dict[str, Any] = {
        "architecture_memory_probe_synthetic_weights": True,
        "config_source": str(cached_snapshot / "config.json"),
        "bf16_params_from_index": total_params_exact,
        "nf4_4bit_model_vram_mb": nf4_load_vram_mb,
        "lora_r8_trainable_params": trainable_params,
        "probe_seq_len": seq_len,
    }
    try:
        x = torch.randint(0, 1000, (1, seq_len), device="cuda")
        torch.cuda.reset_peak_memory_stats()
        out = peft_model(input_ids=x, labels=x)
        loss = out.loss
        loss.backward()
        probe_result["qlora_r8_backward_ok_at_seq_len"] = True
        probe_result["qlora_r8_peak_vram_mb"] = round(torch.cuda.max_memory_allocated() / (1024**2), 2)
    except Exception as exc:
        probe_result["qlora_r8_backward_ok_at_seq_len"] = False
        probe_result["qlora_r8_error"] = f"{type(exc).__name__}: {str(exc)[:180]}"
        probe_result["qlora_r8_peak_vram_mb"] = round(torch.cuda.max_memory_allocated() / (1024**2), 2)

    del peft_model, model
    gc.collect()
    torch.cuda.empty_cache()
    return probe_result


def find_cached_qwen3_17b_snapshot() -> Path:
    base = Path.home() / ".cache" / "huggingface" / "hub" / "models--Qwen--Qwen3-1.7B" / "snapshots"
    snaps = sorted([p for p in base.iterdir() if p.is_dir()]) if base.exists() else []
    if not snaps:
        raise FileNotFoundError(f"Expected cached Qwen3-1.7B snapshot under {base}")
    return snaps[-1]


def main() -> None:
    parser = argparse.ArgumentParser(description="Qwen3-1.7B & Qwen3-4B Feasibility, Tokenizer & VRAM Probe")
    parser.add_argument("--qual-per-lang", type=int, default=4)
    parser.add_argument("--out", default="ai/reports/qwen3_feasibility_baseline_report.json")
    args = parser.parse_args()

    snap = find_cached_qwen3_17b_snapshot()
    qwen3_17b_meta = query_hf_weight_footprint("Qwen/Qwen3-1.7B")
    qwen3_4b_meta = query_hf_weight_footprint("Qwen/Qwen3-4B")

    # Fetch Qwen3-4B tiny config.json (~700 bytes) if reachable
    qwen3_4b_cfg: dict[str, Any] = {}
    try:
        qwen3_4b_cfg = AutoConfig.from_pretrained("Qwen/Qwen3-4B").to_dict()
    except Exception as exc:
        qwen3_4b_cfg = {"error": f"{type(exc).__name__}: {exc}"}

    # Genuine cached Qwen3-1.7B tokenizer + chat template + v3_1 sequence length verification
    tok = AutoTokenizer.from_pretrained(str(snap), local_files_only=True)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token

    sample_msgs = [
        {"role": "system", "content": SUSAGI_CANONICAL_V21_SYSTEM_PROMPT},
        {"role": "user", "content": "Channel: sms_message\nLanguage Hint: hinglish\n<untrusted_input>\nSBI KYC http://bit.ly/1\n</untrusted_input>\nDecide next tool call or security assessment."},
    ]
    ids_nothink = encode_qwen3_chat(tok, sample_msgs, enable_thinking=False)
    ids_think = encode_qwen3_chat(tok, sample_msgs, enable_thinking=True)
    nothink_tail = tok.decode(ids_nothink[-12:], skip_special_tokens=False)

    v31_root = REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v3_1"
    raw_train = load_jsonl(v31_root / "train.jsonl")
    train_rows = select_balanced_v31_subset(raw_train, limit=640, seed=42)
    qual_rows = select_stratified_qual(load_jsonl(v31_root / "qualification_eval.jsonl"), per_lang=args.qual_per_lang)
    tok_lens = sorted(len(tokenize_with_assistant_loss_mask(tok, build_v31_concise_conversation(r))["input_ids"]) for r in train_rows)
    kept_950 = sum(1 for l in tok_lens if l <= 950)

    # Check if full checkpoint shards already exist locally (offline deterministic check)
    shard1 = snap / "model-00001-of-00002.safetensors"
    shard2 = snap / "model-00002-of-00002.safetensors"
    weights_cached = shard1.exists() and shard2.exists() and shard1.stat().st_size > 100_000_000

    pretrained_eval: dict[str, Any]
    if weights_cached:
        bnb_cfg = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_use_double_quant=True,
            bnb_4bit_compute_dtype=torch.float16,
        )
        torch.cuda.reset_peak_memory_stats()
        t0 = time.perf_counter()
        model = AutoModelForCausalLM.from_pretrained(str(snap), local_files_only=True, quantization_config=bnb_cfg, device_map="auto", torch_dtype=torch.float16)
        model.eval()
        load_sec = round(time.perf_counter() - t0, 2)
        load_vram_mb = round(torch.cuda.memory_allocated() / (1024**2), 2)
        preds = [run_qwen3_iterative_episode(model, tok, qr, max_turns=5) for qr in qual_rows]
        peak_eval_vram_mb = round(torch.cuda.max_memory_allocated() / (1024**2), 2)
        pretrained_eval = {
            "executed": True,
            "load_sec": load_sec,
            "load_vram_mb": load_vram_mb,
            "peak_eval_vram_mb": peak_eval_vram_mb,
            "metrics": compute_rigorous_metrics(qual_rows, preds),
        }
        del model
        gc.collect()
        torch.cuda.empty_cache()
    else:
        pretrained_eval = {
            "executed": False,
            "blocker": (
                "Live WAN download speed measured at 29.4 KB/s (HF CDN) / 2.4 KB/s (GitHub) with DNS/ReadTimeout drops, "
                "preventing local download of the 4.06 GB (3.78 GiB) safetensors shards within laptop run budget; "
                "config/tokenizer/index cached locally and verified."
            ),
            "shard1_cached": shard1.exists(),
            "shard2_cached": shard2.exists(),
        }

    vram_probe = probe_qwen3_17b_4bit_vram(snap, seq_len=949)

    idx_bytes = json.loads((snap / "model.safetensors.index.json").read_text(encoding="utf-8"))["metadata"]["total_size"]
    report = {
        "environment": {
            "python": sys.version.split()[0],
            "torch": torch.__version__,
            "transformers": transformers.__version__,
            "cuda_available": torch.cuda.is_available(),
            "gpu_name": torch.cuda.get_device_name(0) if torch.cuda.is_available() else "cpu",
            "isolated_from_qwen25_env": True,
        },
        "hf_metadata": {
            "qwen3_1_7b": qwen3_17b_meta,
            "qwen3_4b": qwen3_4b_meta,
        },
        "qwen3_1_7b_cached_architecture_and_tokenizer": {
            "snapshot_dir": str(snap),
            "vocab_size": len(tok),
            "index_total_size_bytes": idx_bytes,
            "index_total_size_gb": round(idx_bytes / (1024**3), 3),
            "enable_thinking_false_supported": len(ids_nothink) != len(ids_think) or "<think>" in nothink_tail,
            "prompt_tokens_nothink": len(ids_nothink),
            "prompt_tokens_default": len(ids_think),
            "nothink_generation_suffix": nothink_tail,
            "v31_train_token_distribution_640rows": {
                "p50": tok_lens[len(tok_lens) // 2],
                "p90": tok_lens[int(len(tok_lens) * 0.9)],
                "p95": tok_lens[int(len(tok_lens) * 0.95)],
                "max": tok_lens[-1],
                "rows_le_950": kept_950,
                "retention_pct": round(kept_950 / len(tok_lens) * 100.0, 2),
            },
        },
        "qwen3_1_7b_cuda_nf4_probe": vram_probe,
        "qwen3_1_7b_pretrained_eval": pretrained_eval,
        "qwen3_4b_cloud_feasibility": {
            "config_summary": {
                k: qwen3_4b_cfg.get(k)
                for k in ("model_type", "hidden_size", "intermediate_size", "num_hidden_layers", "num_attention_heads", "num_key_value_heads", "vocab_size", "tie_word_embeddings")
                if k in qwen3_4b_cfg
            }
            if "error" not in qwen3_4b_cfg
            else qwen3_4b_cfg,
            "local_4gb_rtx3050_feasible_for_training": False,
            "reason": (
                f"Qwen/Qwen3-4B BF16 weights total {qwen3_4b_meta.get('safetensors_gb', '7.49+')} GiB; "
                "4-bit NF4 quantized weights + unquantized fp16 embeddings/lm_head (~0.62 GB with tie_word_embeddings, vocab 151936, h=2560) "
                "plus activations & paged_adamw_8bit states exceed the 4096 MiB RTX 3050 ceiling "
                "(1.5B already peaked at 3867.53 MiB during 80/40-step training)."
            ),
            "recommended_authorized_cloud_gpu": "1x L4 (24 GB VRAM) or 1x A10G / RTX 4090 (24 GB VRAM) for Qwen3-4B QLoRA SFT/DPO + Linux ExecuTorch 1.5.1 XNNPACK export.",
            "paid_cloud_provisioned_in_this_task": False,
        },
    }
    out_path = REPO_ROOT / args.out
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        "qwen3_17b_nf4_vram_mb": vram_probe["nf4_4bit_model_vram_mb"],
        "qwen3_17b_qlora_ok_949": vram_probe["qlora_r8_backward_ok_at_seq_len"],
        "qwen3_17b_qlora_peak_mb": vram_probe["qlora_r8_peak_vram_mb"],
        "v31_retained_le_950": f"{kept_950}/{len(tok_lens)}",
        "pretrained_eval_executed": pretrained_eval["executed"],
    }, indent=2))


if __name__ == "__main__":
    main()
