#!/usr/bin/env python3
"""Calibrate SmoothQuant channel_max statistics strictly from training-split records."""

from __future__ import annotations

import argparse
import gzip
import json
import sys
from pathlib import Path

import torch
import torch.nn as nn
from transformers import AutoModelForCausalLM, AutoTokenizer

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "ai" / "research"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "cloud"))
from shared_agent_contract import ANDROID_TRUSTED_SYSTEM_PROMPT  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Calibrate SmoothQuant channel_max from train_v34.jsonl.")
    parser.add_argument("--model-dir", default="artifacts/merged/qwen2.5-1.5b-v34-dir014-qlora-fp16")
    parser.add_argument("--train-jsonl", default="ai/dataset/sgi_agentic_v3_4/train_v34.jsonl")
    parser.add_argument("--max-samples", type=int, default=48)
    parser.add_argument("--alpha-down", type=float, default=0.5)
    parser.add_argument("--alpha-norm", type=float, default=0.5)
    parser.add_argument("--s-clip", type=float, default=32.0)
    parser.add_argument("--all-android-train", action="store_true")
    parser.add_argument("--skip-down-proj-topk", type=int, default=0)
    parser.add_argument("--out", default="ai/export/v34_smoothquant_train_channel_max.json.gz")
    args = parser.parse_args()

    model_dir = (REPO_ROOT / args.model_dir).resolve()
    tok = AutoTokenizer.from_pretrained(str(model_dir), local_files_only=True)
    device = "cuda" if torch.cuda.is_available() else "cpu"
    dtype = torch.float16 if device == "cuda" else torch.float32
    model = AutoModelForCausalLM.from_pretrained(
        str(model_dir), torch_dtype=dtype, device_map=device, low_cpu_mem_usage=True, local_files_only=True
    ).eval()

    train_rows = [json.loads(l) for l in (REPO_ROOT / args.train_jsonl).read_text(encoding="utf-8").splitlines() if l.strip()]
    android_train = [r for r in train_rows if "user_payload" in r]
    if args.all_android_train:
        cal_prompts = [
            tok.apply_chat_template(
                [
                    {"role": "system", "content": ANDROID_TRUSTED_SYSTEM_PROMPT},
                    {"role": "user", "content": r["user_payload"]},
                ],
                tokenize=False,
                add_generation_prompt=True,
            )
            for r in android_train
        ]
    else:
        by_bucket: dict[tuple[str, str], list[dict]] = {}
        for r in android_train:
            dec = (
                "CLAR"
                if "REQUEST_CLARIFICATION" in r["assistant_json"]
                else ("BEN" if '"threat_categories": []' in r["assistant_json"] else "HIGH")
            )
            by_bucket.setdefault((r.get("language", "en"), dec), []).append(r)

        cal_prompts: list[str] = []
        for key in sorted(by_bucket.keys()):
            for r in by_bucket[key][:4]:
                msgs = [
                    {"role": "system", "content": ANDROID_TRUSTED_SYSTEM_PROMPT},
                    {"role": "user", "content": r["user_payload"]},
                ]
                cal_prompts.append(tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True))
        cal_prompts = cal_prompts[: args.max_samples]

    channel_max: dict[str, torch.Tensor] = {}
    hooks = []
    for name, mod in model.named_modules():
        if isinstance(mod, nn.Linear) and any(name.endswith(s) for s in (".down_proj", ".q_proj", ".gate_proj")):
            def make_hook(lname: str):
                def _h(_m, inp):
                    cmax = inp[0].detach().float().abs().amax(dim=(0, 1)).cpu()
                    channel_max[lname] = torch.maximum(channel_max[lname], cmax) if lname in channel_max else cmax
                return _h
            hooks.append(mod.register_forward_pre_hook(make_hook(name)))

    with torch.no_grad():
        for cp in cal_prompts:
            enc = tok(cp, return_tensors="pt", add_special_tokens=False, truncation=True, max_length=1024).to(device)
            _ = model(**enc)
    for h in hooks:
        h.remove()

    down_peaks = sorted(
        [(float(v.max()), int(k.split(".")[2])) for k, v in channel_max.items() if k.endswith(".down_proj")],
        reverse=True,
    )
    skip_layers = sorted([idx for _, idx in down_peaks[: args.skip_down_proj_topk]]) if args.skip_down_proj_topk > 0 else []
    skip_set = set(skip_layers)

    payload = {
        "calibration_source": args.train_jsonl,
        "calibration_sample_count": len(cal_prompts),
        "alpha_down": args.alpha_down,
        "alpha_norm": args.alpha_norm,
        "s_clip": args.s_clip,
        "skip_down_proj_layers": skip_layers,
        "down_proj_peaks": {str(idx): round(pk, 3) for pk, idx in down_peaks[:10]},
        "channel_max": {
            k: v.tolist()
            for k, v in channel_max.items()
            if not (skip_set and k.endswith(".down_proj") and int(k.split(".")[2]) in skip_set)
        },
    }
    out_path = (REPO_ROOT / args.out).resolve()
    with gzip.open(out_path, "wt", encoding="utf-8") as gz:
        json.dump(payload, gz)
    print(json.dumps({"ok": True, "samples": len(cal_prompts), "out": str(out_path), "bytes": out_path.stat().st_size}))


if __name__ == "__main__":
    main()
