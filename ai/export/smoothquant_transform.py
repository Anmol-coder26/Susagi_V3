#!/usr/bin/env python3
"""Lossless SmoothQuant pre-conditioning for Qwen2.5 RMSNorm + SwiGLU architectures.

Migrates per-channel activation outlier spikes (measured strictly from training-split
examples) into downstream linear weights via mathematically exact diagonal re-scaling:
  1. `layer.mlp.up_proj` /= s_down; `layer.mlp.down_proj` *= s_down
  2. `layer.input_layernorm.weight` /= s_attn; `q/k/v_proj.weight` *= s_attn
  3. `layer.post_attention_layernorm.weight` /= s_mlp; `gate/up_proj.weight` *= s_mlp
"""

from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path
from typing import Any

import torch
import torch.nn as nn


def load_smoothquant_scales(scales_path: Path) -> dict[str, Any]:
    """Load plain `.json` or `.json.gz` SmoothQuant channel_max statistics."""
    if scales_path.suffix == ".gz":
        with gzip.open(scales_path, "rt", encoding="utf-8") as fh:
            return json.load(fh)
    return json.loads(scales_path.read_text(encoding="utf-8"))


def sha256_file_bytes(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def apply_smoothquant_inplace(
    model: nn.Module,
    scales_payload: dict[str, Any],
    alpha_down: float | None = None,
    alpha_norm: float | None = None,
    s_clip: float | None = None,
) -> dict[str, Any]:
    """Fold SmoothQuant channel scales losslessly into Qwen2.5 RMSNorm & SwiGLU weights."""
    a_down = float(scales_payload.get("alpha_down", 0.5) if alpha_down is None else alpha_down)
    a_norm = float(scales_payload.get("alpha_norm", 0.5) if alpha_norm is None else alpha_norm)
    clip = float(scales_payload.get("s_clip", 32.0) if s_clip is None else s_clip)
    cmax_raw: dict[str, list[float]] = scales_payload["channel_max"]

    layers = model.model.layers
    down_transformed = 0
    norm_transformed = 0

    with torch.no_grad():
        for i, layer in enumerate(layers):
            prefix = f"model.layers.{i}"
            if a_down > 0.0 and f"{prefix}.mlp.down_proj" in cmax_raw:
                w_down = layer.mlp.down_proj.weight.data
                dev = w_down.device
                dt = w_down.dtype
                act_max = torch.tensor(cmax_raw[f"{prefix}.mlp.down_proj"], device=dev, dtype=torch.float32).clamp(min=1e-5)
                w_down_f = w_down.float()
                w_col_max = w_down_f.abs().amax(dim=0).clamp(min=1e-5)
                s = (act_max.pow(a_down) / w_col_max.pow(1.0 - a_down)).clamp(min=1.0 / clip, max=clip)
                layer.mlp.up_proj.weight.data.copy_((layer.mlp.up_proj.weight.data.float() / s.view(-1, 1)).to(dt))
                layer.mlp.down_proj.weight.data.copy_((w_down_f * s.view(1, -1)).to(dt))
                down_transformed += 1

            if a_norm > 0.0 and f"{prefix}.self_attn.q_proj" in cmax_raw and f"{prefix}.mlp.gate_proj" in cmax_raw:
                dev = layer.input_layernorm.weight.device
                dt = layer.input_layernorm.weight.dtype
                act_q = torch.tensor(cmax_raw[f"{prefix}.self_attn.q_proj"], device=dev, dtype=torch.float32).clamp(min=1e-5)
                w_qkv = torch.cat(
                    [
                        layer.self_attn.q_proj.weight.data.float(),
                        layer.self_attn.k_proj.weight.data.float(),
                        layer.self_attn.v_proj.weight.data.float(),
                    ],
                    dim=0,
                )
                w_cmax = w_qkv.abs().amax(dim=0).clamp(min=1e-5)
                s_attn = (act_q.pow(a_norm) / w_cmax.pow(1.0 - a_norm)).clamp(min=1.0 / clip, max=clip)
                layer.input_layernorm.weight.data.copy_((layer.input_layernorm.weight.data.float() / s_attn).to(dt))
                for proj in (layer.self_attn.q_proj, layer.self_attn.k_proj, layer.self_attn.v_proj):
                    proj.weight.data.copy_((proj.weight.data.float() * s_attn.view(1, -1)).to(proj.weight.dtype))

                act_g = torch.tensor(cmax_raw[f"{prefix}.mlp.gate_proj"], device=dev, dtype=torch.float32).clamp(min=1e-5)
                w_gu = torch.cat(
                    [
                        layer.mlp.gate_proj.weight.data.float(),
                        layer.mlp.up_proj.weight.data.float(),
                    ],
                    dim=0,
                )
                w_gu_max = w_gu.abs().amax(dim=0).clamp(min=1e-5)
                s_mlp = (act_g.pow(a_norm) / w_gu_max.pow(1.0 - a_norm)).clamp(min=1.0 / clip, max=clip)
                layer.post_attention_layernorm.weight.data.copy_(
                    (layer.post_attention_layernorm.weight.data.float() / s_mlp).to(dt)
                )
                for proj in (layer.mlp.gate_proj, layer.mlp.up_proj):
                    proj.weight.data.copy_((proj.weight.data.float() * s_mlp.view(1, -1)).to(proj.weight.dtype))
                norm_transformed += 1

    return {
        "calibration_source": scales_payload.get("calibration_source"),
        "calibration_sample_count": scales_payload.get("calibration_sample_count"),
        "alpha_down": a_down,
        "alpha_norm": a_norm,
        "s_clip": clip,
        "layers_swiglu_smoothed": down_transformed,
        "layers_rmsnorm_smoothed": norm_transformed,
    }
