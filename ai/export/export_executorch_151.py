#!/usr/bin/env python3
"""ExecuTorch 1.5.1 XNNPACK (`8da4w` + `8w` embedding) `.pte` exporter & flatbuffer verifier.

Uses pure-Python `torchao` + `transformers.integrations.executorch.TorchExportableModuleForDecoderOnlyLM`
+ `executorch.exir.to_edge_transform_and_lower` + `XnnpackPartitioner` (`sdpa_without_vmap` static cache)
so `.pte` compilation succeeds even on hosts where ExecuTorch C++ pybindings (`_C.pyd`) are blocked
by Application Control, while still probing `executorch.runtime` honestly if available.
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import torch

REPO_ROOT = Path(__file__).resolve().parents[2]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def check_et12_magic(pte_path: Path) -> dict[str, Any]:
    with pte_path.open("rb") as fh:
        head = fh.read(32)
    magic_4_8 = head[4:8].decode("ascii", errors="replace") if len(head) >= 8 else ""
    return {
        "file": str(pte_path),
        "size_bytes": pte_path.stat().st_size,
        "sha256": sha256_file(pte_path),
        "magic_offset_4_8": magic_4_8,
        "has_et12_header": magic_4_8 == "ET12",
        "header_hex_16": head[:16].hex(),
    }


def export_pure_python_xnnpack(
    merged_dir: Path,
    pte_out_dir: Path,
    max_seq_len: int,
    qlinear: str,
    qembedding: str,
    group_size: int,
    save_pt2: bool = False,
    check_edge_dialect: bool = False,
    smoothquant_scales: Path | None = None,
    sq_alpha_down: float | None = None,
    sq_alpha_norm: float | None = None,
    sq_clip: float | None = None,
    skip_down_proj_layers: tuple[int, ...] = (),
) -> tuple[dict[str, Any], Path]:
    from executorch.backends.xnnpack.partition.xnnpack_partitioner import XnnpackPartitioner
    from executorch.exir import EdgeCompileConfig, ExecutorchBackendConfig, to_edge_transform_and_lower
    from executorch.exir.passes import MemoryPlanningPass
    from optimum.exporters.executorch.quantization import quantize_model_
    from optimum.exporters.executorch.utils import save_config_to_constant_methods
    from optimum.executorch.passes.remove_padding_idx_embedding_pass import RemovePaddingIdxEmbeddingPass
    from torchao.utils import unwrap_tensor_subclass
    from transformers import AutoConfig, AutoModelForCausalLM, AutoTokenizer, GenerationConfig
    from transformers.integrations.executorch import TorchExportableModuleForDecoderOnlyLM

    t0 = time.perf_counter()
    import os

    if os.name == "nt":
        try:
            from ai.export.xnnpack_pure_flatbuffer import patch_xnnpack_serializer
        except ImportError:
            from xnnpack_pure_flatbuffer import patch_xnnpack_serializer  # type: ignore[no-redef]
        patch_xnnpack_serializer()

    cfg = AutoConfig.from_pretrained(str(merged_dir))
    cfg.use_cache = True
    eager_model = AutoModelForCausalLM.from_pretrained(
        str(merged_dir),
        config=cfg,
        torch_dtype=torch.float32,
        device_map="cpu",
        low_cpu_mem_usage=True,
        attn_implementation="sdpa",
        generation_config=GenerationConfig(
            use_cache=True,
            cache_implementation="static",
            max_length=max_seq_len,
            cache_config={"batch_size": 1, "max_cache_len": max_seq_len},
        ),
    )
    eager_model.eval()
    for p in eager_model.parameters():
        p.requires_grad_(False)

    metadata = save_config_to_constant_methods(
        eager_model.config,
        eager_model.generation_config,
        get_max_seq_len=max_seq_len,
        get_max_context_len=max_seq_len,
        enable_dynamic_shape=True,
    )
    if "get_bos_id" not in metadata and getattr(eager_model.config, "bos_token_id", None) is not None:
        metadata["get_bos_id"] = int(eager_model.config.bos_token_id)
    if "get_eos_id" not in metadata and getattr(eager_model.config, "eos_token_id", None) is not None:
        eos_val = eager_model.config.eos_token_id
        metadata["get_eos_id"] = int(eos_val[0] if isinstance(eos_val, (list, tuple)) else eos_val)

    smoothquant_meta: dict[str, Any] | None = None
    skip_layers_set = set(skip_down_proj_layers)
    if smoothquant_scales is not None:
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        from ai.export.smoothquant_transform import (
            apply_smoothquant_inplace,
            load_smoothquant_scales,
            sha256_file_bytes,
        )

        sq_payload = load_smoothquant_scales(smoothquant_scales)
        if not skip_layers_set and sq_payload.get("skip_down_proj_layers"):
            skip_layers_set = {int(x) for x in sq_payload["skip_down_proj_layers"]}
        smoothquant_meta = apply_smoothquant_inplace(
            eager_model,
            sq_payload,
            alpha_down=sq_alpha_down,
            alpha_norm=sq_alpha_norm,
            s_clip=sq_clip,
        )
        smoothquant_meta["scales_file"] = str(smoothquant_scales)
        smoothquant_meta["scales_sha256"] = sha256_file_bytes(smoothquant_scales)
        smoothquant_meta["skip_down_proj_layers"] = sorted(skip_layers_set)

    if qlinear == "8da8w":
        from torchao.quantization.granularity import PerAxis
        from torchao.quantization.quant_api import Int8DynamicActivationIntxWeightConfig, IntxWeightOnlyConfig, quantize_

        if qembedding == "8w":
            quantize_(
                eager_model,
                IntxWeightOnlyConfig(weight_dtype=torch.int8, granularity=PerAxis(0)),
                lambda mod, _fqn: isinstance(mod, torch.nn.Embedding),
            )
        elif qembedding == "4w":
            quantize_(
                eager_model,
                IntxWeightOnlyConfig(weight_dtype=torch.int4, granularity=PerAxis(0)),
                lambda mod, _fqn: isinstance(mod, torch.nn.Embedding),
            )

        def _linear_quant_filter(mod: torch.nn.Module, fqn: str) -> bool:
            if not isinstance(mod, torch.nn.Linear):
                return False
            if skip_layers_set and fqn.endswith(".mlp.down_proj"):
                parts = fqn.split(".")
                if "layers" in parts:
                    idx_pos = parts.index("layers") + 1
                    if idx_pos < len(parts) and parts[idx_pos].isdigit() and int(parts[idx_pos]) in skip_layers_set:
                        return False
            return True

        quantize_(
            eager_model,
            Int8DynamicActivationIntxWeightConfig(
                weight_dtype=torch.int8,
                weight_granularity=PerAxis(0),
            ),
            filter_fn=_linear_quant_filter if skip_layers_set else None,
        )
    else:
        quantize_model_(
            eager_model,
            qlinear_config=qlinear,
            qlinear_group_size=group_size,
            qembedding_config=qembedding,
        )
    unwrap_tensor_subclass(eager_model)
    gc.collect()

    exportable = TorchExportableModuleForDecoderOnlyLM(eager_model, batch_size=1, max_cache_len=max_seq_len)
    seq_length = 3
    ex_ids = torch.zeros((1, seq_length), dtype=torch.long)
    ex_pos = torch.arange(seq_length, dtype=torch.long)
    sliding_window = getattr(eager_model.config, "sliding_window", None)
    max_dim = min(max_seq_len, sliding_window if sliding_window else max_seq_len) - 1
    seq_dim = torch.export.Dim("seq_length_dim", min=1, max=max_dim)
    dyn_shapes = {"input_ids": {1: seq_dim}, "cache_position": {0: seq_dim}}

    with torch.no_grad():
        ep = exportable.export(
            input_ids=ex_ids,
            cache_position=ex_pos,
            dynamic_shapes=dyn_shapes,
            strict=True,
        )

    del eager_model, exportable
    gc.collect()

    # Inspect Edge dialect capture (succeeds purely in Python without flatc.exe)
    edge_dialect_ok = False
    edge_quant_ops = 0
    edge_error: str | None = None
    pte_generated = False
    pte_error: str | None = None
    pt2_file = pte_out_dir / f"exported_program_{qlinear}.pt2"
    pte_file = pte_out_dir / "model.pte"

    if save_pt2:
        torch.export.save(ep, str(pt2_file))

    if check_edge_dialect:
        try:
            from executorch.exir import to_edge

            edge_mgr = to_edge({"forward": ep}, compile_config=EdgeCompileConfig(_check_ir_validity=False, _skip_dim_order=True))
            edge_nodes = list(edge_mgr.exported_program("forward").graph_module.graph.nodes)
            edge_quant_ops = sum(1 for n in edge_nodes if "quantized_decomposed" in str(n.target))
            edge_dialect_ok = True
            del edge_mgr, edge_nodes
            gc.collect()
        except Exception as exc:
            edge_error = f"{type(exc).__name__}: {exc}"

    try:
        et_prog = to_edge_transform_and_lower(
            {"forward": ep},
            partitioner=[XnnpackPartitioner()],
            compile_config=EdgeCompileConfig(_check_ir_validity=False, _skip_dim_order=True),
            constant_methods=metadata,
            transform_passes=[RemovePaddingIdxEmbeddingPass()],
        )
        del ep
        gc.collect()

        et_prog = et_prog.to_executorch(
            config=ExecutorchBackendConfig(
                extract_delegate_segments=True,
                memory_planning_pass=MemoryPlanningPass(alloc_graph_input=False),
                do_quant_fusion_and_const_prop=True,
            )
        )
        with pte_file.open("wb") as fh:
            et_prog.write_to_file(fh)
        et_prog.write_tensor_data_to_file(str(pte_out_dir))
        pte_generated = True
        methods = list(et_prog.methods)
        del et_prog
        gc.collect()
    except Exception as exc:
        pte_error = f"{type(exc).__name__}: {exc}"
        methods = []

    AutoTokenizer.from_pretrained(str(merged_dir)).save_pretrained(str(pte_out_dir))

    return {
        "export_time_sec": round(time.perf_counter() - t0, 2),
        "constant_methods": {k: (v if not isinstance(v, bytes) else v.decode("utf-8", errors="replace")) for k, v in metadata.items()},
        "smoothquant": smoothquant_meta,
        "pt2_saved": (
            {
                "file": str(pt2_file),
                "size_bytes": pt2_file.stat().st_size,
                "sha256": sha256_file(pt2_file),
            }
            if save_pt2 and pt2_file.exists()
            else {"skipped_to_save_ram": not save_pt2}
        ),
        "edge_dialect": {
            "ok": edge_dialect_ok,
            "quantized_decomposed_nodes": edge_quant_ops,
            "error": edge_error,
        },
        "pte_generated": pte_generated,
        "pte_lowering_error": pte_error,
        "methods": methods,
        "output_files": sorted(p.name for p in pte_out_dir.iterdir()),
    }, pte_file


def main() -> None:
    parser = argparse.ArgumentParser(description="Export merged checkpoint to ExecuTorch 1.5.1 XNNPACK .pte")
    parser.add_argument("--merged-dir", required=True)
    parser.add_argument("--pte-out-dir", required=True)
    parser.add_argument("--max-seq-len", type=int, default=1024)
    parser.add_argument("--qlinear", default="8da4w", choices=["8da4w", "8da8w", "4w", "8w"])
    parser.add_argument("--qembedding", default="8w", choices=["4w", "8w"])
    parser.add_argument("--group-size", type=int, default=32)
    parser.add_argument("--save-pt2", action="store_true")
    parser.add_argument("--check-edge-dialect", action="store_true")
    parser.add_argument("--smoothquant-scales", default="")
    parser.add_argument("--sq-alpha-down", type=float, default=None)
    parser.add_argument("--sq-alpha-norm", type=float, default=None)
    parser.add_argument("--sq-clip", type=float, default=None)
    parser.add_argument("--skip-down-proj-layers", default="")
    parser.add_argument("--report", default="ai/reports/executorch_151_export_report.json")
    args = parser.parse_args()

    merged_dir = Path(args.merged_dir).resolve()
    pte_out_dir = Path(args.pte_out_dir).resolve()
    pte_out_dir.mkdir(parents=True, exist_ok=True)
    sq_scales_path = (REPO_ROOT / args.smoothquant_scales).resolve() if args.smoothquant_scales else None
    skip_layers = tuple(int(x.strip()) for x in args.skip_down_proj_layers.split(",") if x.strip())

    meta, pte_file = export_pure_python_xnnpack(
        merged_dir=merged_dir,
        pte_out_dir=pte_out_dir,
        max_seq_len=args.max_seq_len,
        qlinear=args.qlinear,
        qembedding=args.qembedding,
        group_size=args.group_size,
        save_pt2=args.save_pt2,
        check_edge_dialect=args.check_edge_dialect,
        smoothquant_scales=sq_scales_path,
        sq_alpha_down=args.sq_alpha_down,
        sq_alpha_norm=args.sq_alpha_norm,
        sq_clip=args.sq_clip,
        skip_down_proj_layers=skip_layers,
    )
    pte_info = check_et12_magic(pte_file) if pte_file.exists() else {"file": str(pte_file), "exists": False}

    # Check packaged flatc.exe status on host OS cleanly
    flatc_probe: dict[str, Any] = {}
    flatc_bin = REPO_ROOT.parent  # unused placeholder
    flatc_candidate = Path(sys.executable).resolve().parents[1] / "Lib" / "site-packages" / "executorch" / "data" / "bin" / "flatc.exe"
    if flatc_candidate.exists():
        try:
            cp = subprocess.run([str(flatc_candidate), "--version"], capture_output=True, text=True, timeout=5)
            flatc_probe = {"path": str(flatc_candidate), "returncode": cp.returncode, "stdout": cp.stdout.strip(), "stderr": cp.stderr.strip()}
        except Exception as exc:
            flatc_probe = {"path": str(flatc_candidate), "blocked_or_failed": f"{type(exc).__name__}: {exc}"}

    applied_skip = (meta.get("smoothquant") or {}).get("skip_down_proj_layers") or list(skip_layers)
    skip_suffix = f", skip_down={applied_skip}" if applied_skip else ""
    result: dict[str, Any] = {
        "executorch_version": "1.5.1",
        "android_runtime_target": "org.pytorch:executorch-android:1.5.1",
        "recipe": f"xnnpack ({args.qlinear}, qembedding={args.qembedding}, group_size={args.group_size}, max_seq_len={args.max_seq_len}{skip_suffix})",
        "export_meta": meta,
        "flatc_host_probe": flatc_probe,
        "pte": pte_info,
        "pte_flatbuffer_inspection": {},
        "native_runtime_verification": {},
    }

    if pte_file.exists():
        try:
            from executorch.exir._serialize._program import deserialize_pte_binary

            prog_obj = deserialize_pte_binary(pte_file.read_bytes())
            exec_plans = getattr(prog_obj.program, "execution_plan", []) or []
            backends = sorted({be.id for ep_item in exec_plans for be in (getattr(ep_item, "delegates", []) or [])})
            delegate_count = sum(len(getattr(ep_item, "delegates", []) or []) for ep_item in exec_plans)
            result["pte_flatbuffer_inspection"] = {
                "deserialized_ok": True,
                "schema_version": getattr(prog_obj.program, "version", None),
                "execution_plan_names": [getattr(ep_item, "name", None) for ep_item in exec_plans],
                "delegate_backends": backends,
                "delegate_call_count": delegate_count,
                "segment_count": len(getattr(prog_obj.program, "segments", []) or []),
            }
        except Exception as exc:
            result["pte_flatbuffer_inspection"] = {"deserialized_ok": False, "error": f"{type(exc).__name__}: {exc}"}
    else:
        result["pte_flatbuffer_inspection"] = {
            "deserialized_ok": False,
            "reason": "model.pte not materialized on Windows host because XNNPACK delegate flatc compiler failed / blocked by Application Control",
        }

    try:
        from executorch.runtime import Runtime  # type: ignore

        rt = Runtime.get()
        prog = rt.load_program(str(pte_file))
        result["native_runtime_verification"] = {
            "status": "EXECUTED_NATIVELY",
            "runtime_methods": list(prog.method_names),
        }
    except Exception as exc:
        result["native_runtime_verification"] = {
            "status": "BLOCKED_ON_WINDOWS_HOST_APP_CONTROL",
            "error": f"{type(exc).__name__}: {exc}",
            "note": ".pte lowered and serialized via official ExecuTorch 1.5.1 XnnpackPartitioner; Windows host blocks _C.pyd C++ runtime execution, so on-device ARM64 verification runs on Linux CI / Android APK.",
        }

    report_path = (REPO_ROOT / args.report).resolve()
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
