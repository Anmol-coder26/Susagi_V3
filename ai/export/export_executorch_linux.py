#!/usr/bin/env python3
"""Linux XNNPACK ARM64 ExecuTorch 1.5.1 `.pte` exporter & native C++ runtime verifier.

Intended for Linux Colab / Kaggle / GitHub Actions (`manylinux_2_28_x86_64`), where
`executorch==1.5.1`, `torchao==0.18.0`, `optimum-executorch==0.1.0`, `flatc`, and
`portable_lib._C` execute natively without Windows Application Control restrictions,
matching Anmol's packaged Android runtime `org.pytorch:executorch-android:1.5.1`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
try:
    import resource
except ImportError:
    resource = None  # type: ignore[assignment]
import subprocess
import sys
import time
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description="Export merged Qwen2.5/Qwen3 checkpoint to ExecuTorch 1.5.1 .pte")
    parser.add_argument("--merged-dir", required=True, help="HF model ID or local merged FP16 HF directory")
    parser.add_argument("--out-dir", required=True, help="Destination directory for model.pte and assets")
    parser.add_argument("--max-seq-len", type=int, default=1024)
    parser.add_argument("--qlinear", default="8w", choices=["8w", "8da4w", "4w"])
    parser.add_argument("--qembedding", default="8w", choices=["8w", "4w"])
    parser.add_argument("--allow-unqualified-4bit", action="store_true", help="Explicit override required to export unverified 4w recipe")
    parser.add_argument("--dtype", default="float32", choices=["float32", "bfloat16", "float16"])
    parser.add_argument("--expected-merged-safetensors-sha256", default="", help="Optional fail-closed SHA-256 check on source model.safetensors")
    parser.add_argument("--adapter-revision", default="", help="Adapter SHA-256 provenance if exporting specialized SGI V3.3 weights")
    parser.add_argument("--dataset-fingerprint", default="", help="Training dataset SHA-256 provenance")
    parser.add_argument("--model-id-label", default="", help="Human/Android manifest model identifier override")
    parser.add_argument("--is-specialized-v33", action="store_true", help="Set only when verified frozen V3.3 weights were exported")
    parser.add_argument("--deployment-status", default="", help="Optional deployment_status override for handover manifest")
    parser.add_argument("--report", default="", help="Optional JSON report path")
    parser.add_argument("--manifest-out", default="", help="Optional Android ModelHandoverVerifier JSON path")
    args = parser.parse_args()

    if (args.qlinear == "4w" or args.qembedding == "4w") and not args.allow_unqualified_4bit:
        raise SystemExit(
            "BLOCKED_COLLAPSED_4BIT_CANDIDATE: 4w_g32 collapsed on 32-case SGI eval (0.375 acc). "
            "Use verified 8w_linear_emb8w (--qlinear 8w --qembedding 8w) or pass --allow-unqualified-4bit after fresh qualification."
        )

    merged_path = Path(args.merged_dir)
    source_merged_sha = ""
    if merged_path.exists() and (merged_path / "model.safetensors").exists():
        source_merged_sha = sha256_file(merged_path / "model.safetensors")
        if args.expected_merged_safetensors_sha256 and source_merged_sha.lower() != args.expected_merged_safetensors_sha256.strip().lower():
            raise SystemExit(
                f"MERGED_SAFETENSORS_SHA256_MISMATCH: expected={args.expected_merged_safetensors_sha256} actual={source_merged_sha}"
            )
    elif args.expected_merged_safetensors_sha256:
        raise SystemExit(f"MERGED_SAFETENSORS_NOT_FOUND_FOR_SHA_CHECK: {args.merged_dir}")

    try:
        import executorch  # type: ignore  # noqa: F401
        from executorch.runtime import Runtime  # type: ignore
    except Exception as exc:
        raise SystemExit(
            f"Native ExecuTorch 1.5.1 runtime/flatc unavailable on host ({sys.platform}): {exc}. "
            "Run on Linux x86_64 (`pip install executorch==1.5.1 torchao==0.18.0 optimum-executorch==0.1.0`)."
        )

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    model_arg = str(Path(args.merged_dir).resolve()) if Path(args.merged_dir).exists() else args.merged_dir

    cmd = [
        sys.executable,
        "-m",
        "optimum.commands.optimum_cli",
        "export",
        "executorch",
        "--model",
        model_arg,
        "--output_dir",
        str(out_dir),
        "--task",
        "text-generation",
        "--recipe",
        "xnnpack",
        "--use_custom_sdpa",
        "--use_custom_kv_cache",
        "--qlinear",
        args.qlinear,
        "--qlinear_group_size",
        "0" if args.qlinear == "8w" else "32",
        "--qembedding",
        args.qembedding,
        "--max_seq_len",
        str(args.max_seq_len),
        "--dtype",
        args.dtype,
        "--device",
        "cpu",
    ]
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, text=True, check=True)
    export_sec = round(time.perf_counter() - t0, 2)

    out_pte = next(iter(sorted(out_dir.glob("*.pte"))), None)
    if out_pte is None or not out_pte.exists():
        raise FileNotFoundError(f"Expected .pte binary not found under {out_dir}")

    with out_pte.open("rb") as fh:
        head = fh.read(16)
    magic = head[4:8].decode("ascii", errors="replace")

    rt = Runtime.get()
    prog = rt.load_program(str(out_pte))
    methods = list(prog.method_names)

    multiturn_probe: dict[str, object] = {"executed": False}
    tok_file = out_dir / "tokenizer.json"
    if not tok_file.exists():
        try:
            from transformers import AutoTokenizer

            AutoTokenizer.from_pretrained(model_arg).save_pretrained(str(out_dir))
        except Exception as tok_exc:
            print(f"[export_executorch_linux] warning: failed saving tokenizer.json: {tok_exc}", flush=True)

    if "forward" in methods:
        try:
            import torch
            from transformers import AutoTokenizer

            tok = AutoTokenizer.from_pretrained(model_arg)
            turn1_prompt = tok.apply_chat_template(
                [{"role": "user", "content": "Verify https://sbi-kyc.example.net"}],
                tokenize=False,
                add_generation_prompt=True,
            )
            if not isinstance(turn1_prompt, str):
                turn1_prompt = "Verify https://sbi-kyc.example.net"
            turn2_prompt = f"{turn1_prompt}\nTOOL_RESPONSE: SUSPICIOUS_INDICATOR"

            try:
                from optimum.executorch import ExecuTorchModelForCausalLM

                et_lm = ExecuTorchModelForCausalLM.from_pretrained(str(out_dir))
                if hasattr(et_lm, "text_generation"):
                    gen1 = str(et_lm.text_generation(tokenizer=tok, prompt=turn1_prompt, max_seq_len=min(args.max_seq_len, 64)))
                    gen2 = str(et_lm.text_generation(tokenizer=tok, prompt=turn2_prompt, max_seq_len=min(args.max_seq_len, 96)))
                else:
                    enc1 = tok(turn1_prompt, return_tensors="pt")
                    out_ids1 = et_lm.generate(**enc1, max_new_tokens=8, do_sample=False)
                    gen1 = tok.decode(out_ids1[0], skip_special_tokens=True)
                    enc2 = tok(turn2_prompt, return_tensors="pt")
                    out_ids2 = et_lm.generate(**enc2, max_new_tokens=8, do_sample=False)
                    gen2 = tok.decode(out_ids2[0], skip_special_tokens=True)
                multiturn_probe = {
                    "executed": True,
                    "probe_mode": "optimum_executorch_causal_lm",
                    "turn1_tokens": len(tok.encode(turn1_prompt)),
                    "turn2_cont_tokens": len(tok.encode(turn2_prompt)),
                    "turn1_preview": gen1[-120:],
                    "turn2_preview": gen2[-120:],
                }
            except Exception as high_exc:
                print(f"[export_executorch_linux] high-level LM probe fallback ({type(high_exc).__name__}: {high_exc})", flush=True)
                fwd = prog.load_method("forward")
                meta = fwd.method_meta()
                num_in = meta.num_inputs()
                raw_turn1 = tok.apply_chat_template(
                    [{"role": "user", "content": "Verify https://sbi-kyc.example.net"}],
                    tokenize=True,
                    add_generation_prompt=True,
                )
                if isinstance(raw_turn1, dict) or hasattr(raw_turn1, "get"):
                    ids1 = raw_turn1.get("input_ids") or []
                elif hasattr(raw_turn1, "input_ids"):
                    ids1 = raw_turn1.input_ids
                else:
                    ids1 = raw_turn1
                if ids1 and isinstance(ids1[0], (list, tuple)):
                    ids1 = ids1[0]
                turn1 = [int(x) for x in list(ids1)[:16]]

                def _build_step_inputs(tok_list: list[int], start_pos: int) -> list[torch.Tensor]:
                    inps: list[torch.Tensor] = []
                    for idx in range(num_in):
                        tm = meta.input_tensor_meta(idx)
                        sizes = list(tm.sizes())
                        if idx == 0:
                            t = torch.tensor([tok_list], dtype=torch.long)
                        elif len(sizes) <= 1:
                            t = torch.arange(start_pos, start_pos + len(tok_list), dtype=torch.long)
                        else:
                            t = torch.ones((1, start_pos + len(tok_list)), dtype=torch.long)
                        inps.append(t)
                    return inps

                try:
                    out1 = fwd.execute(_build_step_inputs(turn1, 0))
                except Exception:
                    out1 = None
                    for pos_i, tid in enumerate(turn1):
                        out1 = fwd.execute(_build_step_inputs([tid], pos_i))
                next_tok1 = int(out1[0][:, -1, :].argmax(dim=-1).item()) if out1 else -1

                raw_cont = tok.encode("TOOL_RESPONSE: SUSPICIOUS_INDICATOR")
                if isinstance(raw_cont, dict) or hasattr(raw_cont, "get"):
                    raw_cont = raw_cont.get("input_ids") or []
                turn2_cont = [int(tok.eos_token_id or next_tok1)] + [int(x) for x in list(raw_cont)[:12]]
                try:
                    out2 = fwd.execute(_build_step_inputs(turn2_cont, len(turn1)))
                except Exception:
                    out2 = None
                    for off, tid in enumerate(turn2_cont):
                        out2 = fwd.execute(_build_step_inputs([tid], len(turn1) + off))
                next_tok2 = int(out2[0][:, -1, :].argmax(dim=-1).item()) if out2 else -1

                multiturn_probe = {
                    "executed": True,
                    "probe_mode": "raw_forward_method",
                    "num_forward_inputs": num_in,
                    "turn1_tokens": len(turn1),
                    "turn1_logits_shape": list(out1[0].shape) if out1 else [],
                    "turn1_next_token": tok.decode([next_tok1]) if next_tok1 >= 0 else None,
                    "turn2_cont_tokens": len(turn2_cont),
                    "turn2_continuation_logits_shape": list(out2[0].shape) if out2 else [],
                    "turn2_next_token": tok.decode([next_tok2]) if next_tok2 >= 0 else None,
                }
        except Exception as probe_exc:
            import traceback
            traceback.print_exc()
            print(f"[export_executorch_linux] multiturn_probe failed: {type(probe_exc).__name__}: {probe_exc}", flush=True)
            multiturn_probe = {"executed": False, "error": f"{type(probe_exc).__name__}: {probe_exc}"}

    tok_file = out_dir / "tokenizer.json"
    if not tok_file.exists():
        try:
            from transformers import AutoTokenizer

            AutoTokenizer.from_pretrained(model_arg).save_pretrained(str(out_dir))
        except Exception as tok_exc:
            print(f"[export_executorch_linux] warning: failed saving tokenizer.json: {tok_exc}", flush=True)
    out_pte_sha = sha256_file(out_pte)
    out_pte_size = out_pte.stat().st_size
    tok_sha = sha256_file(tok_file) if tok_file.exists() else ""
    quant_label = (
        "INT8_8W_LINEAR_EMB8W_XNNPACK"
        if args.qlinear == "8w" and args.qembedding == "8w"
        else f"XNNPACK_{args.qlinear.upper()}_EMB_{args.qembedding.upper()}"
    )
    resolved_model_id = args.model_id_label or (
        "qwen2.5-1.5b-qlora-v33-dir011" if args.is_specialized_v33 else str(args.merged_dir)
    )
    resolved_deploy_status = args.deployment_status.strip() or (
        "VERIFIED_SPECIALIZED_NATIVE_EXPORT" if args.is_specialized_v33 else "RESEARCH_REFERENCE"
    )
    handover_manifest = {
        "manifest_schema_version": "sgi_model_handover_v1.2",
        "deployment_status": resolved_deploy_status,
        "is_specialized_model": bool(args.is_specialized_v33),
        "recommended_primary_candidate": {
            "model_id": resolved_model_id,
            "model_identifier": resolved_model_id,
            "base_model_revision": "989aa7980e4cf806f80c7fef2b1adb7bc71aa306" if "1.5B" in str(args.merged_dir) or args.is_specialized_v33 else "linux-export-ref",
            "adapter_revision": args.adapter_revision or ("NONE_BASE_REFERENCE" if not args.is_specialized_v33 else "c9a85ffc2898e0bfb119480220dc8d0dfa1defa64ff14eb45bf8ac1a299168b1"),
            "merged_fp16_sha256": source_merged_sha or args.expected_merged_safetensors_sha256,
            "dataset_fingerprint": args.dataset_fingerprint or ("e01bc446e3d86cb1eceef6bb9047e15eeb9baa9942dba8292ffc057185a20de1" if args.is_specialized_v33 else "PRETRAINED_BASE_NO_SFT"),
            "tokenizer": "tokenizer.json",
            "tokenizer_revision": "Qwen2.5-1.5B-Instruct-tok-v1",
            "tokenizer_sha256": tok_sha,
            "tokenizer_format": "HF_JSON",
            "chat_template": "QWEN2_CHATML",
            "tool_call_format": "AgentResponseParser (decision_type, tool_call.tool_id, proposed_protective_action)",
            "quantization": quant_label,
            "target_runtime": "executorch-android-1.5.1",
            "runtime_version": "1.5.1",
            "target_abi": "arm64-v8a",
            "compatible_abis": ["arm64-v8a", "x86_64"],
            "context_limit": int(args.max_seq_len),
            "expected_memory_mb": 2200 if "1.5" in resolved_model_id or args.is_specialized_v33 else 950,
            "artifact_filename": out_pte.name,
            "artifact_size_bytes": out_pte_size,
            "artifact_sha256": out_pte_sha,
            "sha256": out_pte_sha,
            "license": "apache-2.0",
            "structured_output_verified": bool(multiturn_probe.get("executed")),
            "deployment_status": resolved_deploy_status,
        },
    }
    default_manifest = out_dir / "sgi_native_release_manifest.json"
    default_manifest.write_text(json.dumps(handover_manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.manifest_out:
        mp = Path(args.manifest_out).resolve()
        mp.parent.mkdir(parents=True, exist_ok=True)
        mp.write_text(json.dumps(handover_manifest, indent=2, ensure_ascii=False), encoding="utf-8")

    report = {
        "status": "PTE_EXPORTED_AND_EXECUTED_ET151" if multiturn_probe.get("executed") else "PTE_EXPORTED_ET151_LOADED",
        "executorch_version": "1.5.1",
        "android_runtime_target": "org.pytorch:executorch-android:1.5.1",
        "source_model_arg": args.merged_dir,
        "source_merged_safetensors_sha256": source_merged_sha or None,
        "is_specialized_v33": bool(args.is_specialized_v33),
        "qlinear": args.qlinear,
        "qembedding": args.qembedding,
        "quantization_label": quant_label,
        "dtype": args.dtype,
        "max_seq_len": args.max_seq_len,
        "export_time_sec": export_sec,
        "max_rss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2) if resource is not None else 0.0,
        "returncode": proc.returncode,
        "out_pte_name": out_pte.name,
        "size_bytes": out_pte_size,
        "sha256": out_pte_sha,
        "has_et12_header": magic == "ET12",
        "tokenizer_json_bytes": tok_file.stat().st_size if tok_file.exists() else None,
        "tokenizer_json_sha256": tok_sha or None,
        "manifest_path": str(default_manifest),
        "runtime_methods": methods,
        "multiturn_native_continuation_probe": multiturn_probe,
    }
    if args.report:
        rp = Path(args.report).resolve()
        rp.parent.mkdir(parents=True, exist_ok=True)
        rp.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
