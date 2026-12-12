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
import resource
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
    parser.add_argument("--dtype", default="float32", choices=["float32", "bfloat16", "float16"])
    parser.add_argument("--report", default="", help="Optional JSON report path")
    args = parser.parse_args()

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
    if "forward" in methods:
        try:
            import torch
            from transformers import AutoTokenizer

            tok = AutoTokenizer.from_pretrained(model_arg)
            fwd = prog.load_method("forward")
            turn1 = tok.apply_chat_template(
                [{"role": "user", "content": "Verify https://sbi-kyc.example.net"}],
                tokenize=True,
                add_generation_prompt=True,
            )[:16]
            pos1 = torch.arange(len(turn1), dtype=torch.long)
            out1 = fwd.execute([torch.tensor([turn1], dtype=torch.long), pos1])
            next_tok1 = int(out1[0][:, -1, :].argmax(dim=-1).item()) if out1 else -1

            turn2_cont = [tok.eos_token_id or next_tok1] + tok.encode("TOOL_RESPONSE: SUSPICIOUS_INDICATOR")[:12]
            pos2 = torch.arange(len(turn1), len(turn1) + len(turn2_cont), dtype=torch.long)
            out2 = fwd.execute([torch.tensor([turn2_cont], dtype=torch.long), pos2])
            next_tok2 = int(out2[0][:, -1, :].argmax(dim=-1).item()) if out2 else -1

            multiturn_probe = {
                "executed": True,
                "turn1_tokens": len(turn1),
                "turn1_logits_shape": list(out1[0].shape) if out1 else [],
                "turn1_next_token": tok.decode([next_tok1]) if next_tok1 >= 0 else None,
                "turn2_cont_tokens": len(turn2_cont),
                "turn2_continuation_logits_shape": list(out2[0].shape) if out2 else [],
                "turn2_next_token": tok.decode([next_tok2]) if next_tok2 >= 0 else None,
            }
        except Exception as probe_exc:
            multiturn_probe = {"executed": False, "error": f"{type(probe_exc).__name__}: {probe_exc}"}

    tok_file = out_dir / "tokenizer.json"
    report = {
        "status": "PTE_EXPORTED_AND_EXECUTED_ET151" if multiturn_probe.get("executed") else "PTE_EXPORTED_ET151_LOADED",
        "executorch_version": "1.5.1",
        "android_runtime_target": "org.pytorch:executorch-android:1.5.1",
        "source_model_arg": args.merged_dir,
        "qlinear": args.qlinear,
        "qembedding": args.qembedding,
        "dtype": args.dtype,
        "max_seq_len": args.max_seq_len,
        "export_time_sec": export_sec,
        "max_rss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2),
        "returncode": proc.returncode,
        "out_pte_name": out_pte.name,
        "size_bytes": out_pte.stat().st_size,
        "sha256": sha256_file(out_pte),
        "has_et12_header": magic == "ET12",
        "tokenizer_json_bytes": tok_file.stat().st_size if tok_file.exists() else None,
        "tokenizer_json_sha256": sha256_file(tok_file) if tok_file.exists() else None,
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
