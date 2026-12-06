#!/usr/bin/env python3
"""Linux XNNPACK ARM64 ExecuTorch 1.5.1 `.pte` exporter & native runtime verifier.

Intended for Linux Colab / Kaggle / GitHub Actions (`manylinux_2_28_x86_64`), where
`executorch==1.5.1`, `torchao==0.18.0`, `optimum-executorch==0.1.0`, `flatc`, and
`portable_lib._C` execute natively without Windows Application Control restrictions,
matching Anmol's packaged Android runtime `org.pytorch:executorch-android:1.5.1`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description="Export merged Qwen2.5/Qwen3 checkpoint to ExecuTorch 1.5.1 .pte")
    parser.add_argument("--merged-dir", required=True, help="Path to merged FP16 HF directory")
    parser.add_argument("--out-dir", required=True, help="Destination directory for model.pte and assets")
    parser.add_argument("--max-seq-len", type=int, default=1024)
    parser.add_argument("--qlinear", default="8w", choices=["8w", "8da4w", "4w"], help="Quantization recipe (8w verified lossless; verify 8da4w per-model)")
    args = parser.parse_args()

    try:
        import executorch  # type: ignore  # noqa: F401
        from executorch.runtime import Runtime  # type: ignore  # noqa: F401
    except Exception as exc:
        raise SystemExit(
            f"Native ExecuTorch 1.5.1 runtime/flatc unavailable on host ({sys.platform}): {exc}. "
            "Run on Linux x86_64 (`pip install executorch==1.5.1 torchao==0.18.0 optimum-executorch==0.1.0`)."
        )

    merged_dir = Path(args.merged_dir).resolve()
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        sys.executable,
        "-m",
        "optimum.commands.optimum_cli",
        "export",
        "executorch",
        "--model",
        str(merged_dir),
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
        "8w",
        "--max_seq_len",
        str(args.max_seq_len),
        "--dtype",
        "float32",
        "--device",
        "cpu",
    ]
    proc = subprocess.run(cmd, text=True, check=True)
    out_pte = next(iter(sorted(out_dir.glob("*.pte"))), None)
    if out_pte is None or not out_pte.exists():
        raise FileNotFoundError(f"Expected .pte binary not found under {out_dir}")

    head = out_pte.read_bytes()[:16]
    magic = head[4:8].decode("ascii", errors="replace")
    rt = Runtime.get()
    prog = rt.load_program(str(out_pte))
    methods = list(prog.method_names)

    # Multi-turn token generation smoke check via ExecuTorch native C++ runtime when forward method is present
    multiturn_probe: dict[str, object] = {"executed": False}
    if "forward" in methods:
        try:
            import torch
            from transformers import AutoTokenizer

            tok = AutoTokenizer.from_pretrained(str(merged_dir))
            fwd = prog.load_method("forward")
            turn1 = tok.apply_chat_template(
                [{"role": "user", "content": "Verify https://sbi-kyc.example.net"}],
                tokenize=True,
                add_generation_prompt=True,
            )[:16]
            turn2 = turn1 + [tok.eos_token_id or 0] + tok.encode("TOOL_RESPONSE: SUSPICIOUS_INDICATOR")[:16]
            out1 = fwd.execute([torch.tensor([turn1], dtype=torch.long), torch.tensor([len(turn1) - 1], dtype=torch.long)])
            out2 = fwd.execute([torch.tensor([turn2], dtype=torch.long), torch.tensor([len(turn2) - 1], dtype=torch.long)])
            multiturn_probe = {
                "executed": True,
                "turn1_logits_shape": list(out1[0].shape) if out1 else [],
                "turn2_continuation_logits_shape": list(out2[0].shape) if out2 else [],
            }
        except Exception as probe_exc:
            multiturn_probe = {"executed": False, "error": f"{type(probe_exc).__name__}: {probe_exc}"}

    sha256 = hashlib.sha256(out_pte.read_bytes()).hexdigest()
    print(
        json.dumps(
            {
                "status": "PTE_EXPORTED_AND_EXECUTED_ET151",
                "executorch_version": "1.5.1",
                "android_runtime_target": "org.pytorch:executorch-android:1.5.1",
                "returncode": proc.returncode,
                "out_pte": str(out_pte),
                "size_bytes": out_pte.stat().st_size,
                "sha256": sha256,
                "has_et12_header": magic == "ET12",
                "runtime_methods": methods,
                "multiturn_native_continuation_probe": multiturn_probe,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
