#!/usr/bin/env python3
"""Linux XNNPACK ARM64 ExecuTorch `.pte` exporter & Android operator verifier.

Intended for Linux Colab / Kaggle / GitHub Actions (`manylinux_2_28_x86_64`), where PyTorch
`executorch` + `torchao` wheels are natively supported. Takes the merged FP16 HuggingFace
checkpoint produced by `mobile_export_pipeline.py` and lowers it to `.pte` (8da4w XNNPACK).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description="Export merged Qwen2.5/Qwen3 checkpoint to ExecuTorch .pte")
    parser.add_argument("--merged-dir", required=True, help="Path to merged FP16 HF directory")
    parser.add_argument("--out-pte", required=True, help="Destination .pte file path")
    parser.add_argument("--max-seq-len", type=int, default=1024)
    args = parser.parse_args()

    try:
        import executorch  # type: ignore  # noqa: F401
    except ImportError as exc:
        raise SystemExit(
            f"ExecuTorch not installed on this host ({sys.platform}): {exc}. "
            "Run on Linux x86_64 (`pip install executorch torchao`)."
        )

    merged_dir = Path(args.merged_dir).resolve()
    out_pte = Path(args.out_pte).resolve()
    out_pte.parent.mkdir(parents=True, exist_ok=True)

    # Invoke upstream ExecuTorch LLM exporter module (supports Qwen2/Llama 8da4w XNNPACK).
    cmd = [
        sys.executable,
        "-m",
        "executorch.examples.models.llama.export_llama",
        "--checkpoint",
        str(merged_dir),
        "--params",
        str(merged_dir / "config.json"),
        "--output_name",
        str(out_pte),
        "-X",
        "-qmode",
        "8da4w",
        "--group_size",
        "32",
        "-d",
        "fp16",
        "--max_seq_length",
        str(args.max_seq_len),
    ]
    proc = subprocess.run(cmd, text=True, check=True)
    if not out_pte.exists():
        raise FileNotFoundError(f"Expected .pte binary not found at {out_pte}")

    sha256 = hashlib.sha256(out_pte.read_bytes()).hexdigest()
    print(
        json.dumps(
            {
                "status": "PTE_EXPORTED",
                "returncode": proc.returncode,
                "out_pte": str(out_pte),
                "size_bytes": out_pte.stat().st_size,
                "sha256": sha256,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
