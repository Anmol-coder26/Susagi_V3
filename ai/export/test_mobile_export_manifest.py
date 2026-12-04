#!/usr/bin/env python3
"""Validate Section 17 ModelManifest and post-export verification integrity."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
REQUIRED_MANIFEST_KEYS = {
    "model_id",
    "base_model_revision",
    "adapter_revision",
    "dataset_version",
    "dataset_sha256",
    "training_config_id",
    "runtime",
    "runtime_version",
    "quantization",
    "target_abi",
    "context_limit",
    "chat_template",
    "tool_call_format",
    "artifact_size_bytes",
    "artifact_sha256",
    "tokenizer_sha256",
    "license",
    "evaluation_report",
    "artifact_location",
}


class ExportManifestTests(unittest.TestCase):
    def test_manifest_completeness_and_gate_integrity(self) -> None:
        manifest = json.loads((REPO_ROOT / "ai" / "reports" / "model_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(REQUIRED_MANIFEST_KEYS - set(manifest.keys()), set())
        self.assertEqual(len(manifest["adapter_revision"]), 64)
        self.assertEqual(len(manifest["tokenizer_sha256"]), 64)
        self.assertEqual(len(manifest["artifact_sha256"]["merged_fp16_safetensors"]), 64)
        self.assertGreater(manifest["artifact_size_bytes"]["merged_fp16_safetensors"], 100_000_000)

        verify = json.loads((REPO_ROOT / "ai" / "reports" / "export_verification_report.json").read_text(encoding="utf-8"))
        self.assertEqual(verify["gate_decisions"]["merged_fp16_fidelity_gate"], "PASSED")
        self.assertEqual(
            verify["post_merge_fp16_eval"]["valid_json_count"],
            verify["pre_merge_peft_eval"]["valid_json_count"],
        )
        # Ensure naive dynamic INT8 regression is honestly flagged as rejected rather than silently shipped.
        self.assertTrue(verify["gate_decisions"]["naive_dynamic_int8_gate"].startswith("REJECTED"))


if __name__ == "__main__":
    unittest.main()
