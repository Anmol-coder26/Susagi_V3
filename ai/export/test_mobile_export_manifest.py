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

    def test_handover_manifest_v1_and_24case_8da4w_eval(self) -> None:
        handover = json.loads((REPO_ROOT / "ai" / "reports" / "sgi_model_handover_manifest_v1.json").read_text(encoding="utf-8"))
        # Rejected/incomplete 0.5B models must NEVER appear as recommended_primary_candidate
        self.assertIsNone(handover["recommended_primary_candidate"])
        self.assertTrue(handover["deployment_status"].startswith("REJECTED"))
        self.assertEqual(handover["pending_cloud_target_contract"]["target_runtime"], "executorch-android-1.5.1")
        self.assertEqual(handover["pending_cloud_target_contract"]["status"], "EXPORT_INCOMPLETE")
        self.assertGreaterEqual(len(handover["rejected_candidates"]), 2)
        self.assertTrue(all(c["status"] == "REJECTED" for c in handover["rejected_candidates"]))
        self.assertEqual(handover["research_reference_candidates"][0]["status"], "RESEARCH_REFERENCE")
        self.assertEqual(handover["verified_rollback_baseline"]["status"], "VALIDATED_DEPLOYMENT_CANDIDATE")
        qeval = json.loads((REPO_ROOT / "ai" / "reports" / "quantized_8da4w_24case_eval.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(qeval["case_count"], 24)
        self.assertEqual(qeval["size_comparison"]["size_reduction_pct"], 28.31)


if __name__ == "__main__":
    unittest.main()
