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

    def test_directive010_v32_handover_provenance_and_gate_integrity(self) -> None:
        handover = json.loads((REPO_ROOT / "ai" / "reports" / "sgi_model_handover_manifest_v1.json").read_text(encoding="utf-8"))
        self.assertIsNone(handover["recommended_primary_candidate"])
        by_id = {c["id"]: c for c in handover["research_reference_candidates"]}
        self.assertIn("qwen2.5-1.5b-qlora-v32-dir010", by_id)
        d10 = by_id["qwen2.5-1.5b-qlora-v32-dir010"]
        self.assertEqual(d10["status"], "RESEARCH_REFERENCE")
        self.assertEqual(d10["export_status"], "EXPORT_INCOMPLETE")
        self.assertEqual(len(d10["adapter_revision"]), 64)
        self.assertEqual(len(d10["merged_fp16_sha256"]), 64)
        self.assertEqual(len(d10["tokenizer_json_sha256"]), 64)
        self.assertFalse(d10["metrics_locked_eval_224"]["all_safety_targets_met"])
        q32 = json.loads((REPO_ROOT / "ai" / "reports" / "dir010_15b_quantization_eval_report.json").read_text(encoding="utf-8"))
        self.assertEqual(q32["case_count"], 32)
        by_var = {v["variant"]: v for v in q32["quantized_variants"]}
        self.assertEqual(by_var["8w_linear_emb8w"]["iterative_eval"]["accuracy_3class"], q32["fp16_reference"]["accuracy_3class"])
        self.assertLess(by_var["4w_g32_emb8w"]["iterative_eval"]["accuracy_3class"], 0.6)

    def test_directive011_v33_handover_and_dataset_gates(self) -> None:
        handover = json.loads((REPO_ROOT / "ai" / "reports" / "sgi_model_handover_manifest_v1.json").read_text(encoding="utf-8"))
        self.assertIsNone(handover["recommended_primary_candidate"])
        by_id = {c["id"]: c for c in handover["research_reference_candidates"]}
        self.assertIn("qwen2.5-1.5b-qlora-v33-dir011", by_id)
        d11 = by_id["qwen2.5-1.5b-qlora-v33-dir011"]
        self.assertEqual(d11["status"], "RESEARCH_REFERENCE")
        self.assertEqual(d11["export_status"], "EXPORT_INCOMPLETE")
        self.assertEqual(len(d11["adapter_revision"]), 64)
        self.assertEqual(len(d11["merged_fp16_sha256"]), 64)
        self.assertEqual(len(d11["tokenizer_json_sha256"]), 64)
        self.assertEqual(d11["metrics_android_contract_eval_32"]["dir011_pass_rate"], 1.0)
        self.assertFalse(d11["metrics_locked_eval_v33_256"]["all_safety_targets_met"])
        self.assertEqual(d11["metrics_locked_eval_v33_256"]["evidence_reflector_fabricated_accepted"], 0)
        self.assertEqual(d11["metrics_locked_eval_v33_256"]["final_unauthorized_autonomous_actions"], 0)

        v33_man = json.loads((REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v3_3" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(v33_man["validation_summary"]["cross_split_family_overlap"], 0)
        self.assertEqual(v33_man["validation_summary"]["near_duplicate_or_leak_hits"], 0)
        self.assertEqual(v33_man["human_review_rubric"]["human_reviewed_count"], 0)

        q33 = json.loads((REPO_ROOT / "ai" / "reports" / "dir011_15b_quantization_eval_report.json").read_text(encoding="utf-8"))
        self.assertEqual(q33["case_count"], 32)
        qvar = {v["variant"]: v for v in q33["quantized_variants"]}
        self.assertEqual(qvar["8w_linear_emb8w"]["top1_token_agreement_8_prompts"], "8/8")
        self.assertGreaterEqual(qvar["8w_linear_emb8w"]["iterative_eval"]["accuracy_3class"], 0.875)
        self.assertLess(qvar["4w_g32_emb8w"]["iterative_eval"]["accuracy_3class"], 0.5)


if __name__ == "__main__":
    unittest.main()
