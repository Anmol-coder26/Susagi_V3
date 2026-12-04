#!/usr/bin/env python3
"""Deterministic verification of assistant-only loss masking, split isolation, and zero trajectory truncation."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

from transformers import AutoTokenizer

sys.path.insert(0, str(Path(__file__).resolve().parent))
import harsh_qlora_train as qt  # noqa: E402


class HarshQloraMaskingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.dataset_root = qt.resolve_dataset_root(None)
        cls.tokenizer = AutoTokenizer.from_pretrained("Qwen/Qwen2.5-0.5B-Instruct", trust_remote_code=False)

    def test_splits_isolated_and_manifest_verified(self) -> None:
        report = qt.verify_manifests(self.dataset_root)
        self.assertTrue(report["susagi_cybersec_v1"]["verified"])
        self.assertTrue(report["sgi_agentic_v1"]["verified"])

        convs = qt.build_training_conversations(self.dataset_root, seed=42, agentic_repeat=1)
        self.assertEqual(len(convs), 1152 + 210)
        train_ids = {c["id"].split("#r")[0] for c in convs}
        held_out_ids: set[str] = set()
        for rel in (
            "susagi_cybersec_v1/val.jsonl",
            "susagi_cybersec_v1/test.jsonl",
            "sgi_agentic_v1/val.jsonl",
            "sgi_agentic_v1/test.jsonl",
            "sgi_agentic_v1/adversarial_eval.jsonl",
        ):
            for row in qt.load_jsonl(self.dataset_root / rel):
                held_out_ids.add(row["id"])
        self.assertTrue(train_ids.isdisjoint(held_out_ids))

    def test_assistant_only_loss_mask_and_zero_truncation(self) -> None:
        convs = qt.build_training_conversations(self.dataset_root, seed=42, agentic_repeat=1)
        ag = next(c for c in convs if c["source"] == "sgi_agentic_v1")
        tok_ag = qt.tokenize_with_assistant_loss_mask(self.tokenizer, ag["messages"])
        diag = qt.compute_masking_diagnostics(self.tokenizer, tok_ag)

        self.assertGreater(diag["trained_tokens"], 20)
        self.assertGreater(diag["masked_tokens"], 100)
        # Exactly 2 assistant spans in every multi-turn sgi_agentic_v1 example: CALL_TOOL and FINAL_ASSESSMENT/ABSTAIN
        self.assertEqual(len(diag["unmasked_assistant_spans"]), 2)
        self.assertIn('"decision": "CALL_TOOL"', diag["unmasked_assistant_spans"][0])
        self.assertIn('"risk_band":', diag["unmasked_assistant_spans"][1])

        # Verify TOOL_RESPONSE and <untrusted_input> never appear inside unmasked spans!
        combined_trained = "\n".join(diag["unmasked_assistant_spans"])
        self.assertNotIn("<untrusted_input>", combined_trained)
        self.assertNotIn("TOOL_RESPONSE", combined_trained)
        self.assertNotIn("AUTHORIZATION_DECISION", combined_trained)

        # Verify all training trajectories fit comfortably inside 1024 tokens with zero truncation
        max_len = max(
            len(qt.tokenize_with_assistant_loss_mask(self.tokenizer, c["messages"])["input_ids"])
            for c in convs
        )
        print(f"VERIFIED MAX TRAIN TOKENS = {max_len} (limit 1024), SAMPLE AGENTIC TRAINED TOKENS = {diag['trained_tokens']}/{diag['total_tokens']}")
        self.assertLessEqual(max_len, 1024)


if __name__ == "__main__":
    unittest.main()
