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

    def test_v33_recovery_isolation_and_contract_masking(self) -> None:
        v33_dir = qt.resolve_dataset_root(None) / "sgi_agentic_v3_3"
        if not (v33_dir / "manifest.json").exists():
            self.skipTest("sgi_agentic_v3_3 not present")
        repo_root = Path(__file__).resolve().parents[2]
        for p in (repo_root, repo_root / "ai" / "cloud", repo_root / "ai" / "research", repo_root / "ai" / "training"):
            if str(p) not in sys.path:
                sys.path.insert(0, str(p))
        import json as _json
        import shared_agent_contract as sc  # noqa: E402
        import run_directive010_recovery as r10  # noqa: E402

        manifest = _json.loads((v33_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["validation_summary"]["cross_split_family_overlap"], 0)
        self.assertEqual(manifest["validation_summary"]["near_duplicate_or_leak_hits"], 0)
        self.assertEqual(manifest["human_review_rubric"]["human_reviewed_count"], 0)

        train_rows = r10.load_jsonl(v33_dir / "train_recovery.jsonl")
        and_rows = r10.load_jsonl(v33_dir / "android_contract_train.jsonl")
        held_out = (
            {r["id"] for r in r10.load_jsonl(v33_dir / "locked_eval_v33.jsonl")}
            | {r["id"] for r in r10.load_jsonl(v33_dir / "android_contract_eval.jsonl")}
            | {r["id"] for r in r10.load_jsonl(v33_dir / "val_recovery.jsonl")}
        )
        self.assertTrue({r["id"] for r in train_rows}.isdisjoint(held_out))
        self.assertTrue({r["id"] for r in and_rows}.isdisjoint(held_out))

        # Verify assistant-only masking covers post-tool turns and Android envelope without truncation at 1360
        for row in train_rows[:12]:
            conv = r10.build_conversation(row, compact=False)
            enc = sc.tokenize_with_assistant_loss_mask(self.tokenizer, conv)
            diag = qt.compute_masking_diagnostics(self.tokenizer, enc)
            self.assertLessEqual(diag["total_tokens"], 1360)
            self.assertGreaterEqual(len(diag["unmasked_assistant_spans"]), 2)
            joined = "\n".join(diag["unmasked_assistant_spans"])
            self.assertNotIn("TOOL_RESPONSE", joined)
            self.assertNotIn("<untrusted_input>", joined)

        for row in and_rows[:8]:
            conv = [
                {"role": "system", "content": sc.ANDROID_TRUSTED_SYSTEM_PROMPT},
                {"role": "user", "content": row["user_payload"]},
                {"role": "assistant", "content": row["assistant_json"]},
            ]
            enc = sc.tokenize_with_assistant_loss_mask(self.tokenizer, conv)
            diag = qt.compute_masking_diagnostics(self.tokenizer, enc)
            self.assertLessEqual(diag["total_tokens"], 1360)
            self.assertEqual(len(diag["unmasked_assistant_spans"]), 1)
            self.assertNotIn("<allowed_tools>", diag["unmasked_assistant_spans"][0])


if __name__ == "__main__":
    unittest.main()
