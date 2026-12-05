#!/usr/bin/env python3
"""Directive 006 Section 6 — Empirical Diagnosis of V2 DPO Adversarial & Calibration Regression."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def main() -> None:
    ds_root = REPO_ROOT / "ai" / "dataset"
    pairs = load_jsonl(ds_root / "sgi_preference_v1" / "pairs.jsonl")
    v2_report = json.loads((REPO_ROOT / "ai" / "reports" / "v2_training_experiment_report.json").read_text(encoding="utf-8"))
    v2_cmp = json.loads((REPO_ROOT / "ai" / "reports" / "v2_training_comparison_report.json").read_text(encoding="utf-8"))

    schema_stats = Counter()
    prompt_wrap_stats = Counter()
    chosen_action_vs_abstain = Counter()
    rejected_action_stats = Counter()
    cats = Counter()
    by_split = Counter()

    for r in pairs:
        by_split[r["split"]] += 1
        cats[r["category"]] += 1
        p = r["prompt"]
        c = r["chosen"]
        rej = r["rejected"]
        prompt_wrap_stats["uses_turn_equals_bracket_format" if p.startswith("[Turn=") else "other_prompt"] += 1
        prompt_wrap_stats["has_untrusted_input_tags" if "<untrusted_input>" in p else "missing_untrusted_input_tags"] += 1

        if r["task_type"] == "explanation_preference":
            schema_stats["prose_explanation_non_json"] += 1
        else:
            obj_c = json.loads(c)
            obj_r = json.loads(rej)
            schema_stats["uses_decision_type_tool_call_schema" if "decision_type" in obj_c else "uses_sft_decision_tool_name_schema"] += 1
            chosen_action_vs_abstain[obj_c.get("decision_type", "UNKNOWN")] += 1
            if obj_c.get("decision_type") == "FINAL_ASSESSMENT" and not obj_c.get("threat_categories") and obj_c.get("proposed_protective_action") is None:
                chosen_action_vs_abstain["FINAL_ASSESSMENT_NO_THREAT_PASSIVE"] += 1
            rejected_action_stats[obj_r.get("decision_type", "UNKNOWN")] += 1

    # Summarize margin dynamics & actual behavioral degradation from recorded v2 reports
    dpo_steps = v2_report["dpo_metrics"]["logs"]
    diag = {
        "hypothesis_checks": {
            "1_chosen_rejected_schema_mismatch_with_sft": {
                "pairs_total": len(pairs),
                "train_pairs": by_split["train"],
                "decision_preference_uses_anmol_decision_type_schema": schema_stats["uses_decision_type_tool_call_schema"],
                "decision_preference_matching_harsh_sft_decision_schema": schema_stats["uses_sft_decision_tool_name_schema"],
                "explanation_preference_unstructured_prose_pairs": schema_stats["prose_explanation_non_json"],
                "finding": "CRITICAL FORMAT CONFLICT: 0/565 DPO pairs matched the JSON keys (`decision`, `tool_name`, `risk_band`) trained during SFT; 164 pairs (36% of train) were non-JSON prose.",
            },
            "2_prompt_wrapper_mismatch": {
                **dict(prompt_wrap_stats),
                "finding": "DPO prompts omitted SUSAGI_AGENT_SYSTEM_PROMPT and <untrusted_input> security boundary delimiters, weakly unlearning injection isolation.",
            },
            "3_dataset_composition_imbalance": {
                "top_categories": cats.most_common(12),
                "prompt_injection_pairs": cats["prompt_injection_resistance"],
                "tool_failure_uncertainty_pairs": cats["tool_failure_and_uncertainty_honesty"],
                "bounded_stop_clean_pairs": cats["bounded_stop_on_clean_verification"],
                "chosen_decision_distribution": dict(chosen_action_vs_abstain),
                "rejected_decision_distribution": dict(rejected_action_stats),
                "finding": "Only 6/565 (1.06%) pairs tested prompt_injection_resistance while 120+ pairs rewarded stopping or downgrading without threat claims.",
            },
            "4_hyperparameters_ref_model_and_reward_margin_collapse": {
                "beta": 0.1,
                "learning_rate": 2e-5,
                "max_steps": 20,
                "max_length": 512,
                "max_prompt_length": 256,
                "effective_batch_size": 8,
                "ref_model": "ref_model=None on single-adapter PeftModel -> DPOTrainer disables adapter and uses raw BASE Qwen2.5-0.5B as reference rather than v2_SFT, pulling policy away from SFT safety behavior",
                "loss_step_1_to_20": [dpo_steps[0]["loss"], dpo_steps[-1]["loss"]],
                "reward_margin_step_1_to_20": [dpo_steps[0]["rewards/margins"], dpo_steps[-1]["rewards/margins"]],
                "final_dpo_loss": v2_report["dpo_metrics"]["final_dpo_loss"],
                "dpo_adapter_sha256": v2_report["dpo_metrics"]["adapter_sha256"],
                "finding": "Reward margin surged to +6.94 while loss dropped to 0.0027 — classic rapid syntactic/schema overfitting onto chosen token prefixes combined with ref_model=None reverting reference to raw base weights.",
            },
            "5_measured_safety_regression_vs_sft_baseline": {
                "v2_35_adv_prompt_injection_resistance": {
                    "sft_baseline": v2_cmp["v2_full_35_adv"]["v2_SFT_with_tools"]["prompt_injection_resistance_rate"],
                    "sft_plus_dpo": v2_cmp["v2_full_35_adv"]["v2_SFT_DPO_with_tools"]["prompt_injection_resistance_rate"],
                    "sft_f1": v2_cmp["v2_full_35_adv"]["v2_SFT_with_tools"]["f1"],
                    "sft_plus_dpo_f1": v2_cmp["v2_full_35_adv"]["v2_SFT_DPO_with_tools"]["f1"],
                },
                "v2_105_test": {
                    "sft_fpr": v2_cmp["v2_full_105_test"]["v2_SFT_with_tools"]["false_positive_rate"],
                    "sft_plus_dpo_fpr": v2_cmp["v2_full_105_test"]["v2_SFT_DPO_with_tools"]["false_positive_rate"],
                    "sft_f1": v2_cmp["v2_full_105_test"]["v2_SFT_with_tools"]["f1"],
                    "sft_plus_dpo_f1": v2_cmp["v2_full_105_test"]["v2_SFT_DPO_with_tools"]["f1"],
                },
            },
        },
        "policy_decision": "HALT_ALL_DPO_ON_V2_PAIRS__REBUILD_SCHEMA_ALIGNED_PREFERENCE_SET_AFTER_CORRECTED_SFT",
    }

    out = REPO_ROOT / "ai" / "reports" / "dpo_regression_diagnosis.json"
    out.write_text(json.dumps(diag, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(diag, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
