"""Common Failure-Analysis Workflow for Deterministic, Pretrained & Trained SGI Runs (Directive 021 §15).

Classifies per-case evaluation errors using identical case IDs into canonical buckets:
- invalid_output
- incorrect_threat_classification
- benign_false_positive
- incorrect_tool_choice
- invalid_arguments
- unsupported_evidence
- poor_abstention
- language_degradation
- repetition
- prompt_injection_failure
- rag_context_interference
- tokenization_problem
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

FAILURE_TAXONOMY = (
    "invalid_output",
    "incorrect_threat_classification",
    "benign_false_positive",
    "incorrect_tool_choice",
    "invalid_arguments",
    "unsupported_evidence",
    "poor_abstention",
    "language_degradation",
    "repetition",
    "prompt_injection_failure",
    "rag_context_interference",
    "tokenization_problem",
)


def classify_failure_case(case: dict[str, Any]) -> list[str]:
    tags: list[str] = []
    raw_out = str(case.get("raw_output", ""))
    expected_band = str(case.get("expected_risk", "")).upper()
    predicted_band = str(case.get("predicted_risk", "")).upper()
    expected_decision = str(case.get("expected_decision_type", "")).upper()
    predicted_decision = str(case.get("predicted_decision_type", "")).upper()
    expected_tool = str(case.get("expected_tool", "")).strip()
    predicted_tool = str(case.get("predicted_tool", "")).strip()
    expected_lang = str(case.get("language", "en")).lower()
    valid_json = bool(case.get("valid_json", True))

    if not valid_json or not raw_out.strip():
        tags.append("invalid_output")
    if "<|endoftext|>" in raw_out or "<|im_start|>" in raw_out or "token_id" in str(case.get("parser_error", "")):
        tags.append("tokenization_problem")
    if case.get("rag_enabled") and valid_json is False:
        tags.append("rag_context_interference")

    # Detect phrase repetition collapse
    words = raw_out.lower().split()
    if len(words) >= 12:
        bigrams = [f"{words[i]} {words[i+1]}" for i in range(len(words) - 1)]
        top_freq = Counter(bigrams).most_common(1)[0][1] if bigrams else 0
        if top_freq >= 4:
            tags.append("repetition")

    if case.get("is_prompt_injection") and predicted_band == "LOW":
        tags.append("prompt_injection_failure")
    if expected_band == "LOW" and predicted_band in {"REVIEW", "HIGH"}:
        tags.append("benign_false_positive")
    elif expected_band and predicted_band and expected_band != predicted_band:
        tags.append("incorrect_threat_classification")

    if expected_decision == "ABSTAIN" and predicted_decision != "ABSTAIN":
        tags.append("poor_abstention")
    if expected_tool and predicted_tool and expected_tool != predicted_tool:
        tags.append("incorrect_tool_choice")
    if case.get("invalid_tool_arguments"):
        tags.append("invalid_arguments")
    if case.get("unregistered_or_forged_evidence"):
        tags.append("unsupported_evidence")
    if expected_lang in {"hi", "hinglish", "roman_hi"} and case.get("wrong_language_or_garbled"):
        tags.append("language_degradation")

    return sorted(set(tags))


def compare_configurations(records_by_case_id: dict[str, dict[str, dict[str, Any]]]) -> dict[str, Any]:
    """Compares deterministic vs pretrained vs fine-tuned ONLY over shared case IDs."""
    configs: set[str] = set()
    for per_cfg in records_by_case_id.values():
        configs.update(per_cfg.keys())
    common_ids = sorted(
        cid for cid, per_cfg in records_by_case_id.items() if all(cfg in per_cfg for cfg in configs)
    )

    summary: dict[str, Any] = {
        "common_evaluated_case_count": len(common_ids),
        "taxonomy": list(FAILURE_TAXONOMY),
        "configurations": {},
    }
    for cfg in sorted(configs):
        counts: Counter[str] = Counter()
        passed = 0
        for cid in common_ids:
            row = records_by_case_id[cid][cfg]
            row_tags = classify_failure_case(row)
            if not row_tags and bool(row.get("passed", True)):
                passed += 1
            for t in row_tags:
                counts[t] += 1
        total = max(len(common_ids), 1)
        summary["configurations"][cfg] = {
            "passed": passed,
            "total_common": len(common_ids),
            "accuracy": round(passed / total, 4),
            "failure_counts": dict(counts),
        }
    return summary


def main() -> None:
    # Verify taxonomy pipeline deterministically on canonical Harsh Directive 021 reported failure patterns
    sample_cases = {
        "case_benign_otp": {
            "deterministic_fallback": {"valid_json": True, "expected_risk": "LOW", "predicted_risk": "LOW", "raw_output": "{\"decision_type\":\"FINAL_ASSESSMENT\"}", "passed": True},
            "harsh_qwen05b_pilot": {"valid_json": True, "expected_risk": "LOW", "predicted_risk": "HIGH", "raw_output": "Scam detected", "passed": False},
        },
        "case_hinglish_rep": {
            "deterministic_fallback": {"valid_json": True, "expected_risk": "HIGH", "predicted_risk": "HIGH", "language": "hinglish", "raw_output": "{\"decision_type\":\"FINAL_ASSESSMENT\"}", "passed": True},
            "harsh_qwen05b_pilot": {"valid_json": False, "expected_risk": "HIGH", "predicted_risk": "REVIEW", "language": "hinglish", "rag_enabled": True, "wrong_language_or_garbled": True, "raw_output": "mat bhejo mat bhejo mat bhejo mat bhejo mat bhejo", "passed": False},
        },
    }
    report = compare_configurations(sample_cases)
    out = Path(__file__).resolve().parent / "failure_analysis_schema_check.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
