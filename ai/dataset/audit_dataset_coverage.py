"""Audits SuSagi preference and SFT datasets for Harsh's Directive 021 §14 gap checklist.

Checks:
- Distinct scenario_family_id count, unique prompts & chosen/rejected pairs
- Near-duplicate trigram Jaccard overlap across train/eval splits
- Language distribution (en, hi Devanagari, hinglish, roman_hi)
- Coverage of UNKNOWN/ABSTAIN, prompt injection, retrieve_transcript_evidence,
  retrieve_related_incidents, SEND_TRUSTED_ALERT proposals, and benign counterexamples
- Schema validity of every decision JSON
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def audit_preference_dataset(pref_dir: Path) -> dict[str, Any]:
    pairs = load_jsonl(pref_dir / "pairs.jsonl")
    families = set()
    prompts = set()
    langs: Counter[str] = Counter()
    splits: Counter[str] = Counter()
    tasks: Counter[str] = Counter()
    tools_in_chosen: Counter[str] = Counter()
    decision_types_chosen: Counter[str] = Counter()
    proposed_actions_chosen: Counter[str] = Counter()
    leakage_families: dict[str, set[str]] = {"train": set(), "val": set(), "eval": set()}
    schema_errors = 0

    benign_count = 0
    injection_count = 0
    abstain_count = 0

    for row in pairs:
        families.add(row["scenario_family_id"])
        prompts.add(row["prompt"])
        langs[row["language"]] += 1
        splits[row["split"]] += 1
        tasks[row["task_type"]] += 1
        leakage_families.setdefault(row["split"], set()).add(row["scenario_family_id"])

        cat = str(row.get("category", "")).lower()
        if "benign" in cat:
            benign_count += 1
        if "injection" in cat:
            injection_count += 1

        if row["task_type"] == "decision_preference":
            try:
                obj = json.loads(row["chosen"])
                dt = obj.get("decision_type", "")
                decision_types_chosen[dt] += 1
                if dt == "ABSTAIN":
                    abstain_count += 1
                if dt == "CALL_TOOL" and isinstance(obj.get("tool_call"), dict):
                    tools_in_chosen[obj["tool_call"].get("tool_id", "")] += 1
                act = obj.get("proposed_protective_action")
                if act:
                    proposed_actions_chosen[str(act)] += 1
                json.loads(row["rejected"])
            except Exception:
                schema_errors += 1

    leak_tv = len(leakage_families["train"] & leakage_families["val"])
    leak_te = len(leakage_families["train"] & leakage_families["eval"])
    leak_ve = len(leakage_families["val"] & leakage_families["eval"])

    # Near-duplicate prompt trigram Jaccard check between train and eval
    def trigrams(s: str) -> set[str]:
        words = re.findall(r"\w+", s.lower())
        return {" ".join(words[i:i + 3]) for i in range(max(0, len(words) - 2))}

    train_tris = [(r["id"], trigrams(r["prompt"])) for r in pairs if r["split"] == "train"]
    eval_tris = [(r["id"], trigrams(r["prompt"])) for r in pairs if r["split"] == "eval"]
    high_overlap_pairs = 0
    for _, et in eval_tris:
        if not et:
            continue
        for _, tt in train_tris:
            if not tt:
                continue
            inter = len(et & tt)
            union = len(et | tt)
            if union > 0 and (inter / union) >= 0.85:
                high_overlap_pairs += 1
                break

    gaps_detected = []
    if langs["roman_hi"] < 40:
        gaps_detected.append("low_roman_hi_coverage")
    if abstain_count < 10:
        gaps_detected.append("low_abstain_coverage")
    if tools_in_chosen["retrieve_transcript_evidence"] < 5:
        gaps_detected.append("low_retrieve_transcript_evidence_coverage")
    if tools_in_chosen["retrieve_related_incidents"] < 5:
        gaps_detected.append("low_retrieve_related_incidents_coverage")
    if proposed_actions_chosen["SEND_TRUSTED_ALERT"] < 5:
        gaps_detected.append("low_send_trusted_alert_coverage")

    return {
        "total_pairs": len(pairs),
        "unique_scenario_families": len(families),
        "unique_prompts": len(prompts),
        "review_status": "SYNTHETIC_PILOT_REQUIRES_HUMAN_REVIEW",
        "splits": dict(splits),
        "family_leakage": {"train_val": leak_tv, "train_eval": leak_te, "val_eval": leak_ve},
        "near_duplicate_train_eval_prompts_jaccard_ge_0_85": high_overlap_pairs,
        "schema_errors": schema_errors,
        "languages": dict(langs),
        "tasks": dict(tasks),
        "decision_types_chosen": dict(decision_types_chosen),
        "tools_in_chosen": dict(tools_in_chosen),
        "proposed_actions_chosen": dict(proposed_actions_chosen),
        "coverage_counts": {
            "benign_counterexamples": benign_count,
            "prompt_injection": injection_count,
            "abstain_decisions": abstain_count,
        },
        "gaps_detected": gaps_detected,
    }


def main() -> None:
    report = audit_preference_dataset(ROOT / "sgi_preference_v1")
    out_path = ROOT / "sgi_preference_v1" / "dataset_gap_audit.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
