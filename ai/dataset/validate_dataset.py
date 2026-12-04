#!/usr/bin/env python3
"""
Strict dataset validator for SuSagi Cybersecurity Dataset (susagi_cybersec_v1).

Enforces:
1. Schema integrity across train/val/test JSONL files (all 11 structured target fields).
2. Zero PII / real financial credential leakage.
3. Zero template_family_id overlap across splits (anti-leakage guard).
4. Grounded evidence invariant: every target.relevant_evidence string must appear
   directly inside input_text (case-insensitive), prohibiting fabricated evidence.
5. Threat & benign taxonomy coverage reporting and stats artifact generation.
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT / "ai" / "dataset" / "susagi_cybersec_v1"

REQUIRED_TARGET_FIELDS = {
    "input_type",
    "language",
    "conversation_context",
    "suspected_threat_category",
    "claimed_identity",
    "requested_action",
    "relevant_evidence",
    "risk_assessment",
    "uncertainty",
    "explanation",
    "recommended_action",
}

LIVE_PII_PATTERNS = [
    ("Real Google API key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("Credit/debit card-like 16-digit PAN", re.compile(r"\b[3-6][0-9]{3}[- ]?[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{4}\b")),
    ("Aadhaar-like 12-digit block", re.compile(r"\b[2-9][0-9]{3}\s?[0-9]{4}\s?[0-9]{4}\b")),
    ("Non-example live email", re.compile(r"\b[A-Za-z0-9._%+-]+@(?!demo\b|upi\b|example\.)[A-Za-z0-9.-]*(?<!\.example)\.(?:com|net|org|in|co\.in)\b")),
]


def load_jsonl(path: Path) -> list[dict]:
    items = []
    with path.open(encoding="utf-8") as fh:
        for idx, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            items.append(json.loads(line))
    return items


def validate() -> dict:
    splits = {s: load_jsonl(DATA_DIR / f"{s}.jsonl") for s in ("train", "val", "test")}
    families_by_split: dict[str, set[str]] = {}
    texts_by_split: dict[str, set[str]] = {}
    errors: list[str] = []

    category_counts = Counter()
    language_counts = Counter()
    label_counts = Counter()
    input_type_counts = Counter()

    for split_name, rows in splits.items():
        families: set[str] = set()
        texts: set[str] = set()
        for row in rows:
            families.add(row["template_family_id"])
            text = row["input_text"]
            lower_text = text.casefold()
            norm_text = re.sub(r"\s+\((?:ref #|संदर्भ #)[^)]+\)$", "", lower_text).strip()
            texts.add(norm_text)

            target = row.get("target")
            if not isinstance(target, dict) or set(target.keys()) != REQUIRED_TARGET_FIELDS:
                errors.append(f"{row.get('id')}: missing or extra target fields")
                continue

            ev = target["relevant_evidence"]
            if not isinstance(ev, list) or len(ev) == 0:
                errors.append(f"{row['id']}: relevant_evidence must be a non-empty list")
            else:
                for cue in ev:
                    if str(cue).casefold() not in lower_text:
                        errors.append(f"{row['id']}: ungrounded evidence '{cue}' not present in input_text")

            for pname, pat in LIVE_PII_PATTERNS:
                if pat.search(text):
                    errors.append(f"{row['id']}: PII pattern match ({pname})")

            category_counts[target["suspected_threat_category"]] += 1
            language_counts[row["language"]] += 1
            label_counts[row["label"]] += 1
            input_type_counts[row["input_type"]] += 1

        families_by_split[split_name] = families
        texts_by_split[split_name] = texts

    # Cross-split family leakage check
    for a, b in (("train", "val"), ("train", "test"), ("val", "test")):
        overlap = families_by_split[a] & families_by_split[b]
        if overlap:
            errors.append(f"LEAKAGE_TEMPLATE_FAMILY between {a} and {b}: {sorted(overlap)}")
        txt_overlap = texts_by_split[a] & texts_by_split[b]
        if txt_overlap:
            errors.append(f"LEAKAGE_NORMALIZED_TEXT between {a} and {b}: {len(txt_overlap)} overlapping texts")

    stats = {
        "total_records": sum(len(v) for v in splits.values()),
        "splits": {k: len(v) for k, v in splits.items()},
        "families_per_split": {k: len(v) for k, v in families_by_split.items()},
        "labels": dict(label_counts),
        "languages": dict(language_counts),
        "input_types": dict(input_type_counts),
        "categories": dict(sorted(category_counts.items())),
        "distinct_categories": len(category_counts),
        "errors_count": len(errors),
        "errors_sample": errors[:15],
    }

    (DATA_DIR / "dataset_stats.json").write_text(
        json.dumps(stats, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(stats, indent=2, ensure_ascii=False))
    if errors:
        sys.exit(1)
    return stats


if __name__ == "__main__":
    validate()
