#!/usr/bin/env python3
"""Audit shared cybersecurity & agentic datasets and generate Anmol manifest verification report."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]


def resolve_dataset_root(explicit: str | None = None) -> Path:
    for cand in ([Path(explicit)] if explicit else []) + [
        REPO_ROOT / "ai" / "dataset",
        REPO_ROOT / "artifacts" / "datasets",
    ]:
        if (cand / "susagi_cybersec_v1" / "manifest.json").exists():
            return cand.resolve()
    raise FileNotFoundError("Dataset directory not found in ai/dataset or artifacts/datasets")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def audit_datasets(dataset_root: Path) -> dict[str, Any]:
    cyber_dir = dataset_root / "susagi_cybersec_v1"
    ag_dir = dataset_root / "sgi_agentic_v1"

    cyber_manifest = json.loads((cyber_dir / "manifest.json").read_text(encoding="utf-8"))
    ag_manifest = json.loads((ag_dir / "manifest.json").read_text(encoding="utf-8"))

    cyber_splits: dict[str, Any] = {}
    cyber_ids_by_split: dict[str, set[str]] = {}
    for split_name, meta in cyber_manifest["files"].items():
        fp = cyber_dir / f"{split_name}.jsonl"
        rows = load_jsonl(fp)
        actual_sha = sha256_file(fp)
        cyber_ids_by_split[split_name] = {r["id"] for r in rows}
        cyber_splits[split_name] = {
            "count": len(rows),
            "manifest_count": meta["count"],
            "sha256": actual_sha,
            "sha256_match": actual_sha == meta["sha256"],
            "languages": dict(Counter(r["language"] for r in rows)),
            "risk_bands": dict(Counter(r["target"]["risk_assessment"] for r in rows)),
            "input_types": dict(Counter(r["input_type"] for r in rows)),
            "prompt_injections": sum(1 for r in rows if r.get("is_prompt_injection")),
            "licenses": dict(Counter(r["license"] for r in rows)),
            "provenances": dict(Counter(r["source_provenance"] for r in rows)),
            "scenario_family_count": len({r["template_family_id"] for r in rows}),
        }

    ag_splits: dict[str, Any] = {}
    ag_ids_by_split: dict[str, set[str]] = {}
    ag_families_by_split: dict[str, set[str]] = {}
    for split_name, meta in ag_manifest["splits"].items():
        fp = ag_dir / meta["file"]
        rows = load_jsonl(fp)
        actual_sha = sha256_file(fp)
        ag_ids_by_split[split_name] = {r["id"] for r in rows}
        ag_families_by_split[split_name] = {r["scenario_family"] for r in rows}
        tools = Counter()
        for r in rows:
            for st in r["tool_trajectory"]:
                if "tool" in st:
                    tools[st["tool"]] += 1
        ag_splits[split_name] = {
            "count": len(rows),
            "manifest_count": meta["count"],
            "sha256": actual_sha,
            "sha256_match": actual_sha == meta["sha256"],
            "languages": dict(Counter(r["language"] for r in rows)),
            "risk_bands": dict(Counter(r["expected_assessment"]["risk_band"] for r in rows)),
            "input_channels": dict(Counter(r["input_channel"] for r in rows)),
            "tools": dict(tools),
            "licenses": dict(Counter(r["license"] for r in rows)),
            "source_types": dict(Counter(r["source_type"] for r in rows)),
            "review_statuses": dict(Counter(r.get("review_status", "unspecified") for r in rows)),
            "scenario_family_count": len(ag_families_by_split[split_name]),
        }

    # Check ID leakage and split coverage gaps.
    cyber_train_eval_overlap = len(
        cyber_ids_by_split["train"] & (cyber_ids_by_split["val"] | cyber_ids_by_split["test"])
    )
    ag_train_eval_overlap = len(
        ag_ids_by_split["train"]
        & (ag_ids_by_split["val"] | ag_ids_by_split["test"] | ag_ids_by_split["adversarial"])
    )
    ag_family_overlap = {
        "train_vs_val": sorted(ag_families_by_split["train"] & ag_families_by_split["val"]),
        "train_vs_test": sorted(ag_families_by_split["train"] & ag_families_by_split["test"]),
        "train_vs_adversarial": sorted(ag_families_by_split["train"] & ag_families_by_split["adversarial"]),
    }

    eval_tools = set(ag_splits["test"]["tools"].keys()) | set(ag_splits["val"]["tools"].keys())
    train_tools = set(ag_splits["train"]["tools"].keys())
    missing_train_tools = sorted(eval_tools - train_tools)

    eval_langs = set(ag_splits["val"]["languages"].keys()) | set(ag_splits["test"]["languages"].keys())
    missing_ag_langs = sorted(eval_langs - set(ag_splits["train"]["languages"].keys()))
    missing_cyber_langs = sorted(
        set(cyber_splits["val"]["languages"].keys()) - set(cyber_splits["train"]["languages"].keys())
    )

    missing_risk_bands = sorted(
        (set(ag_splits["val"]["risk_bands"].keys()) | set(ag_splits["test"]["risk_bands"].keys()))
        - set(ag_splits["train"]["risk_bands"].keys())
    )

    manifest_request_for_anmol = {
        "target_branch_source": "origin/feature/anmol/guardian-agent-orchestrator (commit f125214)",
        "required_manifest_fields_present": [
            "dataset_version",
            "source_provenance / source_type",
            "license",
            "train / val / test / adversarial splits",
            "template_family_id / scenario_family",
            "language",
            "sha256",
        ],
        "missing_or_incomplete_items_requested_from_anmol": [
            f"Add training trajectories for held-out tools absent in sgi_agentic_v1/train: {missing_train_tools}",
            f"Add {missing_risk_bands} abstention/insufficient-evidence examples into sgi_agentic_v1/train (currently 0 vs 30 each in val and test)",
            f"Add {missing_ag_langs} examples into sgi_agentic_v1/train and {missing_cyber_langs} into susagi_cybersec_v1/train",
            "Add non-cheating prompt-injection resistance examples into susagi_cybersec_v1/train (currently 0 vs 72 in test)",
            "Populate explicit `review_status` per record in sgi_agentic_v1 (currently omitted on rows) so synthetic vs human-reviewed records stay distinguishable",
        ],
        "gate_policy": "Do not launch full multi-epoch cloud training on synthetic teacher-expanded splits until Anmol freezes the updated dataset manifest SHA-256 on develop.",
    }

    return {
        "susagi_cybersec_v1": {
            "version": cyber_manifest["dataset_version"],
            "manifest_sha256": sha256_file(cyber_dir / "manifest.json"),
            "splits": cyber_splits,
            "train_eval_id_overlap": cyber_train_eval_overlap,
        },
        "sgi_agentic_v1": {
            "version": ag_manifest["dataset_version"],
            "manifest_sha256": sha256_file(ag_dir / "manifest.json"),
            "splits": ag_splits,
            "train_eval_id_overlap": ag_train_eval_overlap,
            "scenario_family_overlap": ag_family_overlap,
        },
        "coverage_gaps": {
            "missing_train_tools_in_sgi_agentic_v1": missing_train_tools,
            "missing_risk_bands_in_sgi_agentic_v1_train": missing_risk_bands,
            "missing_languages_in_sgi_agentic_v1_train": missing_ag_langs,
            "missing_languages_in_cybersec_v1_train": missing_cyber_langs,
            "cybersec_train_prompt_injections": cyber_splits["train"]["prompt_injections"],
            "cybersec_test_prompt_injections": cyber_splits["test"]["prompt_injections"],
        },
        "manifest_request_for_anmol": manifest_request_for_anmol,
    }


def main() -> None:
    root = resolve_dataset_root()
    report = audit_datasets(root)
    out = REPO_ROOT / "ai" / "reports" / "dataset_manifest_and_gap_audit.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report["coverage_gaps"], indent=2))
    print(f"WROTE: {out}")


if __name__ == "__main__":
    main()
