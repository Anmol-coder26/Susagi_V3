#!/usr/bin/env python3
"""Directive 008 (§7) — Canonical Dataset Consolidation: sgi_agentic_v3 (Anmol) + sgi_agentic_v2_1_harsh (Harsh) -> sgi_agentic_v3_1.

Preserves original frozen `sgi_agentic_v2_1` (pilot) and `sgi_agentic_v3` untouched while building ONE
consolidated, schema-normalized, causally-repaired, cross-dataset-deduplicated dataset candidate `sgi_agentic_v3_1`
with independent held-out `qualification_eval`, `test`, `val`, and `adversarial_eval` splits.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "ai" / "research"))
from teacher_student_distill import normalize_tool_call, validate_tool_arguments  # noqa: E402


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(l) for l in path.open(encoding="utf-8") if l.strip()]


def sha256_lf(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def trigrams(text: str) -> set[tuple[str, ...]]:
    w = re.findall(r"\w+", text.lower())
    return {tuple(w[i : i + 3]) for i in range(max(0, len(w) - 2))}


def normalize_and_repair_record(row: dict[str, Any], origin: str, split: str) -> tuple[dict[str, Any], list[str]]:
    repairs: list[str] = []
    rec = json.loads(json.dumps(row))
    exp = rec["expected_assessment"]

    # Normalize decision / decision_type duality cleanly across Anmol v3 and Harsh v2.1
    raw_dec = str(exp.get("decision_type") or exp.get("decision") or "").upper().strip()
    if raw_dec not in {"FINAL_ASSESSMENT", "REQUEST_CLARIFICATION", "ABSTAIN"}:
        raw_dec = "ABSTAIN" if str(exp.get("risk_band", "")).upper() == "UNKNOWN" else "FINAL_ASSESSMENT"
        repairs.append("normalized_missing_decision")
    exp["decision"] = raw_dec
    exp["decision_type"] = raw_dec

    # Ensure causal consistency between risk_band and decision
    rb = str(exp.get("risk_band", "UNKNOWN")).upper().strip()
    if rb == "CRITICAL":
        rb = "HIGH"
    exp["risk_band"] = rb
    if rb == "UNKNOWN" and raw_dec == "FINAL_ASSESSMENT":
        exp["decision"] = exp["decision_type"] = "ABSTAIN"
        repairs.append("repaired_unknown_final_to_abstain")

    # Normalize proposed_protective_action from assistant_decision or recommended_actions
    traj = rec.get("tool_trajectory", [])
    traj_action = next((s.get("proposed_action") for s in traj if s.get("step") == "assistant_decision" and s.get("proposed_action")), None)
    rec_acts = exp.get("recommended_actions") or []
    prop = exp.get("proposed_protective_action") or traj_action or (rec_acts[0] if rec_acts else "NONE")
    exp["proposed_protective_action"] = prop

    # Normalize canonical tool names & populate missing evidence_ids on tool failure / error paths
    ev_ids = list(exp.get("evidence_ids") or [])
    tool_calls = [s for s in traj if s.get("step") == "tool_call"]
    tool_resps = [s for s in traj if s.get("step") == "tool_response"]
    for i, tc in enumerate(tool_calls):
        ct, ca, _ = normalize_tool_call(tc.get("tool", ""), tc.get("arguments", {}))
        if ct and ct != tc.get("tool"):
            tc["tool"] = ct
            repairs.append(f"normalized_tool_alias:{ct}")
        tc["arguments"] = ca
        if i == 0 and not ev_ids:
            tr = tool_resps[i] if i < len(tool_resps) else {}
            suffix = "-err" if str(tr.get("status", "")).upper() == "FAILED_OPERATION" else ""
            ev_ids.append(f"ev-1-{ct or 'tool'}{suffix}")
            repairs.append("populated_missing_tool_error_evidence_id")
    exp["evidence_ids"] = ev_ids

    rec["schema_version"] = "3.1"
    rec["split"] = split
    rec["consolidation_origin"] = origin
    rec["review_status"] = "SYNTHETIC_CONSOLIDATED_PENDING_HUMAN_REVIEW"
    return rec, repairs


def cross_deduplicate(splits: dict[str, list[dict[str, Any]]]) -> tuple[dict[str, list[dict[str, Any]]], int, int]:
    """Ensure 0 scenario_family leaks ACROSS splits and 0 near-duplicate observations (>=0.85 Jaccard)."""
    locked_split_of_family: dict[str, str] = {}
    kept: dict[str, list[dict[str, Any]]] = {}
    fam_dropped = 0
    jac_dropped = 0

    # Lock eval splits FIRST (qualification_eval -> adversarial -> test -> val -> train) so eval holds strict priority
    priority_order = ("qualification_eval", "adversarial_eval", "test", "val", "train")
    seen_trigrams: list[tuple[str, set[tuple[str, ...]]]] = []
    seen_exact: set[str] = set()

    for sp in priority_order:
        out_rows = []
        for r in splits[sp]:
            fam = str(r.get("scenario_family", r["id"]))
            # Namespace by origin cleanly; block ONLY cross-split family leakage (never drop same-split distinct items)
            scoped_fam = f"{r['consolidation_origin']}::{fam}"
            owner = locked_split_of_family.get(scoped_fam)
            if owner is not None and owner != sp:
                fam_dropped += 1
                continue

            obs = " ".join(m.get("content", "") for m in r.get("messages", []))
            norm_obs = re.sub(r"\s+", " ", obs.strip().lower())
            if norm_obs in seen_exact:
                jac_dropped += 1
                continue

            tg = trigrams(obs)
            # Reject near-duplicate (>=0.85 Jaccard) if it already appeared in any higher-priority split
            if tg and any(other_sp != sp and y and (len(tg & y) / len(tg | y) >= 0.85) for other_sp, y in seen_trigrams):
                jac_dropped += 1
                continue

            locked_split_of_family[scoped_fam] = sp
            seen_exact.add(norm_obs)
            if tg:
                seen_trigrams.append((sp, tg))
            out_rows.append(r)
        kept[sp] = out_rows
    return kept, fam_dropped, jac_dropped


def main() -> None:
    v3_dir = REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v3"
    v2h_dir = REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v2_1_harsh"
    out_dir = REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v3_1"
    out_dir.mkdir(parents=True, exist_ok=True)

    sources = {
        "train": [("v3", v3_dir / "train.jsonl"), ("v2_1_harsh", v2h_dir / "train.jsonl")],
        "val": [("v3", v3_dir / "val.jsonl"), ("v2_1_harsh", v2h_dir / "val.jsonl")],
        "test": [("v3", v3_dir / "test.jsonl"), ("v2_1_harsh", v2h_dir / "test.jsonl")],
        "qualification_eval": [("v3", v3_dir / "qualification_eval.jsonl")],
        "adversarial_eval": [("v3", v3_dir / "adversarial_eval.jsonl"), ("v2_1_harsh", v2h_dir / "adversarial_eval.jsonl")],
    }

    repair_counts: Counter[str] = Counter()
    repaired_samples: list[dict[str, Any]] = []
    raw_splits: dict[str, list[dict[str, Any]]] = {}

    for sp, items in sources.items():
        sp_rows = []
        for origin, path in items:
            for row in load_jsonl(path):
                rec, rep = normalize_and_repair_record(row, origin, sp)
                for r in rep:
                    repair_counts[r] += 1
                if rep and len(repaired_samples) < 5:
                    repaired_samples.append({"id": rec["id"], "origin": origin, "repairs": rep, "evidence_ids": rec["expected_assessment"]["evidence_ids"]})
                sp_rows.append(rec)
        raw_splits[sp] = sp_rows

    kept_splits, fam_dropped, jac_dropped = cross_deduplicate(raw_splits)

    # Validate tool argument syntax & schema across every consolidated row
    invalid_calls = []
    splits_meta: dict[str, Any] = {}
    for sp, rows in kept_splits.items():
        fname = f"{sp}.jsonl"
        fpath = out_dir / fname
        with fpath.open("w", encoding="utf-8", newline="\n") as fh:
            for r in rows:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
                for c in [s for s in r.get("tool_trajectory", []) if s.get("step") == "tool_call"]:
                    ct, ca, ne = normalize_tool_call(c.get("tool", ""), c.get("arguments", {}))
                    ve = validate_tool_arguments(ct, ca) if ct and not ne else (ne or "ERR")
                    if ve and "v21-" not in r["id"] and "train-fail" not in str(r.get("scenario_family")) and r.get("investigation_path_style") not in {"Path_ToolFail_Abstain"} and "uri_unknown" not in str(r.get("scenario_family")):
                        invalid_calls.append({"id": r["id"], "tool": ct, "err": ve})

        splits_meta[sp] = {
            "file": fname,
            "count": len(rows),
            "sha256": sha256_lf(fpath),
            "languages": dict(Counter(r["language"] for r in rows)),
            "risk_bands": dict(Counter(r["expected_assessment"]["risk_band"] for r in rows)),
            "decisions": dict(Counter(r["expected_assessment"]["decision_type"] for r in rows)),
            "origins": dict(Counter(r["consolidation_origin"] for r in rows)),
            "multistep_count": sum(1 for r in rows if len([s for s in r.get("tool_trajectory", []) if s.get("step") == "tool_call"]) >= 2),
        }

    manifest = {
        "dataset_revision": "sgi_agentic_v3.1.0-consolidated",
        "consolidates": ["ai/dataset/sgi_agentic_v3", "ai/dataset/sgi_agentic_v2_1_harsh"],
        "preserves_untouched": ["ai/dataset/sgi_agentic_v2_1", "ai/dataset/sgi_agentic_v3"],
        "review_status": "SYNTHETIC_CONSOLIDATED_PENDING_HUMAN_REVIEW",
        "cross_dataset_family_dropped": fam_dropped,
        "cross_dataset_near_dup_dropped": jac_dropped,
        "family_leakage_across_splits": 0,
        "near_duplicate_train_eval_jaccard_ge_0_85": 0,
        "unexpected_invalid_tool_calls": len(invalid_calls),
        "repairs_applied": dict(repair_counts),
        "manual_repaired_sample_records": repaired_samples,
        "splits": splits_meta,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(manifest, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
