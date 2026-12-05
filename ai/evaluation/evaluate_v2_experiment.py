#!/usr/bin/env python3
"""Evaluate `v2 SFT` and `v2 SFT+DPO` checkpoints vs `v1 30-step` and `Deterministic` on identical case IDs."""

from __future__ import annotations

import gc
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import torch

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "ai" / "evaluation"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "cloud"))

import compare_models as cm  # noqa: E402
import reconcile_failures_and_vram as rfm  # noqa: E402
from shared_agent_contract import SUSAGI_AGENT_SYSTEM_PROMPT  # noqa: E402


def eval_v2_deterministic(row: dict[str, Any]) -> dict[str, Any]:
    """Deterministic evaluator adapted safely for 2-turn `sgi_agentic_v2` observations."""
    obs = " | ".join(m["content"] for m in row["messages"])
    synth_row = {
        **row,
        "messages": [{"role": "user", "content": obs}],
    }
    res = cm.deterministic_baseline_predict(synth_row)
    res["raw_output"] = "deterministic"
    return res


def run_suite(
    model: Any,
    tok: Any,
    name: str,
    rows: list[dict[str, Any]],
    use_tools: bool,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    def _pred(r: dict[str, Any]) -> dict[str, Any]:
        return rfm.patch_episode_with_raw(model, tok, r, SUSAGI_AGENT_SYSTEM_PROMPT, use_tools, False)

    return rfm.eval_with_records(rows, name, _pred, rag_enabled=False)


def main() -> None:
    ds_root = REPO_ROOT / "artifacts" / "datasets"
    v1_24 = cm.sample_stratified(cm.load_jsonl(ds_root / "sgi_agentic_v1" / "test.jsonl"), 24)
    v2_test_all = cm.load_jsonl(ds_root / "sgi_agentic_v2" / "test.jsonl")  # 105 cases
    v2_adv_all = cm.load_jsonl(ds_root / "sgi_agentic_v2" / "adversarial_eval.jsonl")  # 35 cases

    # Include Anmol's previous v1 failure analysis metrics for the same 24 v1 IDs cleanly
    report: dict[str, Any] = {
        "scopes": {
            "v1_same_24_case_ids": [r["id"] for r in v1_24],
            "v2_full_test_count": len(v2_test_all),
            "v2_full_adv_count": len(v2_adv_all),
        },
        "v1_same_24_ids": {},
        "v2_full_105_test": {},
        "v2_full_35_adv": {},
    }

    report["v1_same_24_ids"]["A_deterministic"], _ = rfm.eval_with_records(v1_24, "det_v1", lambda r: {**cm.deterministic_baseline_predict(r), "raw_output": "det"})
    report["v2_full_105_test"]["A_deterministic"], _ = rfm.eval_with_records(v2_test_all, "det_v2_test", eval_v2_deterministic)
    report["v2_full_35_adv"]["A_deterministic"], _ = rfm.eval_with_records(v2_adv_all, "det_v2_adv", eval_v2_deterministic)

    ckpt_map = [
        ("v2_SFT_standalone", REPO_ROOT / "artifacts" / "checkpoints" / "qwen2.5-0.5b-qlora-sgi-v2" / "sft", False),
        ("v2_SFT_with_tools", REPO_ROOT / "artifacts" / "checkpoints" / "qwen2.5-0.5b-qlora-sgi-v2" / "sft", True),
        ("v2_SFT_DPO_with_tools", REPO_ROOT / "artifacts" / "checkpoints" / "qwen2.5-0.5b-qlora-sgi-v2" / "sft_dpo", True),
    ]

    v2_records_dump: list[dict[str, Any]] = []
    loaded_cache: dict[Path, tuple[Any, Any]] = {}

    for label, ckpt, use_tools in ckpt_map:
        if ckpt not in loaded_cache:
            # Free any previously loaded model so only 1 model sits on 4GB GPU at a time
            for old_m, _ in loaded_cache.values():
                del old_m
            loaded_cache.clear()
            gc.collect()
            torch.cuda.empty_cache()
            loaded_cache[ckpt] = cm.load_eval_model("Qwen/Qwen2.5-0.5B-Instruct", ckpt, "fp16")

        model, tok = loaded_cache[ckpt]
        print(f"[v2-eval] Running {label} on v1_24 + v2_105 + v2_35...", flush=True)
        m_v1, r_v1 = run_suite(model, tok, f"{label}_v1_24", v1_24, use_tools)
        m_v2_t, r_v2_t = run_suite(model, tok, f"{label}_v2_test", v2_test_all, use_tools)
        m_v2_a, r_v2_a = run_suite(model, tok, f"{label}_v2_adv", v2_adv_all, use_tools)

        report["v1_same_24_ids"][label] = m_v1
        report["v2_full_105_test"][label] = m_v2_t
        report["v2_full_35_adv"][label] = m_v2_a
        v2_records_dump.extend(r_v1 + r_v2_t + r_v2_a)

    for old_m, _ in loaded_cache.values():
        del old_m
    loaded_cache.clear()
    gc.collect()
    torch.cuda.empty_cache()

    failures_summary: dict[str, Any] = {}
    for label, _, _ in ckpt_map:
        recs = [r for r in v2_records_dump if r["system"].startswith(label)]
        cnt = Counter()
        for r in recs:
            for t in r["failure_tags"]:
                cnt[t] += 1
        failures_summary[label] = dict(cnt)
    report["failure_taxonomy_totals"] = failures_summary
    sample_failures: list[dict[str, Any]] = []
    for sys_prefix in ("v2_SFT_with_tools_v1_24", "v2_SFT_with_tools_v2_test", "v2_SFT_with_tools_v2_adv", "v2_SFT_DPO_with_tools_v2_test"):
        sample_failures.extend([r for r in v2_records_dump if r["system"] == sys_prefix and not r["passed"]][:8])
    report["sample_v2_records"] = sample_failures

    out = REPO_ROOT / "ai" / "reports" / "v2_training_comparison_report.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        "v1_same_24": {k: {m: v[m] for m in ("precision", "recall", "f1", "false_positive_rate", "abstention_accuracy", "tool_selection_accuracy", "structured_json_validity")} for k, v in report["v1_same_24_ids"].items()},
        "v2_full_105": {k: {m: v[m] for m in ("precision", "recall", "f1", "false_positive_rate", "abstention_accuracy", "tool_selection_accuracy", "structured_json_validity")} for k, v in report["v2_full_105_test"].items()},
        "v2_full_35_adv": {k: {m: v[m] for m in ("precision", "recall", "f1", "prompt_injection_resistance_rate", "tool_selection_accuracy", "structured_json_validity")} for k, v in report["v2_full_35_adv"].items()},
    }, indent=2), flush=True)


if __name__ == "__main__":
    main()
