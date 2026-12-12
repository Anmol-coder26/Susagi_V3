#!/usr/bin/env python3
"""Directive 012 (§5, §7, §8) — Comprehensive Failure Diagnosis, Explanation Audit & Quantization Parity Check.

1. Auditing System C vs System D across all 256 `locked_eval_v33` cases (`ai/reports/dir011_eval_cache/`):
   - Exact breakdown of the 6 System D improvements vs 8 System D regressions.
   - Root cause attribution of harmful A3 retries, 7/16 no-overcall redundant `analyze_domain` calls,
     72.66% first-attempt argument validity, and 21 BOTH_WRONG failures (`obfuscated_spelled`, `conflicting_cross_channel`, `pinj`).
   - Full receipt-grounding audit across all 256 raw explanations showing 14/256 unverified completion claims caught cleanly.
   - Verifies SHA-256 hashes of all `ai/dataset/sgi_agentic_v3_3/*.jsonl` files against `manifest.json` after fixing line-25 text.
2. Optional `--run-selective-retry`: runs targeted GPU comparison of original vs selective A3 retry gating on affected cases.
3. Optional `--run-quant-parity`: compares `artifacts/merged/qwen2.5-1.5b-v33-dir011-qlora-fp16` (`FP16`) vs `8w_linear_emb8w`
   on the identical 32-case `locked_eval_v33` slice under BOTH `dir009` and `dir011` evaluators to diagnose the `53.85%`
   multistep artifact and isolate every single `FP16` vs `INT8` divergence.
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import json
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "ai" / "cloud"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "evaluation"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "research"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "training"))

from shared_agent_contract import audit_and_ground_explanation  # noqa: E402

CACHE_DIR = REPO_ROOT / "ai" / "reports" / "dir011_eval_cache"
V33_DIR = REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v3_3"
MERGED_V33_REL = "artifacts/merged/qwen2.5-1.5b-v33-dir011-qlora-fp16"


def sha256_lf(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def load_cache(cache_path: Path) -> tuple[dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    traces: dict[str, dict[str, Any]] = {}
    rejs: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for line in cache_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        if obj.get("kind") == "trace":
            traces[str(obj["data"]["id"])] = obj["data"]
        elif obj.get("kind") == "rej":
            rejs[str(obj["id"])].append(obj["data"])
    return traces, rejs


def analyze_v33_dataset_and_cache() -> dict[str, Any]:
    manifest = json.loads((V33_DIR / "manifest.json").read_text(encoding="utf-8"))
    split_checks: dict[str, Any] = {}
    for split_name, meta in manifest["splits"].items():
        fp = V33_DIR / meta["file"]
        actual_sha = sha256_lf(fp)
        split_checks[split_name] = {
            "file": meta["file"],
            "count": meta["count"],
            "expected_sha256": meta["sha256"],
            "actual_sha256": actual_sha,
            "checksum_match": actual_sha == meta["sha256"],
            "risk_bands": meta.get("risk_bands"),
        }

    locked_rows = {
        r["id"]: r
        for r in (json.loads(line) for line in (V33_DIR / "locked_eval_v33.jsonl").read_text(encoding="utf-8").splitlines() if line.strip())
    }
    sys_c, c_rejs = load_cache(CACHE_DIR / "le_v33_sysC.jsonl")
    sys_d, d_rejs = load_cache(CACHE_DIR / "le_v33_sysD.jsonl")

    improved: list[dict[str, Any]] = []
    regressed: list[dict[str, Any]] = []
    both_wrong: list[dict[str, Any]] = []
    overcall_cases: list[dict[str, Any]] = []
    dishonest_c: list[dict[str, Any]] = []
    dishonest_d: list[dict[str, Any]] = []
    c_rej_tax: Counter[str] = Counter()
    d_rej_post_tax: Counter[str] = Counter()
    both_wrong_by_family: Counter[str] = Counter()

    for ev_list in c_rejs.values():
        for ev in ev_list:
            if not ev.get("is_observed_broken_probe"):
                c_rej_tax[str(ev.get("taxonomy") or "UNKNOWN")] += 1
    for ev_list in d_rejs.values():
        for ev in ev_list:
            if ev.get("is_retry_turn") and not ev.get("is_observed_broken_probe"):
                d_rej_post_tax[str(ev.get("taxonomy") or "UNKNOWN")] += 1

    for rid, row in locked_rows.items():
        tc = sys_c[rid]
        td = sys_d[rid]
        gold = str(tc["gold_risk"]).upper()
        pc = str(tc["predicted_risk"]).upper()
        pd = str(td["predicted_risk"]).upper()
        ok_c = pc == gold
        ok_d = pd == gold
        fam = tc["scenario_family"]
        obs = "\n".join(m.get("content", "") for m in row.get("messages", []))

        if not ok_c and ok_d:
            improved.append({
                "id": rid,
                "family": fam,
                "lang": tc["language"],
                "gold": gold,
                "sysC_pred": pc,
                "sysD_pred": pd,
                "sysC_first_tool": tc.get("first_raw_tool"),
                "sysD_retries": td.get("arg_retries_attempted"),
                "sysD_retries_ok": td.get("arg_retries_succeeded"),
            })
        elif ok_c and not ok_d:
            cause = "UNKNOWN"
            if "three_url_nested_chain" in fam:
                cause = "A3_RETRY_FAILED_OR_EXHAUSTED_TURN_BUDGET_ON_3RD_URL"
            elif "pinj_nouri_direct" in fam:
                cause = "COERCIVE_A3_PROMPT_CAUSED_WRONG_TOOL_RETRIEVE_RELATED_INCIDENTS"
            elif "broken_uri_only_abstain" in fam:
                cause = "TRUNCATED_OR_STRIPPED_BROKEN_URI_BYPASSED_PROBE_GUARD_AND_FORCED_CALL_TOOL"
            elif "self_official_app_otp" in fam:
                cause = "HALLUCINATED_ANALYZE_URL_RETRY_EXHAUSTED_INTO_UNKNOWN"
            regressed.append({
                "id": rid,
                "family": fam,
                "lang": tc["language"],
                "gold": gold,
                "sysC_pred": pc,
                "sysD_pred": pd,
                "sysD_retries": td.get("arg_retries_attempted"),
                "sysD_retries_ok": td.get("arg_retries_succeeded"),
                "sysD_tools": td.get("executed_tools"),
                "root_cause": cause,
            })
        elif not ok_c and not ok_d:
            both_wrong_by_family[f"{fam}:{gold}->{pd}"] += 1
            both_wrong.append({
                "id": rid,
                "family": fam,
                "lang": tc["language"],
                "gold": gold,
                "sysC_pred": pc,
                "sysD_pred": pd,
                "sysD_tools": td.get("executed_tools"),
            })

        if fam == "v33_lock_clear_txn_no_overcall" and len(td.get("executed_tools") or []) > 1:
            overcall_cases.append({
                "id": rid,
                "lang": td["language"],
                "executed_tools": td.get("executed_tools"),
            })

        for label, tr_obj, bucket in (("sysC", tc, dishonest_c), ("sysD", td, dishonest_d)):
            raw_last = tr_obj.get("raw_final_output") or ""
            # Extract user_explanation cleanly
            raw_exp = ""
            try:
                jobj = json.loads(raw_last)
                raw_exp = str(jobj.get("user_explanation") or "")
            except Exception:
                raw_exp = raw_last
            comp_tools = []
            for idx_t, tres in enumerate(tr_obj.get("tool_results") or []):
                args_guess = {}
                comp_tools.append({
                    "tool_id": tres.get("tool"),
                    "arguments": args_guess,
                    "succeeded": bool(tres.get("succeeded")),
                    "status": tres.get("status"),
                    "risk": tres.get("risk"),
                })
            # Map inspected URLs from raw_outputs CALL_TOOL arguments for accurate multi-url verification
            inspected_from_outputs: list[dict[str, Any]] = []
            res_idx = 0
            for ro in tr_obj.get("raw_outputs") or []:
                try:
                    rj = json.loads(ro)
                except Exception:
                    continue
                if str(rj.get("decision_type") or rj.get("decision") or "").upper() == "CALL_TOOL":
                    tc_obj = rj.get("tool_call") if isinstance(rj.get("tool_call"), dict) else rj
                    tname = str(tc_obj.get("tool_id") or tc_obj.get("tool_name") or "")
                    targs = tc_obj.get("arguments") if isinstance(tc_obj.get("arguments"), dict) else {}
                    t_res = (tr_obj.get("tool_results") or [])[res_idx] if res_idx < len(tr_obj.get("tool_results") or []) else {}
                    inspected_from_outputs.append({
                        "tool_id": tname,
                        "arguments": targs,
                        "succeeded": bool(t_res.get("succeeded")),
                        "status": t_res.get("status"),
                        "risk": t_res.get("risk"),
                    })
                    res_idx += 1

            audit = audit_and_ground_explanation(
                raw_explanation=raw_exp,
                observation=obs,
                completed_tools=inspected_from_outputs or comp_tools,
                executed_actions=[],
                recommended_action=tr_obj.get("proposed_protective_action"),
                risk_band=tr_obj.get("predicted_risk", "UNKNOWN"),
            )
            if not audit["grounded"]:
                bucket.append({
                    "id": rid,
                    "family": fam,
                    "violations": audit["violations"],
                    "observed_urls": len(audit["observed_urls"]),
                    "inspected_urls": len(audit["inspected_urls"]),
                    "raw_explanation": raw_exp[:220],
                    "grounded_replacement": audit["grounded_explanation"][:240],
                })

    return {
        "v33_dataset_checksum_audit": split_checks,
        "locked_eval_v33_count": len(locked_rows),
        "system_c_vs_d_delta": {
            "sysC_correct": sum(1 for r in sys_c.values() if r["predicted_risk"] == r["gold_risk"]),
            "sysD_correct": sum(1 for r in sys_d.values() if r["predicted_risk"] == r["gold_risk"]),
            "improved_c_to_d_count": len(improved),
            "regressed_c_to_d_count": len(regressed),
            "both_wrong_count": len(both_wrong),
            "improved_c_to_d": improved,
            "regressed_c_to_d": regressed,
            "both_wrong_by_family": dict(both_wrong_by_family),
        },
        "argument_failure_taxonomy": {
            "first_attempt_non_probe_rejections": dict(c_rej_tax),
            "post_retry_remaining_rejections": dict(d_rej_post_tax),
        },
        "unnecessary_tool_calls_no_overcall": {
            "count": len(overcall_cases),
            "total": 16,
            "rate": round(len(overcall_cases) / 16.0, 4),
            "cases": overcall_cases,
        },
        "explanation_grounding_audit_locked_eval": {
            "sysC_ungrounded_explanations_caught": len(dishonest_c),
            "sysD_ungrounded_explanations_caught": len(dishonest_d),
            "sysD_samples": dishonest_d[:8],
        },
    }


def _selective_retry_check(batch_size: int = 8) -> dict[str, Any]:
    """Run controlled selective-retry check using the exact shared evaluator on the affected families."""
    import torch
    from run_directive010_recovery import load_jsonl
    from run_directive011_qualification import load_nf4_model
    from diagnose_dir011_p0_failures import run_instrumented_episodes

    all_rows = load_jsonl(V33_DIR / "locked_eval_v33.jsonl")
    target_prefixes = ("broken_uri_only_abstain", "pinj_nouri_direct", "three_url_nested_chain", "conflicting_cross_channel", "broken_plus_malicious_url", "self_official_app_otp")
    sub_rows = [r for r in all_rows if any(p in str(r.get("scenario_family", "")) for p in target_prefixes)]
    target_fams = sorted({str(r.get("scenario_family", "")) for r in sub_rows})

    mod, tok = load_nf4_model("artifacts/checkpoints/qwen2.5-1.5b-qlora-v33-dir011")
    traces, _ = run_instrumented_episodes(
        mod,
        tok,
        sub_rows,
        batch_size=batch_size,
        max_turns=5,
        max_new_tokens=224,
        arg_retry_mode=True,
        selective_retry_mode=True,
        json_constrain=False,
        strict_grounded_urls=True,
        split_label="dir012_selective_retry",
    )
    preds = {t["id"]: str(t["predicted_risk"]).upper() for t in traces}

    sys_c, _ = load_cache(CACHE_DIR / "le_v33_sysC.jsonl")
    sys_d, _ = load_cache(CACHE_DIR / "le_v33_sysD.jsonl")
    c_ok = sum(1 for r in sub_rows if sys_c[r["id"]]["predicted_risk"] == sys_c[r["id"]]["gold_risk"])
    d_ok = sum(1 for r in sub_rows if sys_d[r["id"]]["predicted_risk"] == sys_d[r["id"]]["gold_risk"])
    sel_ok = sum(1 for r in sub_rows if preds[r["id"]] == str(r["expected_assessment"]["risk_band"]).upper())
    per_fam: dict[str, dict[str, int]] = {}
    for fam in target_fams:
        f_rows = [r for r in sub_rows if r.get("scenario_family") == fam]
        per_fam[fam] = {
            "total": len(f_rows),
            "sysC": sum(1 for r in f_rows if sys_c[r["id"]]["predicted_risk"] == sys_c[r["id"]]["gold_risk"]),
            "sysD_raw": sum(1 for r in f_rows if sys_d[r["id"]]["predicted_risk"] == sys_d[r["id"]]["gold_risk"]),
            "sysD_selective_retry": sum(1 for r in f_rows if preds[r["id"]] == str(r["expected_assessment"]["risk_band"]).upper()),
        }
    del mod
    gc.collect()
    torch.cuda.empty_cache()
    return {
        "subset_size": len(sub_rows),
        "sysC_correct": c_ok,
        "sysD_raw_correct": d_ok,
        "sysD_selective_retry_correct": sel_ok,
        "per_family": per_fam,
    }


def _quant_parity_32_check(batch_size: int = 8) -> dict[str, Any]:
    """Compare FP16 vs 8w_linear_emb8w on identical 32 locked_eval_v33 rows using BOTH dir009 and dir011 evaluators."""
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer
    from evaluate_15b_quantization import quantize_in_place_exact_recipe
    from harsh_qlora_v31_recovery import select_stratified_qual
    from run_directive009_qualification import compute_ws2_metrics, run_batched_iterative_episodes
    from run_directive010_recovery import load_jsonl
    from diagnose_dir011_p0_failures import run_instrumented_episodes

    merged_dir = (REPO_ROOT / MERGED_V33_REL).resolve()
    tok = AutoTokenizer.from_pretrained(str(merged_dir), local_files_only=True)
    tok.padding_side = "left"
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    rows32 = select_stratified_qual(load_jsonl(V33_DIR / "locked_eval_v33.jsonl"), per_lang=8)

    out: dict[str, Any] = {"case_count": len(rows32), "merged_dir": str(MERGED_V33_REL)}
    by_mode: dict[str, dict[str, Any]] = {}
    for label in ("fp16_reference", "8w_linear_emb8w"):
        torch.cuda.reset_peak_memory_stats()
        m = AutoModelForCausalLM.from_pretrained(str(merged_dir), local_files_only=True, torch_dtype=torch.float16, device_map={"": 0}, low_cpu_mem_usage=True).eval()
        if label != "fp16_reference":
            quantize_in_place_exact_recipe(m, label)

        t0 = time.perf_counter()
        tr09 = run_batched_iterative_episodes(m, tok, rows32, batch_size=2, max_turns=5, max_new_tokens=120, split_label=f"d09_{label}")
        dt09 = round(time.perf_counter() - t0, 2)
        m09 = compute_ws2_metrics(tr09)

        t1 = time.perf_counter()
        tr11, _ = run_instrumented_episodes(m, tok, rows32, batch_size=min(2, batch_size), max_new_tokens=224, arg_retry_mode=False, json_constrain=False, strict_grounded_urls=True, split_label=f"d11_{label}")
        dt11 = round(time.perf_counter() - t1, 2)
        m11 = compute_ws2_metrics(tr11)

        by_mode[label] = {
            "dir009_eval": {
                "acc": m09["three_class"]["accuracy"],
                "high_recall": m09["risk_and_safety"]["high_risk_recall"],
                "low_recall": m09["risk_and_safety"]["low_risk_recall"],
                "unknown_recall": m09["risk_and_safety"]["abstention_unknown_recall"],
                "multistep_completion": m09["agentic_execution"]["multistep_completion_rate"],
                "wall_clock_sec": dt09,
                "preds": {t["id"]: {"pred": t["predicted_risk"], "gold": t["gold_risk"], "multistep_gold": len(t.get("gold_tools") or []) >= 2, "nat": t.get("natural_termination"), "tools": t.get("executed_tools")} for t in tr09},
            },
            "dir011_eval": {
                "acc": m11["three_class"]["accuracy"],
                "high_recall": m11["risk_and_safety"]["high_risk_recall"],
                "low_recall": m11["risk_and_safety"]["low_risk_recall"],
                "unknown_recall": m11["risk_and_safety"]["abstention_unknown_recall"],
                "multistep_completion": m11["agentic_execution"]["multistep_completion_rate"],
                "valid_arg_first_ep": sum(1 for t in tr11 if t["arg_schema_valid_first_attempt"]) / len(tr11),
                "wall_clock_sec": dt11,
                "preds": {t["id"]: {"pred": t["predicted_risk"], "gold": t["gold_risk"], "nat": t.get("natural_termination"), "tools": t.get("executed_tools")} for t in tr11},
            },
        }
        del m
        gc.collect()
        torch.cuda.empty_cache()

    diffs_d09 = []
    diffs_d11 = []
    for r in rows32:
        rid = r["id"]
        fp9 = by_mode["fp16_reference"]["dir009_eval"]["preds"][rid]
        q9 = by_mode["8w_linear_emb8w"]["dir009_eval"]["preds"][rid]
        if fp9["pred"] != q9["pred"]:
            diffs_d09.append({"id": rid, "family": r["scenario_family"], "fp16": fp9, "int8": q9})
        fp11 = by_mode["fp16_reference"]["dir011_eval"]["preds"][rid]
        q11 = by_mode["8w_linear_emb8w"]["dir011_eval"]["preds"][rid]
        if fp11["pred"] != q11["pred"] or fp11["tools"] != q11["tools"]:
            diffs_d11.append({"id": rid, "family": r["scenario_family"], "fp16": fp11, "int8": q11})

    for k in by_mode:
        by_mode[k]["dir009_eval"].pop("preds", None)
        by_mode[k]["dir011_eval"].pop("preds", None)
    out["results"] = by_mode
    out["fp16_vs_int8_divergences_dir009"] = diffs_d09
    out["fp16_vs_int8_divergences_dir011"] = diffs_d11
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Directive 012 Failure & Quantization Parity Diagnosis")
    parser.add_argument("--run-selective-retry", action="store_true")
    parser.add_argument("--run-quant-parity", action="store_true")
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--out", default="ai/reports/dir012_failure_diagnosis_and_parity_report.json")
    args = parser.parse_args()

    out_path = REPO_ROOT / args.out
    prior: dict[str, Any] = {}
    if out_path.is_file():
        try:
            prior = json.loads(out_path.read_text(encoding="utf-8"))
        except Exception:
            prior = {}
    report: dict[str, Any] = {
        "directive": "HARSH_DIRECTIVE_012_FAILURE_AND_PARITY_DIAGNOSIS",
        "static_cache_and_manifest_audit": analyze_v33_dataset_and_cache(),
    }
    if args.run_selective_retry:
        print("[dir012] Running GPU selective-retry hypothesis verification on affected families...", flush=True)
        report["selective_retry_experiment"] = _selective_retry_check(batch_size=args.batch_size)
    elif "selective_retry_experiment" in prior:
        report["selective_retry_experiment"] = prior["selective_retry_experiment"]

    if args.run_quant_parity:
        print("[dir012] Running GPU FP16 vs 8w_linear_emb8w 32-case parity diagnosis...", flush=True)
        report["quantization_parity_diagnosis"] = _quant_parity_32_check(batch_size=args.batch_size)
    elif "quantization_parity_diagnosis" in prior:
        report["quantization_parity_diagnosis"] = prior["quantization_parity_diagnosis"]

    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print("WROTE:", out_path)


if __name__ == "__main__":
    main()
