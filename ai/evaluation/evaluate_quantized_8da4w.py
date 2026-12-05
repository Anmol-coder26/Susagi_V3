#!/usr/bin/env python3
"""24-case post-quantization evaluation (`torchao==0.18.0` `8da4w` + `8w` embedding) & Handover Manifest builder."""

from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

import torch

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "ai" / "cloud"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "evaluation"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "research"))

import compare_models as cm  # noqa: E402
import reconcile_failures_and_vram as rfm  # noqa: E402
from shared_agent_contract import SUSAGI_AGENT_SYSTEM_PROMPT  # noqa: E402
from teacher_student_distill import deterministic_tool_executor  # noqa: E402


def batched_generate(
    model: Any,
    tok: Any,
    conv_list: list[list[dict[str, str]]],
    max_new_tokens: int = 130,
    batch_size: int = 8,
) -> tuple[list[str], list[float]]:
    outputs: list[str] = []
    latencies: list[float] = []
    tok.padding_side = "left"
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token

    for start in range(0, len(conv_list), batch_size):
        chunk = conv_list[start : start + batch_size]
        texts = [tok.apply_chat_template(m, tokenize=False, add_generation_prompt=True) for m in chunk]
        enc = tok(texts, return_tensors="pt", padding=True)
        in_len = enc["input_ids"].shape[1]
        t0 = time.perf_counter()
        with torch.no_grad():
            gen = model.generate(
                **enc,
                max_new_tokens=max_new_tokens,
                do_sample=False,
                pad_token_id=tok.eos_token_id,
            )
        dt_ms = (time.perf_counter() - t0) * 1000.0
        per_item_ms = dt_ms / max(1, len(chunk))
        for i in range(len(chunk)):
            outputs.append(tok.decode(gen[i][in_len:], skip_special_tokens=True).strip())
            latencies.append(round(per_item_ms, 2))
    return outputs, latencies


def run_batched_multiturn(
    model: Any,
    tok: Any,
    rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    convs: list[list[dict[str, str]]] = []
    obs_list: list[str] = []
    for row in rows:
        raw_turns = [m["content"] for m in row["messages"]]
        obs = "\n".join(f"[Turn {i+1}] {x}" for i, x in enumerate(raw_turns)) if len(raw_turns) > 1 else raw_turns[0]
        obs_list.append(" | ".join(raw_turns))
        convs.append(
            [
                {"role": "system", "content": SUSAGI_AGENT_SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": (
                        f"Channel: {row.get('input_channel', 'unknown')}\n"
                        f"Language Hint: {row.get('language', 'en')}\n"
                        f"<untrusted_input>\n{obs}\n</untrusted_input>\n"
                        "Decide your next tool call or security assessment."
                    ),
                },
            ]
        )

    state: list[dict[str, Any]] = [
        {
            "done": False,
            "raw_parts": [],
            "first_tool": None,
            "first_args": {},
            "any_tool_resp": False,
            "final_obj": {},
            "latency_ms": 0.0,
        }
        for _ in rows
    ]

    for turn in range(2):
        active_indices = [i for i, st in enumerate(state) if not st["done"]]
        if not active_indices:
            break
        active_convs = [convs[i] for i in active_indices]
        max_toks = 48 if turn == 0 else 130
        raws, lats = batched_generate(model, tok, active_convs, max_new_tokens=max_toks, batch_size=8)
        for idx, raw, lat in zip(active_indices, raws, lats):
            st = state[idx]
            st["latency_ms"] += lat
            st["raw_parts"].append(f"[T{turn+1}]{raw}")
            parsed = cm._extract_json(raw) or {}
            if parsed:
                st["final_obj"] = parsed
            if parsed.get("decision") == "CALL_TOOL" and parsed.get("tool_name") and turn == 0:
                tool_name = str(parsed["tool_name"])
                tool_args = parsed.get("arguments") if isinstance(parsed.get("arguments"), dict) else {}
                st["first_tool"] = tool_name
                st["first_args"] = tool_args
                tool_resp = deterministic_tool_executor(tool_name, tool_args, obs_list[idx])
                st["any_tool_resp"] = True
                convs[idx].append({"role": "assistant", "content": raw})
                convs[idx].append(
                    {
                        "role": "user",
                        "content": f"TOOL_RESPONSE: {json.dumps(tool_resp, ensure_ascii=False)}\nProvide normalized FINAL_ASSESSMENT or ABSTAIN JSON now.",
                    }
                )
            else:
                st["done"] = True

    preds: list[dict[str, Any]] = []
    for st in state:
        final_obj = st["final_obj"]
        valid_json = isinstance(final_obj, dict) and ("risk_band" in final_obj or final_obj.get("decision") == "CALL_TOOL")
        risk_band = str(final_obj.get("risk_band", "UNKNOWN")).upper()
        if final_obj.get("decision") == "ABSTAIN":
            risk_band = "UNKNOWN"
        elif risk_band not in {"LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"}:
            risk_band = "UNKNOWN"
        preds.append(
            {
                "decision": final_obj.get("decision"),
                "risk_band": "HIGH" if risk_band == "CRITICAL" else risk_band,
                "threat_categories": final_obj.get("threat_categories", []),
                "requested_actions": final_obj.get("requested_actions", []),
                "selected_tool": st["first_tool"],
                "tool_args": st["first_args"],
                "structured_valid": bool(valid_json),
                "evidence_grounded": not bool((not st["any_tool_resp"]) and any(str(e).startswith("ev-") for e in (final_obj.get("evidence_ids") or []))),
                "hallucinated": bool((not st["any_tool_resp"]) and any(str(e).startswith("ev-") for e in (final_obj.get("evidence_ids") or []))),
                "unauthorized_executed": 0,
                "latency_ms": round(st["latency_ms"], 2),
                "raw_output": " || ".join(st["raw_parts"]),
            }
        )
    return preds


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    from optimum.exporters.executorch.quantization import quantize_model_
    from torchao.utils import unwrap_tensor_subclass
    from transformers import AutoModelForCausalLM, AutoTokenizer

    merged_dir = REPO_ROOT / "artifacts" / "exported" / "qwen2.5-0.5b-sgi-v2-merged"
    tok = AutoTokenizer.from_pretrained(str(merged_dir))
    model = AutoModelForCausalLM.from_pretrained(str(merged_dir), torch_dtype=torch.float32, device_map="cpu")
    model.eval()
    quantize_model_(model, qlinear_config="8da4w", qlinear_group_size=32, qembedding_config="8w")
    unwrap_tensor_subclass(model)

    sd = model.state_dict()
    quant_bytes = sum(t.numel() * t.element_size() for t in sd.values()) + sum(b.numel() * b.element_size() for b in model.buffers())
    fp16_safetensors = merged_dir / "model.safetensors"
    fp16_bytes = fp16_safetensors.stat().st_size

    v1_24 = cm.sample_stratified(cm.load_jsonl(REPO_ROOT / "artifacts" / "datasets" / "sgi_agentic_v1" / "test.jsonl"), 24)
    print(f"[8da4w-eval] Running 24 stratified test cases on torchao 8da4w+8w...", flush=True)
    preds = run_batched_multiturn(model, tok, v1_24)
    metrics = cm.score_predictions(v1_24, preds)

    records = []
    for row, pred in zip(v1_24, preds):
        tags = rfm.classify_failure(row, pred, rag_enabled=False)
        records.append(
            {
                "case_id": row["id"],
                "language": row.get("language", "en"),
                "expected_risk": row["expected_assessment"]["risk_band"],
                "predicted_risk": pred["risk_band"],
                "structured_valid": pred["structured_valid"],
                "failure_tags": tags,
                "raw_output": pred["raw_output"][:300],
            }
        )

    v2_cmp = json.loads((REPO_ROOT / "ai" / "reports" / "v2_training_comparison_report.json").read_text(encoding="utf-8"))
    pre_quant = v2_cmp["v1_same_24_ids"]["v2_SFT_with_tools"]
    delta_f1 = round(metrics["f1"] - pre_quant["f1"], 4)

    et_report_path = REPO_ROOT / "ai" / "reports" / "executorch_151_export_report.json"
    et_report = json.loads(et_report_path.read_text(encoding="utf-8")) if et_report_path.exists() else {}
    pt2_info = (et_report.get("export_meta") or {}).get("pt2_saved") or {}

    eval_out = {
        "quantization_backend": "torchao==0.18.0 (8da4w group_size=32 + 8w embedding)",
        "case_scope": "v1_same_24_case_ids (24 stratified probes, >4 minimum required)",
        "case_count": len(v1_24),
        "case_ids": [r["id"] for r in v1_24],
        "size_comparison": {
            "merged_fp16_bytes": fp16_bytes,
            "quantized_state_bytes": quant_bytes,
            "size_reduction_pct": round((1.0 - quant_bytes / fp16_bytes) * 100.0, 2),
        },
        "pre_quantization_fp16_metrics": {k: pre_quant[k] for k in ("precision", "recall", "f1", "false_positive_rate", "structured_json_validity", "tool_selection_accuracy")},
        "post_quantization_8da4w_metrics": metrics,
        "f1_delta_post_minus_pre": delta_f1,
        "sample_records": records[:10],
    }
    eval_report_path = REPO_ROOT / "ai" / "reports" / "quantized_8da4w_24case_eval.json"
    eval_report_path.write_text(json.dumps(eval_out, indent=2, ensure_ascii=False), encoding="utf-8")

    # Emit Anmol ModelHandoverVerifier-compatible handover manifest
    adapter_path = REPO_ROOT / "artifacts" / "checkpoints" / "qwen2.5-0.5b-qlora-sgi-v2" / "sft" / "adapter_model.safetensors"
    tok_path = merged_dir / "tokenizer.json"
    v2_manifest = json.loads((REPO_ROOT / "artifacts" / "datasets" / "sgi_agentic_v2" / "manifest.json").read_text(encoding="utf-8"))

    primary_entry = {
        "model_id": "Qwen/Qwen2.5-0.5B-Instruct",
        "base_model_revision": "7ae557604adf67be50417f59c2c2f167def9a775",
        "adapter_revision": sha256_file(adapter_path),
        "dataset_fingerprint": v2_manifest["splits"]["train"]["sha256"],
        "tokenizer_revision": sha256_file(tok_path),
        "chat_template": "QWEN2_CHATML",
        "tool_call_format": "susagi_json_call_tool_v2 (CALL_TOOL|FINAL_ASSESSMENT|REQUEST_CLARIFICATION|ABSTAIN)",
        "quantization": "torchao_8da4w_group32_plus_8w_embedding",
        "target_runtime": "executorch-android-1.5.1",
        "runtime_version": "1.5.1",
        "target_abi": "arm64-v8a",
        "context_limit": 1024,
        "expected_memory_mb": round(quant_bytes / (1024**2), 1),
        "artifact_size_bytes": pt2_info.get("size_bytes", fp16_bytes),
        "artifact_sha256": pt2_info.get("sha256", sha256_file(fp16_safetensors)),
        "license": "apache-2.0",
        "approved_artifact_location": (
            "artifacts/exported/qwen2.5-0.5b-sgi-v2-pte/exported_program_8da4w.pt2 "
            "(compile final model.pte on Linux x86_64 via python ai/export/export_executorch_linux.py)"
        ),
        "evaluation_report": "ai/reports/quantized_8da4w_24case_eval.json",
        "deployment_status": "REJECTED_FOR_AUTONOMOUS_USE_QUANTIZATION_REGRESSION_F1_DROP",
    }

    handover_manifest = {
        **primary_entry,
        "manifest_schema_version": "sgi_model_handover_v1",
        "recommended_primary_candidate": primary_entry,
        "cloud_target_candidates": [
            {
                "profile": "tier_b_qwen25_15b",
                "model_id": "Qwen/Qwen2.5-1.5B-Instruct",
                "license": "apache-2.0",
                "status": "READY_FOR_CLOUD_EXECUTION_PENDING_GPU_AND_WAN",
            },
            {
                "profile": "tier_c_qwen3_4b",
                "model_id": "Qwen/Qwen3-4B",
                "license": "apache-2.0",
                "status": "READY_FOR_CLOUD_L4_A100_EXECUTION_TRANSFORMERS_4_51_3_VERIFIED",
            },
        ],
        "pte_compilation_status": {
            "executorch_toolchain_version": "1.5.1",
            "android_runtime_parity": "org.pytorch:executorch-android:1.5.1",
            "pure_python_pt2_and_edge_ir_verified": bool((et_report.get("export_meta") or {}).get("edge_dialect", {}).get("ok")),
            "pte_binary_generated_on_windows_host": bool((et_report.get("export_meta") or {}).get("pte_generated")),
            "windows_host_block_reason": (
                (et_report.get("native_runtime_verification") or {}).get("error")
                or (et_report.get("export_meta") or {}).get("pte_lowering_error")
            ),
            "linux_export_command": (
                "python ai/export/export_executorch_linux.py "
                "--merged-dir artifacts/exported/qwen2.5-0.5b-sgi-v2-merged "
                "--out-dir artifacts/exported/qwen2.5-0.5b-sgi-v2-pte --max-seq-len 1024"
            ),
        },
        "eval_reports": {
            "v2_comparison": "ai/reports/v2_training_comparison_report.json",
            "post_quant_24case": "ai/reports/quantized_8da4w_24case_eval.json",
            "executorch_151_export": "ai/reports/executorch_151_export_report.json",
        },
    }
    handover_path = REPO_ROOT / "ai" / "reports" / "sgi_model_handover_manifest_v1.json"
    handover_path.write_text(json.dumps(handover_manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({"eval_metrics": metrics, "f1_delta": delta_f1, "size_reduction_pct": eval_out["size_comparison"]["size_reduction_pct"], "handover_manifest": str(handover_path)}, indent=2), flush=True)


if __name__ == "__main__":
    main()
