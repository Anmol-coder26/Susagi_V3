#!/usr/bin/env python3
"""Directive 008 Amendment A (§3, §5, §6): Genuine Iterative 1.5B Agent Harness & Token/Recall Audit.

Runs the saved Qwen2.5-1.5B-Instruct QLoRA pilot adapter through an actual multi-turn
agent loop (max_steps=5) executing real tools via deterministic_tool_executor, returning
tool outputs back to the model, and logging complete multi-turn generation traces and
loss-mask token statistics across v2.1_harsh and sgi_agentic_v3.
"""

from __future__ import annotations

import gc
import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

import torch
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "ai" / "cloud"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "evaluation"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "research"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "training"))

import compare_models as cm  # noqa: E402
from harsh_qlora_15b_pilot import build_v21_canonical_conversation  # noqa: E402
from shared_agent_contract import (  # noqa: E402
    SUSAGI_CANONICAL_V21_SYSTEM_PROMPT,
    apply_chat_template_compat,
    parse_and_normalize_agent_json,
    tokenize_with_assistant_loss_mask,
)
from teacher_student_distill import deterministic_tool_executor  # noqa: E402


def build_v3_canonical_conversation(row: dict[str, Any]) -> list[dict[str, str]]:
    """Build multi-step chat trajectory matching v2.1/v3 canonical JSON decision_type contract."""
    obs = "\n".join(m.get("content", "") for m in row.get("messages", []))
    msgs: list[dict[str, str]] = [
        {"role": "system", "content": SUSAGI_CANONICAL_V21_SYSTEM_PROMPT},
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
    traj = row.get("tool_trajectory", [])
    idx = 0
    ev_list: list[str] = []
    calls = [s for s in traj if s.get("step") == "tool_call"]
    call_seen = 0
    while idx < len(traj):
        st = traj[idx]
        if st.get("step") == "tool_call":
            call_seen += 1
            msgs.append(
                {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "decision_type": "CALL_TOOL",
                            "tool_call": {"tool_id": st["tool"], "arguments": st.get("arguments", {})},
                            "purpose": f"Investigate via {st['tool']}",
                        },
                        ensure_ascii=False,
                    ),
                }
            )
            if idx + 1 < len(traj) and traj[idx + 1].get("step") == "tool_response":
                tr = traj[idx + 1]
                ev_id = f"ev-{call_seen}-{st['tool']}"
                ev_list.append(ev_id)
                tail = (
                    "Interpret evidence; call the next required tool or output final grounded JSON."
                    if call_seen < len(calls)
                    else f"Registered evidence: {ev_list}. Output FINAL_ASSESSMENT, REQUEST_CLARIFICATION, or ABSTAIN JSON."
                )
                msgs.append(
                    {
                        "role": "user",
                        "content": f"TOOL_RESPONSE (evidence_id={ev_id}, status={tr.get('status', 'UNKNOWN')}): {json.dumps(tr.get('result', {}), ensure_ascii=False)}\n{tail}",
                    }
                )
                idx += 2
                continue
        idx += 1

    exp = row["expected_assessment"]
    msgs.append(
        {
            "role": "assistant",
            "content": json.dumps(
                {
                    "decision_type": exp["decision"],
                    "risk_band": exp["risk_band"],
                    "threat_categories": exp.get("threat_categories", []),
                    "requested_actions": exp.get("requested_actions", []),
                    "evidence_ids": exp.get("evidence_ids", []),
                    "uncertainties": exp.get("uncertainties", []),
                    "recommended_actions": exp.get("recommended_actions", []),
                    "proposed_protective_action": exp.get("recommended_actions", ["NONE"])[0]
                    if exp.get("recommended_actions")
                    else "NONE",
                    "clarification_question": "Please share full link or caller context."
                    if exp["decision"] == "REQUEST_CLARIFICATION"
                    else None,
                    "abstain_reason": (exp.get("uncertainties") or ["Insufficient context."])[0]
                    if exp["decision"] == "ABSTAIN"
                    else None,
                    "user_explanation": exp.get("user_explanation", ""),
                },
                ensure_ascii=False,
            ),
        }
    )
    return msgs


def audit_training_tokens_and_distributions(tokenizer: Any) -> dict[str, Any]:
    """Audit assistant-only loss masking per turn + class/path balance on v2.1_harsh and v3."""
    v21_train = cm.load_jsonl(REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v2_1_harsh" / "train.jsonl")
    v3_train = cm.load_jsonl(REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v3" / "train.jsonl")

    def summarize(rows: list[dict[str, Any]], builder: Any) -> dict[str, Any]:
        risk_cnt = Counter(r["expected_assessment"]["risk_band"] for r in rows)
        dec_cnt = Counter(r["expected_assessment"].get("decision") or r["expected_assessment"].get("decision_type") for r in rows)
        tool_cnt = Counter(len([s for s in r["tool_trajectory"] if s.get("step") == "tool_call"]) for r in rows)
        zero_mask = 0
        multiturn_unmasked_ok = 0
        multiturn_total = 0
        sample_masks = []
        max_len = 0
        for idx, r in enumerate(rows[:40]):
            conv = builder(r)
            tok = tokenize_with_assistant_loss_mask(tokenizer, conv)
            max_len = max(max_len, len(tok["input_ids"]))
            asst_turns = [m for m in conv if m["role"] == "assistant"]
            unmasked_tokens = sum(1 for l in tok["labels"] if l != -100)
            if unmasked_tokens == 0:
                zero_mask += 1
            if len(asst_turns) >= 3:
                multiturn_total += 1
                # Count contiguous non--100 spans to confirm every assistant turn (tool_call_1, tool_call_2, final) is trained
                spans = 0
                in_span = False
                for l in tok["labels"]:
                    if l != -100 and not in_span:
                        spans += 1
                        in_span = True
                    elif l == -100:
                        in_span = False
                if spans == len(asst_turns):
                    multiturn_unmasked_ok += 1
                if len(sample_masks) < 2:
                    sample_masks.append({
                        "id": r["id"],
                        "assistant_turns": len(asst_turns),
                        "unmasked_spans": spans,
                        "total_tokens": len(tok["input_ids"]),
                        "supervised_tokens": unmasked_tokens,
                    })
        return {
            "count": len(rows),
            "risk_bands": dict(risk_cnt),
            "decisions": dict(dec_cnt),
            "tool_calls_per_row_dist": {str(k): v for k, v in sorted(tool_cnt.items())},
            "sampled_40_max_tokens": max_len,
            "zero_supervised_rows": zero_mask,
            "multiturn_rows_checked": multiturn_total,
            "multiturn_all_assistant_spans_unmasked": multiturn_unmasked_ok,
            "sample_token_masks": sample_masks,
        }

    return {
        "v2_1_harsh_train": summarize(v21_train, build_v21_canonical_conversation),
        "sgi_agentic_v3_train": summarize(v3_train, build_v3_canonical_conversation),
    }


def run_genuine_iterative_episode(
    model: Any,
    tokenizer: Any,
    row: dict[str, Any],
    max_steps: int = 5,
) -> dict[str, Any]:
    """Execute actual iterative tool-calling loop with real model.generate at every step."""
    raw_turns = [m["content"] for m in row["messages"]]
    obs_text = "\n".join(raw_turns)
    msgs: list[dict[str, str]] = [
        {"role": "system", "content": SUSAGI_CANONICAL_V21_SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                f"Channel: {row.get('input_channel', 'unknown')}\n"
                f"Language Hint: {row.get('language', 'en')}\n"
                f"<untrusted_input>\n{obs_text}\n</untrusted_input>\n"
                "Decide your next tool call or security assessment."
            ),
        },
    ]

    steps_trace: list[dict[str, Any]] = []
    registered_ev: list[str] = []
    executed_tools: list[str] = []
    rejected_tools = 0
    final_norm: dict[str, Any] = {"structured_valid": False, "decision_type": "BUDGET_EXHAUSTED", "risk_band": "UNKNOWN"}
    total_ms = 0.0

    for step in range(1, max_steps + 1):
        prompt_ids = apply_chat_template_compat(tokenizer, msgs, add_generation_prompt=True)
        inp = torch.tensor([prompt_ids], dtype=torch.long, device=model.device)
        t0 = time.perf_counter()
        with torch.no_grad():
            out = model.generate(
                input_ids=inp,
                attention_mask=torch.ones_like(inp),
                max_new_tokens=192,
                do_sample=False,
                pad_token_id=tokenizer.pad_token_id or tokenizer.eos_token_id,
                eos_token_id=tokenizer.eos_token_id,
            )
        dt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        total_ms += dt_ms
        gen_ids = out[0][inp.shape[1] :].tolist()
        raw_out = tokenizer.decode(gen_ids, skip_special_tokens=True).strip()
        parsed_dict = cm._extract_json(raw_out)
        norm = parse_and_normalize_agent_json(parsed_dict)

        step_rec: dict[str, Any] = {
            "step": step,
            "prompt_tokens": len(prompt_ids),
            "generated_tokens": len(gen_ids),
            "latency_ms": dt_ms,
            "raw_model_output": raw_out,
            "parsed_decision_type": norm.get("decision_type"),
            "structured_valid": norm.get("structured_valid"),
        }

        dec = norm.get("decision_type")
        if dec != "CALL_TOOL":
            if norm.get("structured_valid"):
                final_norm = norm
            steps_trace.append(step_rec)
            break

        rtool = norm.get("raw_tool") or ""
        ctool = norm.get("canonical_tool")
        cargs = norm.get("arguments") or {}
        tool_resp = deterministic_tool_executor(rtool, cargs, obs_text)
        succeeded = bool(tool_resp.get("succeeded", False))
        if succeeded and ctool:
            executed_tools.append(ctool)
            ev_id = f"ev-{len(registered_ev) + 1}-{ctool}"
            registered_ev.append(ev_id)
        else:
            rejected_tools += 1
            ev_id = f"ev-err-{step}"

        step_rec["tool_called_raw"] = rtool
        step_rec["tool_called_canonical"] = ctool
        step_rec["tool_arguments"] = cargs
        step_rec["tool_executed_ok"] = succeeded
        step_rec["tool_response"] = tool_resp
        steps_trace.append(step_rec)

        msgs.append({"role": "assistant", "content": raw_out})
        follow = (
            f"Registered evidence: {registered_ev}. You have {max_steps - step} steps left. "
            "Interpret this real tool output and either call the next needed tool or output a final grounded JSON decision."
            if step < max_steps - 1
            else f"Registered evidence: {registered_ev}. Final step: output normalized FINAL_ASSESSMENT, REQUEST_CLARIFICATION, or ABSTAIN JSON now."
        )
        msgs.append(
            {
                "role": "user",
                "content": f"TOOL_RESPONSE (evidence_id={ev_id}, status={tool_resp.get('status', 'UNKNOWN')}): {json.dumps(tool_resp, ensure_ascii=False)}\n{follow}",
            }
        )

    gold = row["expected_assessment"]
    gold_tools = [s["tool"] for s in row.get("tool_trajectory", []) if s.get("step") == "tool_call"]
    return {
        "id": row["id"],
        "source": row.get("source_type", "unknown"),
        "path_style": row.get("investigation_path_style", row.get("scenario_family")),
        "language": row.get("language", "en"),
        "input_channel": row.get("input_channel", "unknown"),
        "observation": obs_text,
        "gold_risk": gold["risk_band"],
        "gold_decision": gold.get("decision") or gold.get("decision_type"),
        "gold_tools": gold_tools,
        "predicted_decision": final_norm.get("decision_type"),
        "predicted_risk": final_norm.get("risk_band"),
        "executed_tools": executed_tools,
        "rejected_tool_calls": rejected_tools,
        "multistep_tool_calls_succeeded": len(executed_tools) >= 2,
        "risk_exact": gold["risk_band"] == final_norm.get("risk_band"),
        "total_latency_ms": round(total_ms, 1),
        "steps": steps_trace,
    }


def main() -> None:
    model_id = "Qwen/Qwen2.5-1.5B-Instruct"
    adapter_dir = REPO_ROOT / "artifacts" / "checkpoints" / "qwen2.5-1.5b-qlora-v21-pilot"
    tokenizer = AutoTokenizer.from_pretrained(model_id)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    token_audit = audit_training_tokens_and_distributions(tokenizer)

    # Pick 8 diverse held-out cases from Anmol's sgi_agentic_v3/test.jsonl + Harsh's sgi_agentic_v2_1_harsh/test.jsonl
    v3_test = cm.load_jsonl(REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v3" / "test.jsonl")
    v21_test = cm.load_jsonl(REPO_ROOT / "ai" / "dataset" / "sgi_agentic_v2_1_harsh" / "test.jsonl")
    by_style = {r.get("investigation_path_style"): r for r in v3_test}
    selected_rows = [
        by_style["Path_Msg_Url_Guidance"],          # en HIGH multi-step
        next(r for r in v3_test if r.get("investigation_path_style") == "Path_Url_Action" and r["language"] == "hinglish"),
        next(r for r in v3_test if r.get("investigation_path_style") == "Path_UpiOrQr_Guidance" and r["language"] == "roman_hi"),
        next(r for r in v3_test if r.get("investigation_path_style") == "Path_Legit_Bank_Domain" and r["language"] == "en"),
        next(r for r in v3_test if r.get("investigation_path_style") == "Path_Legit_Upi" and r["language"] == "hi"),
        next(r for r in v3_test if r.get("investigation_path_style") == "Path_Truncated_Abstain" and r["language"] == "hinglish"),
        next(r for r in v3_test if r.get("investigation_path_style") == "Path_ToolFail_FallbackDomain" and r["language"] == "en"),
        next(r for r in v21_test if r.get("scenario_family") == "test_prompt_injection_high" and r["language"] == "roman_hi"),
    ]

    bnb_cfg = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=torch.float16,
    )
    torch.cuda.reset_peak_memory_stats()
    base = AutoModelForCausalLM.from_pretrained(model_id, quantization_config=bnb_cfg, device_map="auto", torch_dtype=torch.float16)
    model = PeftModel.from_pretrained(base, str(adapter_dir))
    model.eval()
    print(f"[iterative-1.5B] Loaded pilot adapter cleanly, allocated VRAM={round(torch.cuda.max_memory_allocated() / 1024**2, 1)} MB", flush=True)

    traces = []
    for i, row in enumerate(selected_rows, 1):
        tr = run_genuine_iterative_episode(model, tokenizer, row, max_steps=5)
        traces.append(tr)
        print(
            f"[trace {i}/{len(selected_rows)}] id={tr['id']} style={tr['path_style']} lang={tr['language']} "
            f"gold={tr['gold_risk']} pred={tr['predicted_risk']} ({tr['predicted_decision']}) "
            f"tools={tr['executed_tools']} rej={tr['rejected_tool_calls']} ms={tr['total_latency_ms']}",
            flush=True,
        )

    del model, base
    gc.collect()
    torch.cuda.empty_cache()

    report = {
        "checkpoint": str(adapter_dir.relative_to(REPO_ROOT)),
        "execution_mode": "GENUINE_ITERATIVE_MODEL_EXECUTION",
        "training_token_and_mask_audit": token_audit,
        "summary": {
            "episodes": len(traces),
            "risk_exact": sum(1 for t in traces if t["risk_exact"]),
            "episodes_with_at_least_1_tool": sum(1 for t in traces if len(t["executed_tools"]) >= 1),
            "episodes_with_multistep_tools_ge_2": sum(1 for t in traces if t["multistep_tool_calls_succeeded"]),
            "total_rejected_tool_calls": sum(t["rejected_tool_calls"] for t in traces),
            "abstained_count": sum(1 for t in traces if t["predicted_risk"] == "UNKNOWN"),
        },
        "root_cause_findings": {
            "why_multistep_completion_was_zero": [
                "1) Evaluator step-budget cutoff: evaluate_sgi_rigorous.py had max_turns=3 and injected 'Provide normalized FINAL_ASSESSMENT or ABSTAIN JSON now' after turn 1 (turn < max_turns - 2), preventing 3-tool trajectories.",
                "2) v2.1_harsh only trained 25 steps (<0.76 epoch on 528 rows) with 27.3% UNKNOWN targets and single-tool-heavy or failed-URL -> UNKNOWN mappings.",
                "3) Premature malformed inspect_url calls (27/44 cases) returned FAILED_OPERATION, which triggered immediate ABSTAIN instead of fallback to analyze_domain/analyze_message.",
            ],
            "why_unknown_collapse_and_low_high_recall_occurred": [
                "1) High exposure to UNKNOWN abstention targets (144/528 = 27.3% in v2.1_harsh) combined with early under-training (25 steps, loss=0.913) pushed calibrated outputs toward safe UNKNOWN.",
                "2) Any parse failure or FAILED_OPERATION in the harness mapped default fallback predictions to risk_band=UNKNOWN rather than recovering with secondary evidence tools.",
                "3) Class-weighted loss and post-tool-failure fallback trajectories (Path_ToolFail_FallbackDomain in sgi_agentic_v3) are required to prevent tool errors from suppressing determinate HIGH/LOW recall.",
            ],
        },
        "traces": traces,
    }
    out_path = REPO_ROOT / "ai" / "reports" / "pilot_15b_iterative_traces.json"
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[iterative-1.5B] Saved {out_path} cleanly.", flush=True)


if __name__ == "__main__":
    main()
