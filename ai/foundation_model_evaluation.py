#!/usr/bin/env python3
"""
Foundation model comparison & mobile deployment matrix for SuSagi V3 (Directive 014 Sec 4).

Fetches live Hugging Face Hub API metadata where reachable (gated status, license, architecture,
revision SHA) and pairs it with architectural memory/ExecuTorch compatibility bounds.
Explicitly separates HF-measured facts from unmeasured physical ARM64 hardware metrics.
"""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_PATH = ROOT / "ai" / "foundation_model_matrix.json"

CANDIDATES = [
    {
        "model_id": "Qwen/Qwen2.5-1.5B-Instruct",
        "role": "Primary SFT Candidate (Tier 2 Contextual Explainer)",
        "params_b": 1.54,
        "approx_int4_mb": 1050,
        "estimated_peak_ram_gb": "2.4 - 3.1 GB (architectural estimate; unmeasured on device)",
        "multilingual_hi_hinglish": "Strong native Devanagari & Latin script tokenization + strong JSON adherence",
        "executorch_compat": "Qwen2ForCausalLM supported in upstream ExecuTorch examples; requires custom .pte export + Android XNNPACK validation before replacing Llama baseline",
        "recommended_for_training": True,
    },
    {
        "model_id": "meta-llama/Llama-3.2-1B-Instruct",
        "role": "Currently Integrated ExecuTorch Baseline",
        "params_b": 1.24,
        "approx_int4_mb": 1082,
        "estimated_peak_ram_gb": "2.0 - 2.6 GB (SpinQuant baseline in ModelManifest; ARM64 runtime unverified on physical device)",
        "multilingual_hi_hinglish": "Basic Hinglish/English; weaker Hindi Devanagari vs Qwen2.5",
        "executorch_compat": "Already verified artifact format (software-mansion/Llama-3.2-ExecuTorch SpinQuant .pte ~1.08 GB)",
        "recommended_for_training": True,
    },
    {
        "model_id": "Qwen/Qwen3-1.7B",
        "role": "Contemporary Alternative Candidate",
        "params_b": 1.72,
        "approx_int4_mb": 1200,
        "estimated_peak_ram_gb": "2.6 - 3.4 GB (architectural estimate; unmeasured on device)",
        "multilingual_hi_hinglish": "Strong multilingual & reasoning; thinking mode must be suppressed for low-latency JSON",
        "executorch_compat": "Qwen3ForCausalLM newer; verify exact ExecuTorch Android AAR version support before targeting .pte export",
        "recommended_for_training": False,
    },
    {
        "model_id": "Qwen/Qwen2.5-3B-Instruct",
        "role": "Higher-Capacity Reasoning Candidate (8GB+ RAM devices / Cloud)",
        "params_b": 3.09,
        "approx_int4_mb": 2050,
        "estimated_peak_ram_gb": "3.8 - 4.8 GB (high pressure on 6 GB budget Android handsets alongside Agora + Whisper)",
        "multilingual_hi_hinglish": "Superior nuanced Hindi/Hinglish reasoning and lower hallucination than 1B models",
        "executorch_compat": "Note HF card license='other' (Qwen Research License on 3B unlike Apache-2.0 on 1.5B/7B); verify commercial terms & RAM headroom",
        "recommended_for_training": False,
    },
    {
        "model_id": "meta-llama/Llama-3.2-3B-Instruct",
        "role": "Higher-Capacity Llama Candidate",
        "params_b": 3.21,
        "approx_int4_mb": 2250,
        "estimated_peak_ram_gb": "4.0 - 5.0 GB (exceeds safe margin on 6 GB RAM phones during active VoIP + Whisper)",
        "multilingual_hi_hinglish": "Better English nuance than 1B; still secondary on Hindi vs Qwen2.5",
        "executorch_compat": "Same LlamaForCausalLM pipeline; heavy thermal/RAM cost on mobile",
        "recommended_for_training": False,
    },
    {
        "model_id": "google/gemma-3-1b-it",
        "role": "Compact Multilingual Candidate",
        "params_b": 1.00,
        "approx_int4_mb": 750,
        "estimated_peak_ram_gb": "1.7 - 2.3 GB (architectural estimate; unmeasured on device)",
        "multilingual_hi_hinglish": "Good multilingual tokenizer; requires manual gated approval on HF",
        "executorch_compat": "Gemma3ForCausalLM differs from packaged LlmModule SpinQuant pipeline; MediaPipe GenAI or newer ExecuTorch AAR needed",
        "recommended_for_training": False,
    },
    {
        "model_id": "HuggingFaceTB/SmolLM2-1.7B-Instruct",
        "role": "Permissive Llama-Compatible Candidate",
        "params_b": 1.71,
        "approx_int4_mb": 1150,
        "estimated_peak_ram_gb": "2.4 - 3.1 GB (architectural estimate)",
        "multilingual_hi_hinglish": "Primarily English-trained; noticeably weaker Devanagari Hindi/Hinglish comprehension",
        "executorch_compat": "Uses LlamaForCausalLM architecture — easiest ungated Llama-kernel fallback if Qwen export is deferred",
        "recommended_for_training": False,
    },
    {
        "model_id": "microsoft/Phi-3.5-mini-instruct",
        "role": "Desktop/Server Strong Reasoning Baseline",
        "params_b": 3.82,
        "approx_int4_mb": 2450,
        "estimated_peak_ram_gb": "4.5 - 5.6 GB (unsuitable for mid-tier Android alongside Agora + Whisper)",
        "multilingual_hi_hinglish": "Moderate multilingual; too large for concurrent on-call mobile deployment",
        "executorch_compat": "Phi3ForCausalLM custom rope/attention requires dedicated ExecuTorch export verification",
        "recommended_for_training": False,
    },
]


def query_hf(model_id: str) -> dict:
    url = f"https://huggingface.co/api/models/{model_id}"
    req = urllib.request.Request(url, headers={"User-Agent": "susagi-v3-model-eval"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    card = data.get("cardData") or {}
    cfg = data.get("config") or {}
    return {
        "hf_verified": True,
        "gated": data.get("gated"),
        "private": data.get("private"),
        "revision_sha": data.get("sha"),
        "license": card.get("license"),
        "architectures": cfg.get("architectures"),
        "downloads": data.get("downloads"),
    }


def main() -> None:
    results = []
    for entry in CANDIDATES:
        item = dict(entry)
        try:
            item["hf_metadata"] = query_hf(entry["model_id"])
        except Exception as exc:
            item["hf_metadata"] = {"hf_verified": False, "error": str(exc)}
        results.append(item)

    report = {
        "recommended_dual_tier_architecture": {
            "tier_1_realtime_detector": "Deterministic SafetyBarrier + UPI/URL/QR structural parsers + Whisper-tiny windowing (<15ms rule latency, zero GPU/LLM invocation on quiet frames)",
            "tier_2_primary_finetune": "Qwen/Qwen2.5-1.5B-Instruct (Apache-2.0, ungated, strong multilingual Hindi/Hinglish + structured JSON); subject to ExecuTorch Qwen2 .pte export check",
            "tier_2_baseline_fallback": "meta-llama/Llama-3.2-1B-Instruct (SpinQuant .pte path already integrated in app/ModelManifest.kt; gated HF token required for SFT)",
        },
        "measured_device_benchmarks_status": "UNMEASURED_ON_ARM64_HARDWARE (requires authorized FTL ARM64 device or local GPU)",
        "candidates": results,
    }
    OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {OUT_PATH} ({len(results)} candidates)")


if __name__ == "__main__":
    main()
