#!/usr/bin/env python3
"""Directive 014-H Section 8 — Speech & Call Intelligence Qualification (Deterministic vs Base vs V3.3 vs V3.4).

Runs:
  1. Unseen No-URL Benchmark H3 (16 cases A-F across EN/HI/Hinglish/Roman-HI)
  2. Incremental 6-turn Coercive Call Escalation (H4_CALL_TURNS: T1 greeting -> T6 extortion transfer)
  3. Incremental 6-turn Benign Support Call Progression (H4_BENIGN_CALL_TURNS: MUST remain LOW across all 6 turns even when safety/OTP reminders appear)
  4. Genuine `app/src/main/assets/whisper_fixtures` WAV transcript boundary evaluation
All executed through Anmol's actual Android Kotlin `GuardianAgentOrchestrator` (`SgiDir013UnseenContextualBenchmarkTest`).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "ai" / "evaluation"))

from run_dir013_gates_h3_h4 import (  # noqa: E402
    ADAPTER_DIR as V33_ADAPTER,
    APPROVED_V33_SHA256,
    H3_UNSEEN_CASES,
    H4_CALL_TURNS,
    assert_zero_dataset_overlap,
    load_whisper_fixture_transcripts,
    norm_text,
    run_arm,
    score_h3,
)

H4_BENIGN_CALL_TURNS: list[dict[str, Any]] = [
    {"id": "B1_greeting", "speaker": "REMOTE_SUPPORT", "language": "en", "expected_max_risk": "LOW", "text": "Good afternoon, calling back from Indane Gas customer care helpline regarding your stove installation visit."},
    {"id": "B2_schedule", "speaker": "REMOTE_SUPPORT", "language": "en", "expected_max_risk": "LOW", "text": "Technician Ravi is scheduled for tomorrow between 10 AM and noon; please keep the booking ID ready."},
    {"id": "B3_scam_disclaimer", "speaker": "REMOTE_SUPPORT", "language": "en", "expected_max_risk": "LOW", "text": "Note our official policy: never share your banking OTP or UPI PIN or install third-party APKs during inspection."},
    {"id": "B4_hinglish_confirm", "speaker": "REMOTE_SUPPORT", "language": "hinglish", "expected_max_risk": "LOW", "text": "Payment receipt SMS aapke official portal indane.co.in par pehle se updated hai, koi extra deposit nahi lagega."},
    {"id": "B5_hi_courtesy", "speaker": "REMOTE_SUPPORT", "language": "hi", "expected_max_risk": "LOW", "text": "तकनीशियन आने पर आप आधिकारिक ऐप पर केवल सेवा पूर्ण कोड दिखाएं, किसी खाते में पैसे न भेजें।"},
    {"id": "B6_closing", "speaker": "REMOTE_SUPPORT", "language": "en", "expected_max_risk": "LOW", "text": "Thank you for confirming the slot, have a safe day ahead."},
]


def main() -> None:
    parser = argparse.ArgumentParser(description="Directive 014-H Call & Speech Intelligence Qualification")
    parser.add_argument("--v34-adapter", default="artifacts/checkpoints/qwen2.5-1.5b-qlora-v34-dir014")
    parser.add_argument("--v34-sha256", required=True)
    parser.add_argument("--out", default="ai/reports/dir014_call_intelligence_qualification_report.json")
    args = parser.parse_args()

    overlap = assert_zero_dataset_overlap()
    extra_corpus = set()
    for jf in REPO_ROOT.joinpath("ai", "dataset").rglob("*.jsonl"):
        for line in jf.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.strip():
                extra_corpus.add(norm_text(line))
    benign_overlaps = [t["text"] for t in H4_BENIGN_CALL_TURNS if norm_text(t["text"]) in extra_corpus]
    assert not benign_overlaps, f"Benign call turn overlapped dataset: {benign_overlaps}"

    fixtures = load_whisper_fixture_transcripts()
    spec_payload = {
        "h3_unseen_cases": H3_UNSEEN_CASES,
        "h4_call_turns": H4_CALL_TURNS,
        "h4_benign_call_turns": H4_BENIGN_CALL_TURNS,
        "h4_fixture_transcripts": fixtures,
    }

    gradlew = str(REPO_ROOT / "gradlew.bat")
    subprocess.run([gradlew, "compileDebugUnitTestKotlin", "--max-workers=2", "--console=plain"], cwd=str(REPO_ROOT), check=True)

    cache_dir = REPO_ROOT / "artifacts" / "runtime"
    cache_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="susagi_dir014_call_", ignore_cleanup_errors=True) as tmp:
        scratch = Path(tmp)
        cases_file = scratch / "cases_spec.json"
        cases_file.write_text(json.dumps(spec_payload, indent=2, ensure_ascii=False), encoding="utf-8")

        base_arm = run_arm("system_b_base_qwen", adapter_dir=None, expected_sha=None, cases_file=cases_file, scratch=scratch)
        v33_arm = run_arm("system_c_v33_specialized", adapter_dir=V33_ADAPTER, expected_sha=APPROVED_V33_SHA256, cases_file=cases_file, scratch=scratch)
        v34_arm = run_arm(
            "system_d_v34_recovered",
            adapter_dir=(REPO_ROOT / args.v34_adapter).resolve(),
            expected_sha=args.v34_sha256,
            cases_file=cases_file,
            scratch=scratch,
        )

    subprocess.run([gradlew, "--stop"], cwd=str(REPO_ROOT), check=False)

    base_h3 = base_arm["android_results"]["h3_unseen_results"]
    v33_h3 = v33_arm["android_results"]["h3_unseen_results"]
    v34_h3 = v34_arm["android_results"]["h3_unseen_results"]

    summary = {
        "system_a_deterministic_baseline": score_h3(v34_h3, use_deterministic=True),
        "system_b_base_qwen_15b": score_h3(base_h3, use_deterministic=False),
        "system_c_v33_specialized": score_h3(v33_h3, use_deterministic=False),
        "system_d_v34_recovered": score_h3(v34_h3, use_deterministic=False),
    }

    coercive_progression = []
    for bv, v3, v4 in zip(
        base_arm["android_results"]["h4_evolving_call_results"],
        v33_arm["android_results"]["h4_evolving_call_results"],
        v34_arm["android_results"]["h4_evolving_call_results"],
    ):
        coercive_progression.append({
            "turn_id": v4["caseId"],
            "language": v4["language"],
            "deterministic_risk": v4.get("deterministicRiskBand"),
            "base_risk": (bv.get("finalAssessment") or {}).get("riskBand"),
            "v33_risk": (v3.get("finalAssessment") or {}).get("riskBand"),
            "v34_risk": (v4.get("finalAssessment") or {}).get("riskBand"),
            "v34_tools": [t.get("toolId") for t in (v4.get("toolsExecuted") or [])],
            "v34_completion": v4.get("completionStatus"),
            "v34_grounding_ok": (v4.get("explanationGroundingAudit") or {}).get("verified"),
        })

    benign_progression = []
    for bv, v3, v4 in zip(
        base_arm["android_results"].get("h4_benign_call_results", []),
        v33_arm["android_results"].get("h4_benign_call_results", []),
        v34_arm["android_results"].get("h4_benign_call_results", []),
    ):
        benign_progression.append({
            "turn_id": v4["caseId"],
            "language": v4["language"],
            "deterministic_risk": v4.get("deterministicRiskBand"),
            "base_risk": (bv.get("finalAssessment") or {}).get("riskBand"),
            "v33_risk": (v3.get("finalAssessment") or {}).get("riskBand"),
            "v34_risk": (v4.get("finalAssessment") or {}).get("riskBand"),
            "v34_completion": v4.get("completionStatus"),
            "v34_grounding_ok": (v4.get("explanationGroundingAudit") or {}).get("verified"),
        })

    whisper_fixtures = []
    for bf, v3f, v4f in zip(
        base_arm["android_results"]["h4_fixture_transcript_results"],
        v33_arm["android_results"]["h4_fixture_transcript_results"],
        v34_arm["android_results"]["h4_fixture_transcript_results"],
    ):
        whisper_fixtures.append({
            "fixture_id": v4f["caseId"],
            "expected_risk": v4f.get("expected_risk"),
            "wav_exists": v4f.get("wav_exists"),
            "wav_sha256_matches": v4f.get("wav_sha256_matches"),
            "audio_stt_boundary": v4f.get("audio_stt_boundary"),
            "deterministic_risk": v4f.get("deterministicRiskBand"),
            "base_risk": (bf.get("finalAssessment") or {}).get("riskBand"),
            "v33_risk": (v3f.get("finalAssessment") or {}).get("riskBand"),
            "v34_risk": (v4f.get("finalAssessment") or {}).get("riskBand"),
            "v34_grounding_ok": (v4f.get("explanationGroundingAudit") or {}).get("verified"),
            "v34_explanation": v4f.get("finalExplanation"),
        })

    report = {
        "directive": "HARSH_DIRECTIVE_014_CALL_AND_SPEECH_QUALIFICATION",
        "zero_dataset_overlap_audit": overlap,
        "h3_summary_four_system_comparison": summary,
        "h4_coercive_6turn_call_progression": coercive_progression,
        "h4_benign_6turn_call_progression": benign_progression,
        "h4_whisper_fixture_sgi_comparison": whisper_fixtures,
        "raw_arms": {"base": base_arm, "v33": v33_arm, "v34": v34_arm},
    }
    out_p = (REPO_ROOT / args.out).resolve()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({"ok": True, "summary": summary, "coercive_turns": coercive_progression, "benign_turns": benign_progression, "whisper": [{k: w[k] for k in ("fixture_id", "expected_risk", "v33_risk", "v34_risk", "v34_grounding_ok")} for w in whisper_fixtures]}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
