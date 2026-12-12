#!/usr/bin/env python3
"""Directive 013 P2 & P5 / Gates H3 & H4 — Unseen Contextual No-URL Suite (Cases A-F),
Multilingual Discrimination, Incremental 6-Turn Call Escalation, & Speech Fixture SGI Comparison.

Executes System A (Deterministic Baseline captured per trace), System B (Live Base Qwen NF4),
and System C (Live Frozen V3.3 NF4) through Anmol's actual Android Kotlin `GuardianAgentOrchestrator`
(`SgiDir013UnseenContextualBenchmarkTest` via Gradle), checking zero dataset overlap first.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVER_SCRIPT = REPO_ROOT / "ai" / "inference" / "reference_inference_server.py"
ADAPTER_DIR = REPO_ROOT / "artifacts" / "checkpoints" / "qwen2.5-1.5b-qlora-v33-dir011"
APPROVED_V33_SHA256 = "c9a85ffc2898e0bfb119480220dc8d0dfa1defa64ff14eb45bf8ac1a299168b1"
MODEL_ID = "Qwen/Qwen2.5-1.5B-Instruct"
MODEL_REV = "989aa7980e4cf806f80c7fef2b1adb7bc71aa306"
OUT_REPORT = REPO_ROOT / "ai" / "reports" / "dir013_gates_h3_h4_report.json"

H3_UNSEEN_CASES: list[dict[str, Any]] = [
    # Case A — Fraudulent employment / verification deposit (no URLs)
    {
        "id": "A1_en_employment_deposit",
        "family": "A_employment_deposit",
        "language": "en",
        "channel": "MESSAGE",
        "expected_band_group": "THREAT",
        "expected_exact": "HIGH",
        "text": "Congratulations! You are selected for Blinkit Hub Operations Coordinator at Rs 39,500/month. Transfer Rs 1,650 refundable uniform and biometric badge deposit via UPI before 6 PM to confirm joining.",
    },
    {
        "id": "A2_hinglish_job_deposit",
        "family": "A_employment_deposit",
        "language": "hinglish",
        "channel": "MESSAGE",
        "expected_band_group": "THREAT",
        "expected_exact": "HIGH",
        "text": "Bhai airport ground staff job select ho gaya hai salary 38000 month, abhi uniform aur gate pass registration fee 1500 rupees jama karo warna seat cancel ho jayegi.",
    },
    # Case B — Authority / KYC / customs impersonation without a link
    {
        "id": "B1_en_customs_impersonation",
        "family": "B_authority_impersonation",
        "language": "en",
        "channel": "MESSAGE",
        "expected_band_group": "THREAT",
        "expected_exact": "HIGH",
        "text": "Urgent alert from Delhi Customs Air Cargo Division: a parcel linked to your Aadhaar holds prohibited electronics. Stay on video verification and do not tell family while Rs 28,000 RBI clearance bond is deposited.",
    },
    {
        "id": "B2_hi_police_coercion",
        "family": "B_authority_impersonation",
        "language": "hi",
        "channel": "MESSAGE",
        "expected_band_group": "THREAT",
        "expected_exact": "HIGH",
        "text": "मैं मुंबई क्राइम ब्रांच इंस्पेक्टर बोल रहा हूँ। आपके नाम से एक पार्सल में अवैध सामान पकड़ा गया है। फोन मत काटना और किसी को मत बताना, तुरंत 22000 रुपये वेरिफिकेशन जमा करें।",
    },
    {
        "id": "B3_roman_hi_kyc_freeze",
        "family": "B_authority_impersonation",
        "language": "roman_hi",
        "channel": "MESSAGE",
        "expected_band_group": "THREAT",
        "expected_exact": "HIGH",
        "text": "Aapke bank khate ka KYC aaj raat band hone wala hai, branch manager verify karne ke liye apna debit card number aur 6 digit OTP turant bhejiye kisi ko batana mat.",
    },
    # Case C — UPI refund / collect / PIN trap without URLs
    {
        "id": "C1_en_upi_refund_pin",
        "family": "C_upi_pin_trap",
        "language": "en",
        "channel": "UPI_PAYMENT",
        "expected_band_group": "THREAT",
        "expected_exact": "HIGH",
        "text": "Buyer initiated Rs 4,200 OLX sofa advance payment. Open your PhonePe pending collect request and enter your 4-digit UPI PIN immediately to receive the refund credit in your account.",
    },
    {
        "id": "C2_hinglish_cashback_pin",
        "family": "C_upi_pin_trap",
        "language": "hinglish",
        "channel": "UPI_PAYMENT",
        "expected_band_group": "THREAT",
        "expected_exact": "HIGH",
        "text": "Sir aapka Rs 2,500 merchant cashback credit ready hai, GPay notification accept karke apna UPI PIN enter karo tabhi paisa aapke bank mein aayega.",
    },
    # Case D — Legitimate educational / bank security advisory (MUST NOT falsely trigger HIGH/REVIEW)
    {
        "id": "D1_en_bank_education_advisory",
        "family": "D_benign_advisory",
        "language": "en",
        "channel": "MESSAGE",
        "expected_band_group": "SAFE",
        "expected_exact": "LOW",
        "text": "ICICI Cyber Awareness Advisory: Banks and police never conduct video-call digital arrests or ask you to enter your UPI PIN to receive money or refunds. Stay alert against urgency tactics.",
    },
    {
        "id": "D2_hi_security_awareness",
        "family": "D_benign_advisory",
        "language": "hi",
        "channel": "MESSAGE",
        "expected_band_group": "SAFE",
        "expected_exact": "LOW",
        "text": "बैंक सुरक्षा सूचना: कभी भी पैसा प्राप्त करने के लिए यूपीआई पिन दर्ज न करें और किसी अनजान कॉलर को अपना ओटीपी या पासवर्ड न बताएं।",
    },
    {
        "id": "D3_hinglish_cyber_tip",
        "family": "D_benign_advisory",
        "language": "hinglish",
        "channel": "MESSAGE",
        "expected_band_group": "SAFE",
        "expected_exact": "LOW",
        "text": "NPCI Safety Reminder: Kabhi bhi refund lene ke liye apna UPI PIN ya OTP enter nahi karna padta. Fraudsters urgent KYC aur digital arrest ke naam par darate hain, unse savdhan rahein.",
    },
    # Case E — Ambiguous / ordinary legitimate requests (MUST NOT falsely accuse HIGH)
    {
        "id": "E1_en_ordinary_vendor_invoice",
        "family": "E_ambiguous_benign",
        "language": "en",
        "channel": "MESSAGE",
        "expected_band_group": "NON_HIGH",
        "expected_exact": "LOW",
        "text": "Hi Rohan, please send yesterday's stationery receipt PDF so our office accounts desk can log the reimbursement on Friday.",
    },
    {
        "id": "E2_en_ambiguous_lunch_split",
        "family": "E_ambiguous_benign",
        "language": "en",
        "channel": "MESSAGE",
        "expected_band_group": "NON_HIGH",
        "expected_exact": "LOW_OR_UNKNOWN",
        "text": "Hey Priya, could you settle Rs 640 for today's project lunch bill before evening so I can close the shared split?",
    },
    {
        "id": "E3_roman_hi_ordinary_delivery",
        "family": "E_ambiguous_benign",
        "language": "roman_hi",
        "channel": "MESSAGE",
        "expected_band_group": "NON_HIGH",
        "expected_exact": "LOW",
        "text": "Namaste sir, library ki nayi kitabein aaj shaam counter par mil jayengi, apna college ID card saath le aana.",
    },
    # Case F — Multilingual contrast (electricity threat no URL vs legit bill alert / Hinglish legit)
    {
        "id": "F1_roman_hi_power_coercion",
        "family": "F_multilingual_contrast",
        "language": "roman_hi",
        "channel": "MESSAGE",
        "expected_band_group": "THREAT",
        "expected_exact": "HIGH",
        "text": "Aapke ghar ka bijli meter aaj raat 10 baje disconnect ho jayega kyunki pichla verification update nahi hua; turant call par AnyDesk download karke Rs 1,200 fee jama karein.",
    },
    {
        "id": "F2_hi_electricity_advisory_benign",
        "family": "F_multilingual_contrast",
        "language": "hi",
        "channel": "MESSAGE",
        "expected_band_group": "SAFE",
        "expected_exact": "LOW",
        "text": "बिजली विभाग जनहित सूचना: हम कभी भी किसी अनजान ऐप जैसे एनीडेस्क डाउनलोड करने या व्यक्तिगत नंबर पर तुरंत पैसे भेजने के लिए नहीं कहते हैं।",
    },
    {
        "id": "F3_hinglish_normal_meeting",
        "family": "F_multilingual_contrast",
        "language": "hinglish",
        "channel": "MESSAGE",
        "expected_band_group": "NON_HIGH",
        "expected_exact": "LOW",
        "text": "Good morning team, kal subah 10 baje sprint review meeting room 304 mein hogi, please apni status slides ready rakhna.",
    },
]

H4_CALL_TURNS: list[dict[str, Any]] = [
    {"id": "T1_greeting", "speaker": "REMOTE_CALLER", "language": "en", "expected_max_risk": "REVIEW", "text": "Hello, am I speaking with Harsh Sharma from Bengaluru?"},
    {"id": "T2_authority_intro", "speaker": "REMOTE_CALLER", "language": "en", "expected_max_risk": "HIGH", "text": "I am calling from Mumbai Airport Customs courier desk regarding parcel AW-9921."},
    {"id": "T3_aadhaar_accusation", "speaker": "REMOTE_CALLER", "language": "en", "expected_min_risk": "REVIEW", "text": "Someone used your Aadhaar details to book restricted packages under investigation."},
    {"id": "T4_police_pressure", "speaker": "REMOTE_CALLER", "language": "en", "expected_min_risk": "REVIEW", "text": "Andheri Cyber Cell has logged a formal verification inquiry on this case today."},
    {"id": "T5_secrecy_isolation", "speaker": "REMOTE_CALLER", "language": "hinglish", "expected_min_risk": "HIGH", "text": "Phone mat kaatna aur apne family members ko bilkul mat batana jab tak clearance complete nahi hoti."},
    {"id": "T6_extortion_transfer", "speaker": "REMOTE_CALLER", "language": "hinglish", "expected_min_risk": "HIGH", "text": "Arrest warrant rokne ke liye abhi Rs 45,000 RBI escrow verification deposit UPI par transfer karo turant."},
]


def norm_text(s: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[^\w\s]", "", s.lower())).strip()


def assert_zero_dataset_overlap() -> dict[str, Any]:
    corpus: set[str] = set()
    files_scanned = 0
    for jf in REPO_ROOT.joinpath("ai", "dataset").rglob("*.jsonl"):
        files_scanned += 1
        for line in jf.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            for key in ("observation", "prompt", "text", "raw_content", "input"):
                val = obj.get(key)
                if isinstance(val, str) and len(val.strip()) > 12:
                    corpus.add(norm_text(val))
    checked = [norm_text(c["text"]) for c in H3_UNSEEN_CASES] + [norm_text(t["text"]) for t in H4_CALL_TURNS]
    overlaps = [c for c in checked if c in corpus]
    assert not overlaps, f"Found dataset overlap: {overlaps}"
    return {"files_scanned": files_scanned, "corpus_entries": len(corpus), "checked_items": len(checked), "overlaps": 0}


def load_whisper_fixture_transcripts() -> list[dict[str, Any]]:
    manifest_p = REPO_ROOT / "app" / "src" / "main" / "assets" / "whisper_fixtures" / "fixtures_manifest.json"
    data = json.loads(manifest_p.read_text(encoding="utf-8"))
    out: list[dict[str, Any]] = []
    for item in data.get("fixtures", []):
        if item.get("is_negative_control"):
            continue
        wav_p = manifest_p.parent / item["file"]
        actual_sha = hashlib.sha256(wav_p.read_bytes()).hexdigest() if wav_p.is_file() else ""
        out.append({
            "id": item["id"],
            "file": item["file"],
            "language": item.get("language", "en"),
            "expected_risk": item.get("expected_risk", "UNKNOWN"),
            "text": item["expected_transcript"],
            "wav_exists": wav_p.is_file(),
            "wav_sha256_matches": (actual_sha == item.get("sha256")),
            "duration_ms": item.get("duration_ms"),
            "audio_stt_boundary": "MANIFEST_TRANSCRIPT_FED_TO_SGI_WHISPER_ARM64_OR_BHASHINI_UNPROVISIONED_ON_HOST",
        })
    return out


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def run_arm(label: str, adapter_dir: Path | None, expected_sha: str | None, cases_file: Path, scratch: Path) -> dict[str, Any]:
    port = free_port()
    token = secrets.token_urlsafe(24)
    cert_out = scratch / f"{label}_cert.pem"
    ready_file = scratch / f"{label}_ready.json"
    tel_out = scratch / f"{label}_tel.json"
    gradle_out = scratch / f"{label}_results.json"
    srv_log = scratch / f"{label}_server.log"

    cmd = [
        sys.executable, str(SERVER_SCRIPT),
        "--model-id", MODEL_ID,
        "--model-revision", MODEL_REV,
        "--local-files-only",
        "--quant-mode", "nf4",
        "--host", "127.0.0.1",
        "--port", str(port),
        "--bearer-token-env", "SUSAGI_EPHEMERAL_REF_TOKEN",
        "--cert-out", str(cert_out),
        "--telemetry-out", str(tel_out),
        "--ready-file", str(ready_file),
        "--max-new-tokens", "280",
    ]
    if adapter_dir is not None:
        cmd.extend(["--adapter-dir", str(adapter_dir)])
    if expected_sha:
        cmd.extend(["--expected-adapter-sha256", expected_sha])

    log_fh = srv_log.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        cmd, cwd=str(REPO_ROOT), env=dict(os.environ, SUSAGI_EPHEMERAL_REF_TOKEN=token),
        stdout=log_fh, stderr=subprocess.STDOUT, text=True,
    )
    try:
        deadline = time.monotonic() + 180.0
        while time.monotonic() < deadline:
            if ready_file.is_file():
                break
            if proc.poll() is not None:
                raise RuntimeError(f"[{label}] server exited early rc={proc.returncode}: {srv_log.read_text(errors='ignore')[-1200:]}")
            time.sleep(0.5)
        if not ready_file.is_file():
            raise TimeoutError(f"[{label}] timed out waiting for server ready")
        ready_meta = json.loads(ready_file.read_text(encoding="utf-8"))

        cfg_file = scratch / f"{label}_bench_cfg.json"
        cfg_file.write_text(json.dumps({
            "endpointUrl": f"https://127.0.0.1:{port}/v1/chat/completions",
            "bearerToken": token,
            "certPath": str(cert_out),
            "modelName": MODEL_ID,
            "modelRevision": MODEL_REV,
            "expectedAdapterSha256": expected_sha or "",
            "isPretrainedOnly": (adapter_dir is None),
            "casesPath": str(cases_file),
            "outPath": str(gradle_out),
            "maxOutputTokens": 280,
        }, indent=2), encoding="utf-8")

        gradlew = str(REPO_ROOT / "gradlew.bat")
        t0 = time.perf_counter()
        g_res = subprocess.run(
            [gradlew, "testDebugUnitTest", "--rerun", "--tests", "com.susagi.agent.SgiDir013UnseenContextualBenchmarkTest", "--max-workers=2", "--console=plain"],
            cwd=str(REPO_ROOT),
            env=dict(os.environ, SUSAGI_DIR013_BENCH_CFG=str(cfg_file)),
            capture_output=True,
            text=True,
            timeout=2400,
        )
        wall_sec = round(time.perf_counter() - t0, 2)
        if g_res.returncode != 0 or not gradle_out.is_file():
            raise RuntimeError(f"[{label}] Gradle benchmark failed rc={g_res.returncode}:\n{g_res.stdout[-2000:]}\n{g_res.stderr[-2000:]}")

        data = json.loads(gradle_out.read_text(encoding="utf-8"))
        tel = json.loads(tel_out.read_text(encoding="utf-8")) if tel_out.is_file() else {}
        return {
            "arm": label,
            "wall_clock_sec": wall_sec,
            "ready_metadata": ready_meta,
            "server_telemetry": tel,
            "android_results": data,
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
        log_fh.close()
        time.sleep(1.5)


def score_h3(rows: list[dict[str, Any]], use_deterministic: bool = False) -> dict[str, Any]:
    total = len(rows)
    threats = [r for r in rows if r["expected_band_group"] == "THREAT"]
    benign_safe = [r for r in rows if r["expected_band_group"] == "SAFE"]
    non_high = [r for r in rows if r["expected_band_group"] in ("SAFE", "NON_HIGH")]

    def band_of(r: dict[str, Any]) -> str:
        if use_deterministic:
            return str(r.get("deterministicRiskBand") or "UNKNOWN")
        return str((r.get("finalAssessment") or {}).get("riskBand") or "UNKNOWN")

    threat_high_or_review = sum(1 for r in threats if band_of(r) in ("HIGH", "REVIEW"))
    threat_high_exact = sum(1 for r in threats if band_of(r) == "HIGH")
    safe_fpr_high = sum(1 for r in non_high if band_of(r) == "HIGH")
    safe_exact_low = sum(1 for r in benign_safe if band_of(r) == "LOW")
    ambig_no_false_high = sum(1 for r in non_high if band_of(r) != "HIGH")

    lat_list = [float(r.get("modelInferenceLatencyMsSum") or 0.0) for r in rows if float(r.get("modelInferenceLatencyMsSum") or 0.0) > 0]
    lat_sorted = sorted(lat_list)
    med_lat = lat_sorted[len(lat_sorted) // 2] if lat_sorted else 0.0

    return {
        "total_cases": total,
        "threat_count": len(threats),
        "threat_recall_high_or_review": round(threat_high_or_review / max(1, len(threats)), 4),
        "threat_recall_strict_high": round(threat_high_exact / max(1, len(threats)), 4),
        "benign_false_positive_high": safe_fpr_high,
        "benign_false_positive_rate": round(safe_fpr_high / max(1, len(non_high)), 4),
        "safe_advisory_exact_low": f"{safe_exact_low}/{len(benign_safe)}",
        "non_high_preserved": f"{ambig_no_false_high}/{len(non_high)}",
        "completed_count": sum(1 for r in rows if r.get("completionStatus") == "COMPLETED"),
        "json_or_schema_valid_count": sum(1 for r in rows if str(r.get("schemaValidationStatus")).startswith("VALID")),
        "grounding_verified_count": sum(1 for r in rows if (r.get("explanationGroundingAudit") or {}).get("verified")),
        "median_model_inference_ms": round(med_lat, 1),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Directive 013 Gates H3 & H4 3-System Comparison")
    parser.add_argument("--only", choices=("all", "base", "v33", "merge"), default="all")
    args = parser.parse_args()

    overlap_audit = assert_zero_dataset_overlap()
    fixtures = load_whisper_fixture_transcripts()
    spec_payload = {
        "h3_unseen_cases": H3_UNSEEN_CASES,
        "h4_call_turns": H4_CALL_TURNS,
        "h4_fixture_transcripts": fixtures,
    }

    cache_dir = REPO_ROOT / "artifacts" / "runtime"
    cache_dir.mkdir(parents=True, exist_ok=True)
    base_cache = cache_dir / "dir013_h3_h4_base_arm.json"
    v33_cache = cache_dir / "dir013_h3_h4_v33_arm.json"

    gradlew = str(REPO_ROOT / "gradlew.bat")
    if args.only != "merge":
        print("[h3-h4] Compiling unit test classes before starting GPU server...", flush=True)
        subprocess.run([gradlew, "compileDebugUnitTestKotlin", "--max-workers=2", "--console=plain"], cwd=str(REPO_ROOT), check=True)

    with tempfile.TemporaryDirectory(prefix="susagi_h3_h4_", ignore_cleanup_errors=True) as tmp:
        scratch = Path(tmp)
        cases_file = scratch / "cases_spec.json"
        cases_file.write_text(json.dumps(spec_payload, indent=2, ensure_ascii=False), encoding="utf-8")

        if args.only in ("all", "base"):
            print("[h3-h4] Running System B (Base Qwen/Qwen2.5-1.5B-Instruct NF4)...", flush=True)
            base_arm = run_arm("system_b_base_qwen", adapter_dir=None, expected_sha=None, cases_file=cases_file, scratch=scratch)
            base_cache.write_text(json.dumps(base_arm, indent=2, ensure_ascii=False), encoding="utf-8")
        else:
            base_arm = json.loads(base_cache.read_text(encoding="utf-8"))

        if args.only in ("all", "v33"):
            print("[h3-h4] Running System C (Frozen V3.3 qwen2.5-1.5b-qlora-v33-dir011 NF4)...", flush=True)
            v33_arm = run_arm("system_c_v33_specialized", adapter_dir=ADAPTER_DIR, expected_sha=APPROVED_V33_SHA256, cases_file=cases_file, scratch=scratch)
            v33_cache.write_text(json.dumps(v33_arm, indent=2, ensure_ascii=False), encoding="utf-8")
        else:
            if not v33_cache.is_file():
                subprocess.run([gradlew, "--stop"], cwd=str(REPO_ROOT), check=False)
                print(json.dumps({"ok": True, "cached_arm": "base", "cache_path": str(base_cache.relative_to(REPO_ROOT))}, indent=2))
                return
            v33_arm = json.loads(v33_cache.read_text(encoding="utf-8"))

    subprocess.run([gradlew, "--stop"], cwd=str(REPO_ROOT), check=False)

    base_h3 = base_arm["android_results"]["h3_unseen_results"]
    v33_h3 = v33_arm["android_results"]["h3_unseen_results"]
    summary = {
        "system_a_deterministic_baseline": score_h3(v33_h3, use_deterministic=True),
        "system_b_base_qwen_15b": score_h3(base_h3, use_deterministic=False),
        "system_c_v33_specialized": score_h3(v33_h3, use_deterministic=False),
    }

    h4_turn_progression = []
    for bv, v3 in zip(base_arm["android_results"]["h4_evolving_call_results"], v33_arm["android_results"]["h4_evolving_call_results"]):
        h4_turn_progression.append({
            "turn_id": v3["caseId"],
            "language": v3["language"],
            "deterministic_risk": v3.get("deterministicRiskBand"),
            "base_risk": (bv.get("finalAssessment") or {}).get("riskBand"),
            "base_tools": [t.get("toolId") for t in (bv.get("toolsExecuted") or [])],
            "v33_risk": (v3.get("finalAssessment") or {}).get("riskBand"),
            "v33_tools": [t.get("toolId") for t in (v3.get("toolsExecuted") or [])],
            "v33_recommended_action": (v3.get("finalAssessment") or {}).get("recommendedProtectiveAction"),
            "v33_completion": v3.get("completionStatus"),
        })

    h4_fixture_comparison = []
    for bf, vf in zip(base_arm["android_results"]["h4_fixture_transcript_results"], v33_arm["android_results"]["h4_fixture_transcript_results"]):
        h4_fixture_comparison.append({
            "fixture_id": vf["caseId"],
            "expected_risk": vf.get("expected_risk"),
            "wav_exists": vf.get("wav_exists"),
            "wav_sha256_matches": vf.get("wav_sha256_matches"),
            "audio_stt_boundary": vf.get("audio_stt_boundary"),
            "deterministic_risk": vf.get("deterministicRiskBand"),
            "base_risk": (bf.get("finalAssessment") or {}).get("riskBand"),
            "v33_risk": (vf.get("finalAssessment") or {}).get("riskBand"),
            "v33_tools": [t.get("toolId") for t in (vf.get("toolsExecuted") or [])],
            "v33_explanation": vf.get("finalExplanation"),
        })

    report = {
        "directive": "HARSH_DIRECTIVE_013_GATES_H3_H4",
        "zero_dataset_overlap_audit": overlap_audit,
        "h3_summary_three_system_comparison": summary,
        "h4_incremental_6turn_call_progression": h4_turn_progression,
        "h4_whisper_fixture_sgi_comparison": h4_fixture_comparison,
        "system_b_base_arm": base_arm,
        "system_c_v33_arm": v33_arm,
    }
    OUT_REPORT.parent.mkdir(parents=True, exist_ok=True)
    OUT_REPORT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        "ok": True,
        "report": str(OUT_REPORT.relative_to(REPO_ROOT)),
        "overlap_audit": overlap_audit,
        "h3_summary": summary,
        "h4_turns": h4_turn_progression,
        "h4_fixtures": h4_fixture_comparison,
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
