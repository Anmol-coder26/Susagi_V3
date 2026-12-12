#!/usr/bin/env python3
"""Directive 012 P0 — Live End-to-End Android Guardian Side-by-Side Comparison:
Base `Qwen/Qwen2.5-1.5B-Instruct` vs Frozen `qwen2.5-1.5b-qlora-v33-dir011`.

Starts `ai/inference/reference_inference_server.py` sequentially over loopback TLS HTTPS
with ephemeral X.509 pinning + Bearer token auth (never written into committed reports),
then invokes Anmol's actual Android JVM `SgiLiveHostedComparisonIntegrationTest` via Gradle
(`RemoteReferenceAgentModelClient` -> `IntelligenceModeRouter` -> `GuardianAgentOrchestrator` ->
`SecurityToolRegistry`), collecting identical-input traces and saving the merged comparison report
to `ai/reports/dir012_live_android_base_vs_v33_report.json`.
"""

from __future__ import annotations

import json
import os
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
OUT_REPORT = REPO_ROOT / "ai" / "reports" / "dir012_live_android_base_vs_v33_report.json"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def run_single_arm(label: str, adapter_dir: Path | None, scratch: Path) -> dict[str, Any]:
    port = free_port()
    token = secrets.token_urlsafe(24)
    cert_out = scratch / f"{label}_cert.pem"
    ready_file = scratch / f"{label}_ready.json"
    telemetry_out = scratch / f"{label}_server_telemetry.json"
    gradle_out = scratch / f"{label}_android_traces.json"
    srv_log = scratch / f"{label}_server.log"

    cmd = [
        sys.executable,
        str(SERVER_SCRIPT),
        "--model-id", "Qwen/Qwen2.5-1.5B-Instruct",
        "--model-revision", "989aa7980e4cf806f80c7fef2b1adb7bc71aa306",
        "--local-files-only",
        "--quant-mode", "nf4",
        "--host", "127.0.0.1",
        "--port", str(port),
        "--bearer-token-env", "SUSAGI_EPHEMERAL_REF_TOKEN",
        "--cert-out", str(cert_out),
        "--telemetry-out", str(telemetry_out),
        "--ready-file", str(ready_file),
        "--max-new-tokens", "280",
    ]
    if adapter_dir is not None:
        cmd.extend(["--adapter-dir", str(adapter_dir)])

    env = dict(os.environ, SUSAGI_EPHEMERAL_REF_TOKEN=token)
    with srv_log.open("w", encoding="utf-8") as log_fh:
        proc = subprocess.Popen(cmd, cwd=str(REPO_ROOT), env=env, stdout=log_fh, stderr=subprocess.STDOUT, text=True)

    try:
        for _ in range(180):
            if ready_file.is_file():
                break
            if proc.poll() is not None:
                raise RuntimeError(f"[{label}] TLS reference server exited early (rc={proc.returncode}): {srv_log.read_text(encoding='utf-8', errors='ignore')}")
            time.sleep(0.5)
        if not ready_file.is_file():
            raise TimeoutError(f"[{label}] Timed out waiting for server ready file")

        ready_info = json.loads(ready_file.read_text(encoding="utf-8"))
        adapter_sha = str(ready_info.get("adapter_sha256") or "")
        is_pretrained_only = bool(ready_info.get("is_pretrained_only", True))

        live_cfg_file = scratch / f"{label}_live_cfg.json"
        live_cfg_file.write_text(
            json.dumps(
                {
                    "endpointUrl": ready_info["endpoint"],
                    "bearerToken": token,
                    "certPath": str(cert_out),
                    "modelName": "Qwen/Qwen2.5-1.5B-Instruct",
                    "modelRevision": ready_info.get("model_revision", "989aa7980e4cf806f80c7fef2b1adb7bc71aa306"),
                    "adapterRevision": adapter_sha,
                    "isPretrainedOnly": is_pretrained_only,
                    "outPath": str(gradle_out),
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        gradlew = str(REPO_ROOT / ("gradlew.bat" if os.name == "nt" else "gradlew"))
        gradle_cmd = [
            gradlew,
            "testDebugUnitTest",
            "--tests", "com.susagi.agent.SgiLiveHostedComparisonIntegrationTest",
            "--no-daemon",
            "--max-workers=2",
        ]
        gradle_env = dict(os.environ, SUSAGI_LIVE_REF_CFG=str(live_cfg_file))
        t0 = time.perf_counter()
        res = subprocess.run(gradle_cmd, cwd=str(REPO_ROOT), env=gradle_env, capture_output=True, text=True, timeout=600)
        wall_sec = round(time.perf_counter() - t0, 2)
        if res.returncode != 0:
            raise RuntimeError(
                f"[{label}] Gradle SgiLiveHostedComparisonIntegrationTest failed (rc={res.returncode}):\n"
                f"STDOUT:\n{res.stdout[-3000:]}\nSTDERR:\n{res.stderr[-2000:]}"
            )
        if not gradle_out.is_file():
            raise RuntimeError(f"[{label}] Missing Gradle output file {gradle_out}")

        android_data = json.loads(gradle_out.read_text(encoding="utf-8"))
        server_tel = json.loads(telemetry_out.read_text(encoding="utf-8")) if telemetry_out.is_file() else {}
        return {
            "arm": label,
            "wall_clock_sec": wall_sec,
            "server_ready_metadata": ready_info,
            "server_telemetry": {
                "model_id": server_tel.get("model_id"),
                "model_revision": server_tel.get("model_revision"),
                "adapter_id": server_tel.get("adapter_id"),
                "adapter_sha256": server_tel.get("adapter_sha256"),
                "is_specialized_model": server_tel.get("is_specialized_model"),
                "is_pretrained_only": server_tel.get("is_pretrained_only"),
                "quant_mode": server_tel.get("quant_mode"),
                "device": server_tel.get("device"),
                "model_load_seconds": server_tel.get("model_load_seconds"),
                "requests_served": server_tel.get("requests_served"),
            },
            "android_suite": android_data,
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
        time.sleep(1.5)


def main() -> None:
    if not (ADAPTER_DIR / "adapter_model.safetensors").is_file():
        raise SystemExit(f"Frozen adapter missing: {ADAPTER_DIR}")

    with tempfile.TemporaryDirectory(prefix="susagi_dir012_live_") as tmp:
        scratch = Path(tmp)
        print("[dir012-live] Running Arm 1/2: Base Qwen/Qwen2.5-1.5B-Instruct (TLS + Pinning + Bearer)...", flush=True)
        base_arm = run_single_arm("base_qwen25_15b", None, scratch)
        print("[dir012-live] Running Arm 2/2: Frozen V3.3 Adapter qwen2.5-1.5b-qlora-v33-dir011...", flush=True)
        v33_arm = run_single_arm("v33_dir011_adapter", ADAPTER_DIR, scratch)

    base_by_id = {s["scenarioId"]: s for s in base_arm["android_suite"]["scenarios"]}
    v33_by_id = {s["scenarioId"]: s for s in v33_arm["android_suite"]["scenarios"]}
    comparison: list[dict[str, Any]] = []
    for sid, v33_sc in v33_by_id.items():
        base_sc = base_by_id.get(sid, {})
        comparison.append({
            "scenario_id": sid,
            "language": v33_sc.get("language"),
            "base": {
                "disclosure_label": base_sc.get("disclosureLabel"),
                "model_identity": base_sc.get("modelIdentity"),
                "completion_status": base_sc.get("completionStatus"),
                "schema_status": base_sc.get("schemaValidationStatus"),
                "risk_band": (base_sc.get("finalAssessment") or {}).get("riskBand"),
                "tools_executed": [t.get("toolId") for t in (base_sc.get("toolsExecuted") or [])],
                "model_selected_tools": (base_sc.get("perRequestInferenceTelemetry") or {}).get("modelSelectedToolsExecuted"),
                "is_completed_agentic": (base_sc.get("perRequestInferenceTelemetry") or {}).get("isCompletedAgenticInvestigation"),
                "grounding_verified": (base_sc.get("explanationGroundingAudit") or {}).get("verified"),
            },
            "v33_specialized": {
                "disclosure_label": v33_sc.get("disclosureLabel"),
                "model_identity": v33_sc.get("modelIdentity"),
                "completion_status": v33_sc.get("completionStatus"),
                "schema_status": v33_sc.get("schemaValidationStatus"),
                "risk_band": (v33_sc.get("finalAssessment") or {}).get("riskBand"),
                "tools_executed": [t.get("toolId") for t in (v33_sc.get("toolsExecuted") or [])],
                "model_selected_tools": (v33_sc.get("perRequestInferenceTelemetry") or {}).get("modelSelectedToolsExecuted"),
                "is_completed_agentic": (v33_sc.get("perRequestInferenceTelemetry") or {}).get("isCompletedAgenticInvestigation"),
                "grounding_verified": (v33_sc.get("explanationGroundingAudit") or {}).get("verified"),
                "independent_authorization": v33_sc.get("independentAuthorization"),
                "execution_outcome": v33_sc.get("executionOutcome"),
            },
        })

    report = {
        "directive": "HARSH_DIRECTIVE_012_P0_LIVE_ANDROID_INTEGRATION",
        "server_script": "ai/inference/reference_inference_server.py",
        "android_test_class": "com.susagi.agent.SgiLiveHostedComparisonIntegrationTest",
        "transport": "HTTPS_TLS_1_2+_X509_PINNED_BEARER_AUTH",
        "base_arm": base_arm,
        "v33_specialized_arm": v33_arm,
        "side_by_side_comparison": comparison,
    }
    OUT_REPORT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print("WROTE:", OUT_REPORT)
    print(json.dumps({"side_by_side_comparison": comparison}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
