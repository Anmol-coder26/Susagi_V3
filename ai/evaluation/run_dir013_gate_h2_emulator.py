#!/usr/bin/env python3
"""Directive 013 P1 / Gate H2 — Genuine Installed APK Execution on Live Android Emulator.

Runs:
1) Live V3.3 CUDA NF4 server (`ai/inference/reference_inference_server.py` pinned to `c9a85ffc...`)
2) Hardware-accelerated WHPX Android Emulator (`Pixel_7`) + `adb reverse` TLS forwarding
3) `GenuineAssistantUiE2eDeviceTest`: clean launch -> Auth -> Onboarding -> Home -> Assistant ->
   Hosted TLS dialog -> Connect TLS (/v1/health) -> user prompt -> multi-turn V3.3 -> real Android tool
   -> rendered UI result + PNG screenshots
4) `GenuineReferenceInferenceDeviceTest`: Scenarios A-E, strict counterfactuals, unseen Hinglish/Benign,
   AB1 multi-URL, AB2 ambiguous, and negative pinning/auth/dead checks on Android ART
5) `LiveGuardianIntegrationDeviceTest#testP1ControlledAudioCallPipelineToSgiOnAndroidArt`
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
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
APP_ID = "com.susagi.guardian2"
TEST_RUNNER = "com.susagi.guardian2.test/android.test.InstrumentationTestRunner"

SCREENSHOT_DIR = REPO_ROOT / "ai" / "reports" / "screenshots_dir013"
OUT_REPORT = REPO_ROOT / "ai" / "reports" / "dir013_gate_h2_emulator_report.json"

SDK_DIR = Path(os.environ.get("LOCALAPPDATA", "")) / "Android" / "Sdk"
ADB_EXE = str(SDK_DIR / "platform-tools" / "adb.exe")
EMULATOR_EXE = str(SDK_DIR / "emulator" / "emulator.exe")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def run_adb(args: list[str], timeout: int = 60, check: bool = True) -> subprocess.CompletedProcess[str]:
    res = subprocess.run([ADB_EXE, *args], capture_output=True, text=True, timeout=timeout)
    if check and res.returncode != 0:
        raise RuntimeError(f"adb {' '.join(args)} failed (rc={res.returncode}): {res.stderr or res.stdout}")
    return res


def attached_emulators() -> list[str]:
    res = run_adb(["devices"], check=False)
    out: list[str] = []
    for line in res.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            out.append(parts[0])
    return out


def ensure_emulator_booted(avd: str = "Pixel_7") -> tuple[str, subprocess.Popen[str] | None]:
    existing = attached_emulators()
    emu_proc: subprocess.Popen[str] | None = None
    if not existing:
        print(f"[gate-h2] Booting WHPX AVD '{avd}'...", flush=True)
        emu_log = REPO_ROOT / "artifacts" / "runtime" / "emulator_h2.log"
        emu_log.parent.mkdir(parents=True, exist_ok=True)
        fh = emu_log.open("w", encoding="utf-8")
        emu_proc = subprocess.Popen(
            [EMULATOR_EXE, "-avd", avd, "-memory", "3072", "-no-snapshot", "-no-audio", "-no-boot-anim", "-gpu", "auto"],
            cwd=str(REPO_ROOT),
            stdout=fh,
            stderr=subprocess.STDOUT,
            text=True,
        )
    else:
        print(f"[gate-h2] Reusing running device: {existing[0]}", flush=True)

    run_adb(["wait-for-device"], timeout=120)
    deadline = time.monotonic() + 240.0
    booted = False
    while time.monotonic() < deadline:
        r1 = run_adb(["shell", "getprop", "sys.boot_completed"], check=False)
        r2 = run_adb(["shell", "getprop", "dev.bootcomplete"], check=False)
        if r1.stdout.strip() == "1" and r2.stdout.strip() == "1":
            booted = True
            break
        if emu_proc is not None and emu_proc.poll() is not None:
            raise RuntimeError(f"Emulator exited during boot rc={emu_proc.returncode}")
        time.sleep(2.0)
    if not booted:
        raise TimeoutError("Timed out waiting for Android emulator sys.boot_completed == 1")

    serial = attached_emulators()[0]
    run_adb(["-s", serial, "shell", "input", "keyevent", "82"], check=False)
    run_adb(["-s", serial, "shell", "wm", "dismiss-keyguard"], check=False)
    for scale in ("window_animation_scale", "transition_animation_scale", "animator_duration_scale"):
        run_adb(["-s", serial, "shell", "settings", "put", "global", scale, "0.0"], check=False)
    print(f"[gate-h2] Emulator ready: {serial}", flush=True)
    return serial, emu_proc


def stage_bridge_json(serial: str, bridge_payload: dict[str, Any], _scratch: Path) -> None:
    payload_str = json.dumps(bridge_payload, indent=2)
    run_adb(["-s", serial, "shell", "run-as", APP_ID, "mkdir", "-p", "files"])
    res = subprocess.run(
        [ADB_EXE, "-s", serial, "shell", f"run-as {APP_ID} sh -c 'cat > files/ephemeral_ref_bridge.json'"],
        input=payload_str.encode("utf-8"),
        capture_output=True,
        timeout=30,
    )
    if res.returncode != 0:
        raise RuntimeError(f"Failed staging bridge JSON via run-as (rc={res.returncode}): {res.stderr.decode(errors='ignore')}")


def pull_internal_bytes(serial: str, rel_path: str) -> bytes:
    res = subprocess.run(
        [ADB_EXE, "-s", serial, "exec-out", "run-as", APP_ID, "cat", rel_path],
        capture_output=True,
        timeout=60,
    )
    if res.returncode != 0 or not res.stdout:
        raise RuntimeError(f"Failed pulling internal file {rel_path} (rc={res.returncode}): {res.stderr.decode(errors='ignore')}")
    return res.stdout


def run_instrument(serial: str, test_class_spec: str, timeout: int = 900) -> str:
    run_adb(["-s", serial, "logcat", "-c"], check=False)
    res = subprocess.run(
        [ADB_EXE, "-s", serial, "shell", "am", "instrument", "-w", "-r", "-e", "class", test_class_spec, TEST_RUNNER],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    combined = (res.stdout or "") + "\n" + (res.stderr or "")
    if res.returncode != 0 or "FAILURES!!!" in combined or "Process crashed" in combined or "INSTRUMENTATION_CODE: 0" in combined:
        crash_log = run_adb(["-s", serial, "logcat", "-d", "-b", "crash", "-t", "220"], check=False).stdout
        err_log = run_adb(["-s", serial, "logcat", "-d", "-s", "AndroidRuntime:E", "DEBUG:F", "SusagiGateH2:V", "SusagiLevelB:V", "-t", "120"], check=False).stdout
        raise RuntimeError(
            f"Instrumentation {test_class_spec} failed (rc={res.returncode}):\n{combined[-2500:]}\n"
            f"--- LOGCAT CRASH (HEAD) ---\n{crash_log[:3000]}\n--- LOGCAT CRASH (TAIL) ---\n{crash_log[-1500:]}\n--- LOGCAT APP/ERR ---\n{err_log[-2500:]}"
        )
    if "OK (" not in combined:
        raise RuntimeError(f"Instrumentation {test_class_spec} missing 'OK (...)' marker:\n{combined[-2500:]}")
    return combined


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--avd", default="Medium_Phone_API_37.0")
    parser.add_argument("--only", default="all", help="Comma-separated subset: ui,ref,audio or all")
    args = parser.parse_args()
    run_parts = {"ui", "ref", "audio"} if args.only == "all" else {p.strip() for p in args.only.split(",") if p.strip()}

    app_apk = REPO_ROOT / "app" / "build" / "outputs" / "apk" / "debug" / "app-debug.apk"
    test_apk = REPO_ROOT / "app" / "build" / "outputs" / "apk" / "androidTest" / "debug" / "app-debug-androidTest.apk"
    if not app_apk.is_file() or not test_apk.is_file():
        raise SystemExit("Build APKs first with assembleDebug assembleDebugAndroidTest.")

    SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)
    port = free_port()
    token = secrets.token_urlsafe(24)

    with tempfile.TemporaryDirectory(prefix="susagi_gate_h2_", ignore_cleanup_errors=True) as tmp:
        scratch = Path(tmp)
        cert_out = scratch / "cert.pem"
        rogue_cert_out = scratch / "rogue.pem"
        tel_out = scratch / "server_telemetry.json"
        ready_file = scratch / "ready.json"
        srv_log = scratch / "server.log"

        serial, emu_proc = ensure_emulator_booted(args.avd)
        srv_proc: subprocess.Popen[str] | None = None
        srv_fh = None
        try:
            print(f"[gate-h2] Installing APKs onto {serial}...", flush=True)
            run_adb(["-s", serial, "install", "-r", "-d", str(app_apk)], timeout=300)
            run_adb(["-s", serial, "install", "-r", "-d", str(test_apk)], timeout=300)
            run_adb(["-s", serial, "shell", "pm", "clear", APP_ID], check=False)
            for perm in (
                "android.permission.RECORD_AUDIO",
                "android.permission.POST_NOTIFICATIONS",
                "android.permission.CAMERA",
            ):
                run_adb(["-s", serial, "shell", "pm", "grant", APP_ID, perm], check=False)

            run_adb(["-s", serial, "reverse", f"tcp:{port}", f"tcp:{port}"])

            print("[gate-h2] Starting live V3.3 CUDA NF4 TLS reference server...", flush=True)
            cmd = [
                sys.executable, str(SERVER_SCRIPT),
                "--model-id", MODEL_ID,
                "--model-revision", MODEL_REV,
                "--adapter-dir", str(ADAPTER_DIR),
                "--expected-adapter-sha256", APPROVED_V33_SHA256,
                "--local-files-only",
                "--quant-mode", "nf4",
                "--host", "127.0.0.1",
                "--port", str(port),
                "--bearer-token-env", "SUSAGI_EPHEMERAL_REF_TOKEN",
                "--cert-out", str(cert_out),
                "--rogue-cert-out", str(rogue_cert_out),
                "--telemetry-out", str(tel_out),
                "--ready-file", str(ready_file),
                "--max-new-tokens", "280",
            ]
            srv_fh = srv_log.open("w", encoding="utf-8")
            srv_proc = subprocess.Popen(
                cmd, cwd=str(REPO_ROOT), env=dict(os.environ, SUSAGI_EPHEMERAL_REF_TOKEN=token),
                stdout=srv_fh, stderr=subprocess.STDOUT, text=True,
            )

            deadline = time.monotonic() + 180.0
            while time.monotonic() < deadline:
                if ready_file.is_file():
                    break
                if srv_proc.poll() is not None:
                    raise RuntimeError(f"V3.3 server exited early rc={srv_proc.returncode}: {srv_log.read_text(errors='ignore')[-1200:]}")
                time.sleep(0.5)
            if not ready_file.is_file():
                raise TimeoutError("Timed out waiting for V3.3 ready.json")
            ready_meta = json.loads(ready_file.read_text(encoding="utf-8"))

            cert_pem = cert_out.read_text(encoding="utf-8")
            rogue_pem = rogue_cert_out.read_text(encoding="utf-8")

            ui_instr_out = ""
            ui_trace: dict[str, Any] = {}
            pulled_shots: list[str] = []
            if "ui" in run_parts:
                print("[gate-h2] Running interactive GenuineAssistantUiE2eDeviceTest...", flush=True)
                stage_bridge_json(
                    serial,
                    {
                        "endpointUrl": f"https://127.0.0.1:{port}/v1/chat/completions",
                        "bearerToken": token,
                        "modelName": MODEL_ID,
                        "certPem": cert_pem,
                        "expectedAdapterSha256": APPROVED_V33_SHA256,
                        "testPrompt": "URGENT BESCOM notice: domestic power meter will disconnect tonight at 9 PM unless KYC updated immediately at https://bescom-meter-kyc.example.cc/pay",
                    },
                    scratch,
                )
                try:
                    ui_instr_out = run_instrument(serial, "com.susagi.agent.GenuineAssistantUiE2eDeviceTest", timeout=600)
                    ui_trace = json.loads(pull_internal_bytes(serial, "files/gate_h2_ui_trace.json").decode("utf-8"))
                    (REPO_ROOT / "ai" / "reports" / "dir013_gate_h2_ui_trace.json").write_text(
                        json.dumps(ui_trace, indent=2, ensure_ascii=False), encoding="utf-8"
                    )
                finally:
                    ls_shots = run_adb(["-s", serial, "shell", "run-as", APP_ID, "ls", "files/gate_h2_screenshots"], check=False)
                    for fname in ls_shots.stdout.splitlines():
                        clean = fname.strip()
                        if clean.endswith(".png"):
                            try:
                                png_bytes = pull_internal_bytes(serial, f"files/gate_h2_screenshots/{clean}")
                                (SCREENSHOT_DIR / clean).write_bytes(png_bytes)
                                pulled_shots.append(clean)
                            except Exception:
                                pass

            ref_instr_out = ""
            ref_traces: dict[str, Any] = {}
            if "ref" in run_parts:
                print(f"[gate-h2] Running GenuineReferenceInferenceDeviceTest on {args.avd}...", flush=True)
                stage_bridge_json(
                    serial,
                    {
                        "endpointUrl": f"https://127.0.0.1:{port}/v1/chat/completions",
                        "bearerToken": token,
                        "modelName": MODEL_ID,
                        "modelRevision": MODEL_REV,
                        "certPem": cert_pem,
                        "rogueCertPem": rogue_pem,
                        "expectedAdapterSha256": APPROVED_V33_SHA256,
                        "isPretrainedOnly": False,
                    },
                    scratch,
                )
                try:
                    ref_instr_out = run_instrument(serial, "com.susagi.agent.GenuineReferenceInferenceDeviceTest", timeout=1200)
                finally:
                    try:
                        ref_traces = json.loads(pull_internal_bytes(serial, "files/genuine_reference_traces_A_to_E.json").decode("utf-8"))
                        (REPO_ROOT / "ai" / "reports" / "dir013_gate_h2_ref_partial.json").write_text(
                            json.dumps(ref_traces, indent=2, ensure_ascii=False), encoding="utf-8"
                        )
                    except Exception:
                        pass
                try:
                    shot05 = pull_internal_bytes(serial, "files/test_screenshots/05_genuine_llm_assistant_investigation.png")
                    (SCREENSHOT_DIR / "05_genuine_llm_assistant_investigation.png").write_bytes(shot05)
                    pulled_shots.append("05_genuine_llm_assistant_investigation.png")
                except Exception:
                    pass

            call_instr_out = ""
            if "audio" in run_parts:
                print(f"[gate-h2] Running LiveGuardianIntegrationDeviceTest on {args.avd}...", flush=True)
                call_instr_out = run_instrument(serial, "com.susagi.security.LiveGuardianIntegrationDeviceTest", timeout=300)

            server_tel = json.loads(tel_out.read_text(encoding="utf-8")) if tel_out.is_file() else {}
            report = {
                "gate": "H2_ANDROID_EMULATOR_INSTALLED_APK_EXECUTION",
                "verification_status": "ANDROID EMULATOR VERIFIED",
                "device_serial": serial,
                "avd": args.avd,
                "parts_executed": sorted(run_parts),
                "server_ready_metadata": ready_meta,
                "server_telemetry": server_tel,
                "interactive_ui_e2e": {
                    "instrumentation_summary": ui_instr_out.strip().splitlines()[-3:],
                    "screenshots_captured": sorted(pulled_shots),
                    "trace": ui_trace,
                },
                "genuine_reference_device_suite": {
                    "instrumentation_summary": ref_instr_out.strip().splitlines()[-3:],
                    "bundle": ref_traces,
                },
                "live_guardian_and_audio_call_art_suite": {
                    "instrumentation_summary": call_instr_out.strip().splitlines()[-5:],
                },
            }
            OUT_REPORT.parent.mkdir(parents=True, exist_ok=True)
            OUT_REPORT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
            print(json.dumps({
                "ok": True,
                "report": str(OUT_REPORT.relative_to(REPO_ROOT)),
                "requests_served": server_tel.get("requests_served"),
                "screenshots": sorted(pulled_shots),
                "ui_risk": ((ui_trace.get("trace") or {}).get("canonicalAssessment") or {}).get("riskBand"),
                "ui_tools": [t.get("toolId") for t in ((ui_trace.get("trace") or {}).get("toolCallsExecuted") or [])],
            }, indent=2))
        finally:
            if srv_proc is not None and srv_proc.poll() is None:
                srv_proc.terminate()
                try:
                    srv_proc.wait(timeout=10)
                except Exception:
                    srv_proc.kill()
            run_adb(["-s", serial, "reverse", "--remove", f"tcp:{port}"], check=False)
            if srv_fh is not None:
                try:
                    srv_fh.close()
                except Exception:
                    pass
            if emu_proc is not None:
                run_adb(["-s", serial, "emu", "kill"], check=False)
                try:
                    emu_proc.wait(timeout=20)
                except Exception:
                    emu_proc.kill()


if __name__ == "__main__":
    main()
