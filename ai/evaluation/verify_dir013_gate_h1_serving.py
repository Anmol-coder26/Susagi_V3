#!/usr/bin/env python3
"""Directive 013 P0 / Gate H1 — Live End-to-End V3.3 Serving & Fail-Closed Identity Verification."""

from __future__ import annotations

import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVER_SCRIPT = REPO_ROOT / "ai" / "inference" / "reference_inference_server.py"
SERVE_SUPERVISOR = REPO_ROOT / "ai" / "inference" / "serve_v33_research.py"
ADAPTER_DIR = REPO_ROOT / "artifacts" / "checkpoints" / "qwen2.5-1.5b-qlora-v33-dir011"
APPROVED_V33_SHA256 = "c9a85ffc2898e0bfb119480220dc8d0dfa1defa64ff14eb45bf8ac1a299168b1"
MODEL_ID = "Qwen/Qwen2.5-1.5B-Instruct"
MODEL_REV = "989aa7980e4cf806f80c7fef2b1adb7bc71aa306"
OUT_REPORT = REPO_ROOT / "ai" / "reports" / "dir013_gate_h1_serving_report.json"

sys.path.insert(0, str(REPO_ROOT / "ai" / "inference"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "cloud"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "research"))
import serve_v33_research as sup  # noqa: E402
from shared_agent_contract import ANDROID_TRUSTED_SYSTEM_PROMPT, build_android_prompt_user_payload  # noqa: E402


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def http_req(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body_bytes: bytes | None = None,
    cafile: Path | None = None,
    timeout: float = 90.0,
) -> tuple[int, dict[str, Any]]:
    ctx = ssl.create_default_context()
    if cafile is not None:
        ctx.load_verify_locations(cafile=str(cafile))
    req = urllib.request.Request(url, data=body_bytes, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as he:
        raw = he.read().decode("utf-8", errors="ignore")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw}
        return he.code, parsed


def start_server(
    scratch: Path,
    tag: str,
    port: int,
    token: str,
    adapter_dir: str | None,
    expected_sha: str | None,
) -> tuple[subprocess.Popen[str], Path, Path, Path, Path]:
    cert_out = scratch / f"{tag}_cert.pem"
    rogue_cert_out = scratch / f"{tag}_rogue.pem"
    tel_out = scratch / f"{tag}_telemetry.json"
    ready_file = scratch / f"{tag}_ready.json"
    log_path = scratch / f"{tag}_server.log"

    cmd = [
        sys.executable,
        str(SERVER_SCRIPT),
        "--model-id", MODEL_ID,
        "--model-revision", MODEL_REV,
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
    if adapter_dir:
        cmd.extend(["--adapter-dir", adapter_dir])
    if expected_sha:
        cmd.extend(["--expected-adapter-sha256", expected_sha])

    env = dict(os.environ, SUSAGI_EPHEMERAL_REF_TOKEN=token)
    log_fh = log_path.open("w", encoding="utf-8")
    proc = subprocess.Popen(cmd, cwd=str(REPO_ROOT), env=env, stdout=log_fh, stderr=subprocess.STDOUT, text=True)
    return proc, cert_out, rogue_cert_out, tel_out, ready_file


def wait_ready(proc: subprocess.Popen[str], ready_file: Path, log_path: Path, timeout_sec: float = 180.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if ready_file.is_file():
            return json.loads(ready_file.read_text(encoding="utf-8"))
        if proc.poll() is not None:
            raise RuntimeError(f"Server exited early rc={proc.returncode}: {log_path.read_text(errors='ignore')[-1200:]}")
        time.sleep(0.5)
    raise TimeoutError("Timed out waiting for ready_file")


def main() -> None:
    results: dict[str, Any] = {
        "gate": "H1_OPERATIONAL_V33_SERVING",
        "server_script": "ai/inference/reference_inference_server.py",
        "approved_v33_adapter_sha256": APPROVED_V33_SHA256,
        "positive_checks": {},
        "negative_fail_closed_checks": {},
        "remote_tunnel_check": {},
    }

    with tempfile.TemporaryDirectory(prefix="susagi_gate_h1_") as tmp:
        scratch = Path(tmp)
        token = secrets.token_urlsafe(24)

        # ------------------------------------------------------------------
        # NEGATIVE 1: Wrong --expected-adapter-sha256 refuses startup
        # ------------------------------------------------------------------
        p_wrong_sha = subprocess.run(
            [
                sys.executable, str(SERVER_SCRIPT),
                "--model-id", MODEL_ID,
                "--model-revision", MODEL_REV,
                "--local-files-only",
                "--quant-mode", "nf4",
                "--adapter-dir", str(ADAPTER_DIR),
                "--expected-adapter-sha256", "0" * 64,
                "--port", str(free_port()),
                "--cert-out", str(scratch / "neg1_cert.pem"),
                "--telemetry-out", str(scratch / "neg1_tel.json"),
            ],
            cwd=str(REPO_ROOT),
            env=dict(os.environ, SUSAGI_EPHEMERAL_REF_TOKEN=token),
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert p_wrong_sha.returncode != 0, "Wrong expected adapter SHA-256 MUST fail closed"
        assert "Adapter SHA-256 mismatch" in (p_wrong_sha.stderr + p_wrong_sha.stdout)
        results["negative_fail_closed_checks"]["wrong_adapter_checksum"] = {
            "passed": True,
            "returncode": p_wrong_sha.returncode,
            "message": "Adapter SHA-256 mismatch enforced",
        }

        # ------------------------------------------------------------------
        # NEGATIVE 2: Missing adapter dir refuses startup
        # ------------------------------------------------------------------
        p_missing_ad = subprocess.run(
            [
                sys.executable, str(SERVER_SCRIPT),
                "--model-id", MODEL_ID,
                "--model-revision", MODEL_REV,
                "--local-files-only",
                "--quant-mode", "nf4",
                "--adapter-dir", "artifacts/checkpoints/nonexistent_v99_adapter",
                "--port", str(free_port()),
                "--cert-out", str(scratch / "neg2_cert.pem"),
                "--telemetry-out", str(scratch / "neg2_tel.json"),
            ],
            cwd=str(REPO_ROOT),
            env=dict(os.environ, SUSAGI_EPHEMERAL_REF_TOKEN=token),
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert p_missing_ad.returncode != 0, "Missing adapter dir MUST fail closed"
        results["negative_fail_closed_checks"]["missing_adapter_dir"] = {
            "passed": True,
            "returncode": p_missing_ad.returncode,
            "message": "Missing adapter weights rejected",
        }

        # ------------------------------------------------------------------
        # POSITIVE + NEGATIVES ON LIVE V3.3 CUDA NF4 SERVER
        # ------------------------------------------------------------------
        port = free_port()
        proc, cert_out, rogue_cert_out, tel_out, ready_file = start_server(
            scratch, "v33_live", port, token, str(ADAPTER_DIR), APPROVED_V33_SHA256
        )
        tunnel_proc = None
        try:
            ready = wait_ready(proc, ready_file, scratch / "v33_live_server.log")
            results["positive_checks"]["ready_metadata"] = {
                "model_id": ready["model_id"],
                "model_revision": ready["model_revision"],
                "adapter_id": ready["adapter_id"],
                "adapter_sha256": ready["adapter_sha256"],
                "is_specialized_model": ready["is_specialized_model"],
                "quant_mode": ready["quant_mode"],
                "load_seconds": ready["load_seconds"],
                "research_mode_only": ready["research_mode_only"],
            }
            assert ready["adapter_sha256"] == APPROVED_V33_SHA256
            assert ready["is_specialized_model"] is True

            # Health checks (/v1/health & /health)
            st_h1, health_json = http_req(
                f"https://127.0.0.1:{port}/v1/health",
                headers={"Authorization": f"Bearer {token}"},
                cafile=cert_out,
            )
            st_h2, _ = http_req(
                f"https://127.0.0.1:{port}/health",
                headers={"Authorization": f"Bearer {token}"},
                cafile=cert_out,
            )
            assert st_h1 == 200 and st_h2 == 200
            assert health_json["adapter_sha256"] == APPROVED_V33_SHA256
            assert health_json["sensitive_autonomous_actions_supported"] is False
            results["positive_checks"]["health_v1_and_alias"] = {
                "v1_health_status": st_h1,
                "health_alias_status": st_h2,
                "cuda_vram_allocated_mb": health_json.get("cuda_vram_allocated_mb"),
                "execution_mode": health_json.get("execution_mode"),
            }

            # NEGATIVE 3: Invalid / missing Bearer token -> 401 on GET & POST
            st_noauth, j_noauth = http_req(f"https://127.0.0.1:{port}/v1/health", cafile=cert_out)
            st_badauth, j_badauth = http_req(
                f"https://127.0.0.1:{port}/v1/chat/completions",
                method="POST",
                headers={"Authorization": "Bearer wrong-token", "Content-Type": "application/json"},
                body_bytes=json.dumps({"messages": [{"role": "user", "content": "probe"}]}).encode("utf-8"),
                cafile=cert_out,
            )
            assert st_noauth == 401 and st_badauth == 401
            results["negative_fail_closed_checks"]["invalid_bearer_token"] = {
                "passed": True,
                "get_noauth_status": st_noauth,
                "post_badauth_status": st_badauth,
                "error": j_badauth.get("error"),
            }

            # NEGATIVE 4: Mismatched TLS cert pin rejected
            tls_pin_rejected = False
            try:
                http_req(
                    f"https://127.0.0.1:{port}/v1/health",
                    headers={"Authorization": f"Bearer {token}"},
                    cafile=rogue_cert_out,
                )
            except Exception as exc:
                tls_pin_rejected = "CERTIFICATE_VERIFY_FAILED" in str(exc) or isinstance(exc, urllib.error.URLError)
            assert tls_pin_rejected, "Rogue X.509 certificate MUST fail TLS verification"
            results["negative_fail_closed_checks"]["rogue_tls_cert_pin"] = {"passed": True}

            # NEGATIVE 5: Malformed JSON (400) & Oversize payload (413)
            st_mal, j_mal = http_req(
                f"https://127.0.0.1:{port}/v1/chat/completions",
                method="POST",
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                body_bytes=b"{not-json",
                cafile=cert_out,
            )
            st_big, j_big = http_req(
                f"https://127.0.0.1:{port}/v1/chat/completions",
                method="POST",
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                body_bytes=json.dumps({"messages": [{"role": "user", "content": "a" * 70000}]}).encode("utf-8"),
                cafile=cert_out,
            )
            assert st_mal == 400 and st_big == 413
            results["negative_fail_closed_checks"]["malformed_400_and_oversize_413"] = {
                "passed": True,
                "malformed_status": st_mal,
                "oversize_status": st_big,
                "oversize_error": j_big.get("error"),
            }

            # POSITIVE 2: Genuine V3.3 inference over pinned HTTPS using exact Android AgentPromptConstructor contract
            obs_url = "https://sbi-kyc-help-2026.cc/verify"
            obs_text = (
                "URGENT: Your bank KYC is suspended. Verify PAN immediately at https://sbi-kyc-help-2026.cc/verify"
            )
            usr_prompt = build_android_prompt_user_payload(
                session_id="gate-h1-pos",
                iteration=1,
                step_budget=5,
                tool_budget=8,
                language="en",
                channel="MESSAGE",
                observation=obs_text,
                uninspected_urls=[obs_url],
            )
            st_inf, j_inf = http_req(
                f"https://127.0.0.1:{port}/v1/chat/completions",
                method="POST",
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                body_bytes=json.dumps({
                    "model": MODEL_ID,
                    "max_tokens": 280,
                    "messages": [
                        {"role": "system", "content": ANDROID_TRUSTED_SYSTEM_PROMPT},
                        {"role": "user", "content": usr_prompt},
                    ],
                }).encode("utf-8"),
                cafile=cert_out,
            )
            assert st_inf == 200
            content = j_inf["choices"][0]["message"]["content"]
            try:
                parsed = json.loads(content[content.find("{") : content.rfind("}") + 1])
            except Exception as exc:
                raise AssertionError(f"Unparseable model output: {content!r}") from exc
            assert parsed.get("decision_type") == "CALL_TOOL", f"Expected CALL_TOOL, got parsed={parsed!r} raw={content!r}"
            assert j_inf["adapter_sha256"] == APPROVED_V33_SHA256
            assert j_inf["is_specialized_model"] is True
            results["positive_checks"]["live_v33_inference"] = {
                "status": st_inf,
                "adapter_sha256": j_inf["adapter_sha256"],
                "latency_ms": j_inf.get("latency_ms"),
                "tokens_per_second": j_inf.get("tokens_per_second"),
                "usage": j_inf.get("usage"),
                "parsed_decision": parsed,
            }

            # Optional remote HTTPS tunnel verification (cloudflared)
            if sup.find_cloudflared():
                try:
                    t_log = scratch / "cf.log"
                    tunnel_proc, t_url = sup.start_cloudflared_tunnel(port, t_log, timeout_sec=25.0)
                    st_t_noauth = 0
                    st_t_ok = 0
                    j_t_ok: dict[str, Any] = {}
                    # Allow up to 24s for Cloudflare edge DNS / origin route propagation
                    for _ in range(12):
                        try:
                            st_t_noauth, _ = http_req(f"{t_url}/v1/health", timeout=15.0)
                            st_t_ok, j_t_ok = http_req(
                                f"{t_url}/v1/health",
                                headers={"Authorization": f"Bearer {token}"},
                                timeout=15.0,
                            )
                            if st_t_noauth == 401 and st_t_ok == 200:
                                break
                        except Exception:
                            pass
                        time.sleep(2.0)
                    assert st_t_noauth == 401 and st_t_ok == 200, f"Unexpected tunnel statuses: noauth={st_t_noauth}, ok={st_t_ok}"
                    assert j_t_ok["adapter_sha256"] == APPROVED_V33_SHA256
                    results["remote_tunnel_check"] = {
                        "provider": "cloudflared_quick_tunnel",
                        "https_verified": True,
                        "unauthenticated_status": st_t_noauth,
                        "authenticated_status": st_t_ok,
                        "adapter_sha256": j_t_ok["adapter_sha256"],
                        "sanitized_host_suffix": ".trycloudflare.com",
                    }
                except Exception as tex:
                    results["remote_tunnel_check"] = {
                        "provider": "cloudflared_quick_tunnel",
                        "https_verified": False,
                        "error": f"{type(tex).__name__}: {tex}",
                    }
            else:
                results["remote_tunnel_check"] = {"provider": "cloudflared", "https_verified": False, "error": "binary_missing"}
        finally:
            if tunnel_proc is not None and tunnel_proc.poll() is None:
                tunnel_proc.terminate()
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except Exception:
                proc.kill()
            time.sleep(1.5)

        # ------------------------------------------------------------------
        # NEGATIVE 6: Live Base Qwen substitution rejected by fail-closed SHA-256 check
        # ------------------------------------------------------------------
        base_port = free_port()
        b_proc, b_cert, _, _, b_ready_file = start_server(
            scratch, "base_sub", base_port, token, adapter_dir=None, expected_sha=None
        )
        try:
            b_ready = wait_ready(b_proc, b_ready_file, scratch / "base_sub_server.log")
            assert b_ready["is_specialized_model"] is False
            assert b_ready["adapter_sha256"] == ""
            base_rejected = False
            reject_msg = ""
            try:
                sup.check_health(
                    f"https://127.0.0.1:{base_port}/v1/health",
                    token,
                    b_cert,
                    expected_sha256=APPROVED_V33_SHA256,
                )
            except RuntimeError as rex:
                reject_msg = str(rex)
                base_rejected = "ADAPTER_SHA256_MISMATCH" in reject_msg
            assert base_rejected, f"Base substitution was not rejected: {reject_msg}"
            results["negative_fail_closed_checks"]["live_base_model_substitution"] = {
                "passed": True,
                "server_is_specialized": b_ready["is_specialized_model"],
                "server_adapter_sha256": b_ready["adapter_sha256"],
                "rejection_error": reject_msg,
            }
        finally:
            b_proc.terminate()
            try:
                b_proc.wait(timeout=10)
            except Exception:
                b_proc.kill()
            time.sleep(1.5)

    # ------------------------------------------------------------------
    # NEGATIVE 6 + 7 (Android client fail-closed tests on JVM):
    # ADAPTER_SHA256_MISMATCH (base substitution), malformed output, unavailable backend
    # ------------------------------------------------------------------
    gradlew = str(REPO_ROOT / "gradlew.bat")
    test_classes = [
        "com.susagi.agent.SgiLiveHostedComparisonIntegrationTest",
        "com.susagi.agent.SgiOperationIntelligenceActivationTest",
        "com.susagi.agent.SgiDirective24RealIntelligenceTest",
    ]
    g_res = subprocess.run(
        [
            gradlew,
            "testDebugUnitTest",
            "--rerun",
            "--tests", test_classes[0],
            "--tests", test_classes[1],
            "--tests", test_classes[2],
            "--max-workers=2",
            "--console=plain",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=1200,
    )
    assert g_res.returncode == 0, f"Android fail-closed contract tests failed:\n{g_res.stdout[-2000:]}\n{g_res.stderr[-2000:]}"

    import xml.etree.ElementTree as ET
    xml_dir = REPO_ROOT / "app" / "build" / "test-results" / "testDebugUnitTest"
    junit_summary: dict[str, Any] = {}
    for cls in test_classes:
        xf = xml_dir / f"TEST-{cls}.xml"
        assert xf.is_file(), f"Missing JUnit XML for {cls}: {xf}"
        root_xml = ET.parse(xf).getroot()
        junit_summary[cls] = {
            "tests": int(root_xml.attrib.get("tests", 0)),
            "failures": int(root_xml.attrib.get("failures", 0)),
            "errors": int(root_xml.attrib.get("errors", 0)),
            "skipped": int(root_xml.attrib.get("skipped", 0)),
            "time_sec": float(root_xml.attrib.get("time", 0.0)),
        }
        assert junit_summary[cls]["tests"] > 0
        assert junit_summary[cls]["failures"] == 0 and junit_summary[cls]["errors"] == 0 and junit_summary[cls]["skipped"] == 0

    results["negative_fail_closed_checks"]["android_client_contract_and_sha_mismatch_tests"] = {
        "passed": True,
        "junit_summary": junit_summary,
        "returncode": g_res.returncode,
    }

    OUT_REPORT.parent.mkdir(parents=True, exist_ok=True)
    OUT_REPORT.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({"gate_h1_report": str(OUT_REPORT.relative_to(REPO_ROOT)), "results": results}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
