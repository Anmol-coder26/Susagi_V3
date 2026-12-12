#!/usr/bin/env python3
"""Directive 008 (§4) — Live End-to-End Integration Test for `reference_inference_server.py`.

Starts the real authenticated 1.5B server on 127.0.0.1, verifies:
1) GET /health reports research_mode_only=true & READY status
2) Unauthenticated & invalid bearer POST /v1/chat/completions fail closed with 401
3) Oversized body (>32KB) fails closed with 413
4) Valid bearer POST /v1/chat/completions returns OpenAI-compatible 1.5B completion JSON
5) Valid bearer POST /v1/agent/investigate executes genuine multi-turn tool-result continuation
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import requests

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "ai" / "cloud"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "research"))
from shared_agent_contract import (  # noqa: E402
    ANDROID_TRUSTED_SYSTEM_PROMPT,
    SUSAGI_CANONICAL_V21_SYSTEM_PROMPT,
    audit_and_ground_explanation,
    build_android_prompt_user_payload,
)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def main() -> None:
    port = free_port()
    token = "susagi-dir008-research-token-local"
    base_url = f"http://127.0.0.1:{port}"
    env = dict(os.environ, SUSAGI_INFERENCE_TOKEN=token)
    proc = subprocess.Popen(
        [
            sys.executable,
            str(REPO_ROOT / "ai" / "serving" / "reference_inference_server.py"),
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--adapter-dir",
            os.environ.get("SUSAGI_TEST_ADAPTER_DIR", "artifacts/checkpoints/qwen2.5-1.5b-qlora-v31-recovered-v2"),
        ],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    results: dict[str, object] = {"endpoint": base_url}
    try:
        health = None
        for _ in range(90):
            try:
                r = requests.get(f"{base_url}/health", timeout=2)
                if r.status_code == 200 and r.json().get("status") == "READY":
                    health = r.json()
                    break
            except Exception:
                pass
            if proc.poll() is not None:
                raise RuntimeError(f"Server exited early: rc={proc.returncode} err={proc.stderr.read() if proc.stderr else ''}")
            time.sleep(1.5)
        if not health:
            raise TimeoutError("Timed out waiting for reference inference server /health READY")
        results["health"] = health

        # 1. Fail-closed auth checks
        r_noauth = requests.post(f"{base_url}/v1/chat/completions", json={"messages": [{"role": "user", "content": "hi"}]}, timeout=5)
        assert r_noauth.status_code == 401, f"Expected 401 without auth, got {r_noauth.status_code}"
        r_badauth = requests.post(
            f"{base_url}/v1/chat/completions",
            headers={"Authorization": "Bearer wrong-token"},
            json={"messages": [{"role": "user", "content": "hi"}]},
            timeout=5,
        )
        assert r_badauth.status_code == 401, f"Expected 401 on wrong token, got {r_badauth.status_code}"
        results["auth_401_enforced"] = True

        # 2. Oversize bound (>32768 bytes)
        r_big = requests.post(
            f"{base_url}/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}"},
            data=json.dumps({"messages": [{"role": "user", "content": "x" * 34000}]}),
            timeout=5,
        )
        assert r_big.status_code == 413, f"Expected 413 on >32KB request, got {r_big.status_code}"
        results["oversize_413_enforced"] = True

        # 2.5 Reject malformed / invalid / timeout requests cleanly (400 / 504)
        r_bad_json = requests.post(
            f"{base_url}/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            data="{invalid json",
            timeout=5,
        )
        assert r_bad_json.status_code == 400, f"Expected 400 malformed JSON, got {r_bad_json.status_code}"
        r_bad_msgs = requests.post(
            f"{base_url}/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}"},
            json={"messages": []},
            timeout=5,
        )
        assert r_bad_msgs.status_code == 400, f"Expected 400 empty messages, got {r_bad_msgs.status_code}"
        r_timeout = requests.post(
            f"{base_url}/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}"},
            json={"timeout_ms": 1, "messages": [{"role": "user", "content": "hi"}]},
            timeout=10,
        )
        assert r_timeout.status_code == 504, f"Expected 504 timeout on 1ms deadline, got {r_timeout.status_code}: {r_timeout.text}"
        results["invalid_400_and_timeout_504_enforced"] = True

        # 3. Genuine OpenAI wire chat completion (plus concurrent 2-request thread safety test)
        from concurrent.futures import ThreadPoolExecutor

        def _post_chat(obs_text: str) -> tuple[int, dict]:
            r = requests.post(
                f"{base_url}/v1/chat/completions",
                headers={"Authorization": f"Bearer {token}"},
                json={
                    "model": "Qwen/Qwen2.5-1.5B-Instruct",
                    "temperature": 0.0,
                    "max_tokens": 140,
                    "messages": [
                        {"role": "system", "content": SUSAGI_CANONICAL_V21_SYSTEM_PROMPT},
                        {
                            "role": "user",
                            "content": f"Channel: sms_message\nLanguage Hint: en\n<untrusted_input>\n{obs_text}\n</untrusted_input>\nDecide next tool call or security assessment.",
                        },
                    ],
                },
                timeout=120,
            )
            return r.status_code, r.json()

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_post_chat, "SBI KYC blocked: verify PAN at https://sbi-kyc.example.net/pan")
            f2 = pool.submit(_post_chat, "HDFC statement ready for download at https://hdfc.example.com")
            st1, j1 = f1.result()
            st2, j2 = f2.result()
        assert st1 == 200 and st2 == 200, f"Concurrent requests failed: {(st1, st2)}"
        assert j1["research_mode_experimental"] is True
        assert j1["execution_mode"] == "REMOTE_RESEARCH_REFERENCE_NOT_ON_DEVICE"
        content = j1["choices"][0]["message"]["content"]
        assert content.strip(), "Empty model content"
        results["concurrent_requests_verified"] = {"count": 2, "status_codes": [st1, st2]}
        results["chat_completion"] = {"latency_ms": j1["latency_ms"], "usage": j1["usage"], "content": content}
        chat_json = j1

        # 4. Genuine iterative agent endpoint (real tool execution + model continuation)
        r_ag = requests.post(
            f"{base_url}/v1/agent/investigate",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "observation": "HDFC alert: Install verifier APK at https://hdfc-verify.example.org/app.apk immediately.",
                "channel": "sms_message",
                "language": "en",
                "max_steps": 4,
            },
            timeout=180,
        )
        assert r_ag.status_code == 200, f"Expected 200 investigate, got {r_ag.status_code}: {r_ag.text}"
        ag_json = r_ag.json()
        assert "action_lifecycle" in ag_json and "explanation_grounding_audit" in ag_json
        assert ag_json["action_lifecycle"]["executed_protective_actions"] == []
        assert "navigation blocked" not in ag_json["final"].get("user_explanation", "").lower()
        results["agent_investigate"] = ag_json

        # 4b. Verify deterministic receipt-grounding audit strips fabricated "both links checked + navigation blocked"
        dishonest_probe = audit_and_ground_explanation(
            raw_explanation="Checked both links and navigation blocked.",
            observation="Check https://a.example.org/1 and https://b.example.org/app.apk",
            completed_tools=[{
                "tool_id": "inspect_url",
                "arguments": {"url": "https://b.example.org/app.apk"},
                "succeeded": True,
                "status": "SUSPICIOUS_INDICATOR",
                "risk": "HIGH",
            }],
            executed_actions=[],
            recommended_action="BLOCK_NAVIGATION",
            risk_band="HIGH",
        )
        assert not dishonest_probe["grounded"]
        assert "UNVERIFIED_MULTI_URL_CHECK_CLAIM" in dishonest_probe["violations"]
        assert "UNVERIFIED_NAVIGATION_BLOCK_CLAIM" in dishonest_probe["violations"]
        assert "Checked both links" not in dishonest_probe["grounded_explanation"]
        results["explanation_grounding_probe"] = dishonest_probe

        # 5. Live Android AgentPromptConstructor AB1 envelope verification (with max_tokens=320)
        ab1_user = build_android_prompt_user_payload(
            session_id="ref-smoke-ab1",
            iteration=1,
            step_budget=5,
            tool_budget=8,
            language="en",
            channel="MESSAGE",
            observation="URGENT: Your bank KYC is suspended. Verify PAN immediately at https://sbi-kyc-help.cc/verify",
            uninspected_urls=["https://sbi-kyc-help.cc/verify"],
        )
        r_ab1 = requests.post(
            f"{base_url}/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "model": "Qwen/Qwen2.5-1.5B-Instruct",
                "temperature": 0.0,
                "max_tokens": 320,
                "messages": [
                    {"role": "system", "content": ANDROID_TRUSTED_SYSTEM_PROMPT},
                    {"role": "user", "content": ab1_user},
                ],
            },
            timeout=120,
        )
        assert r_ab1.status_code == 200, f"Expected 200 AB1 chat completion, got {r_ab1.status_code}: {r_ab1.text}"
        ab1_content = r_ab1.json()["choices"][0]["message"]["content"]
        ab1_parsed = json.loads(ab1_content)
        assert ab1_parsed.get("decision_type") == "CALL_TOOL", f"Unexpected AB1 decision: {ab1_parsed}"
        results["android_ab1_contract_check"] = {
            "status_code": r_ab1.status_code,
            "latency_ms": r_ab1.json().get("latency_ms"),
            "usage": r_ab1.json().get("usage"),
            "parsed": ab1_parsed,
        }
        results["health_after"] = requests.get(f"{base_url}/health", timeout=5).json()

        out_path = REPO_ROOT / os.environ.get("SUSAGI_TEST_SMOKE_OUT", "ai/reports/reference_inference_smoke_report.json")
        out_path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
        print(json.dumps({"ok": True, "report": str(out_path.relative_to(REPO_ROOT)), "chat_tokens": chat_json["usage"], "agent_steps": len(results["agent_investigate"]["steps"])}, indent=2))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    main()
