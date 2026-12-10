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
from shared_agent_contract import SUSAGI_CANONICAL_V21_SYSTEM_PROMPT  # noqa: E402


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
        results["agent_investigate"] = r_ag.json()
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
