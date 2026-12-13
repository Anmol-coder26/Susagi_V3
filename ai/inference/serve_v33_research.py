#!/usr/bin/env python3
"""Reproducible Supervisor, Health Check, ADB Reverse & Remote TLS Tunnel Launcher for V3.3.

Authoritative serving entrypoint: delegates exclusively to `ai/inference/reference_inference_server.py`
with frozen adapter identity verification (`qwen2.5-1.5b-qlora-v33-dir011`), fail-closed SHA-256 pinning,
ephemeral TLS certificates, strict Bearer token enforcement, optional ADB reverse forwarding for emulators/phones,
and optional authorized `cloudflared` HTTPS quick tunnel (still enforcing Bearer token on every endpoint).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import signal
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVER_SCRIPT = REPO_ROOT / "ai" / "inference" / "reference_inference_server.py"
DEFAULT_MODEL_ID = "Qwen/Qwen2.5-1.5B-Instruct"
DEFAULT_MODEL_REV = "989aa7980e4cf806f80c7fef2b1adb7bc71aa306"
DEFAULT_ADAPTER_REL = "artifacts/checkpoints/qwen2.5-1.5b-qlora-v33-dir011"
DEFAULT_ADAPTER_SHA256 = "c9a85ffc2898e0bfb119480220dc8d0dfa1defa64ff14eb45bf8ac1a299168b1"


def default_runtime_dir() -> Path:
    d = REPO_ROOT / "artifacts" / "runtime" / "v33_server"
    d.mkdir(parents=True, exist_ok=True)
    return d


def find_adb() -> str | None:
    adb_path = shutil.which("adb")
    if adb_path:
        return adb_path
    win_adb = Path(os.environ.get("LOCALAPPDATA", "")) / "Android" / "Sdk" / "platform-tools" / "adb.exe"
    return str(win_adb) if win_adb.is_file() else None


def find_cloudflared() -> str | None:
    cf = shutil.which("cloudflared")
    if cf:
        return cf
    win_cf = Path(r"C:\Program Files (x86)\cloudflared\cloudflared.exe")
    return str(win_cf) if win_cf.is_file() else None


def check_health(
    health_url: str,
    token: str,
    cert_path: Path | None,
    expected_sha256: str = DEFAULT_ADAPTER_SHA256,
) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    if cert_path and cert_path.is_file() and ("127.0.0.1" in health_url or "localhost" in health_url):
        ctx.load_verify_locations(cafile=str(cert_path))
    req = urllib.request.Request(
        health_url,
        headers={"Authorization": f"Bearer {token}"},
        method="GET",
    )
    with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        status_code = resp.status
    if status_code != 200 or data.get("status") != "ready":
        raise RuntimeError(f"Unhealthy response status={status_code}: {data}")
    if expected_sha256:
        actual_sha = str(data.get("adapter_sha256") or "").lower()
        if not data.get("is_specialized_model") or actual_sha != expected_sha256.lower():
            raise RuntimeError(
                f"FAIL_CLOSED ADAPTER_SHA256_MISMATCH: expected={expected_sha256} actual={actual_sha!r}"
            )
    return data


def setup_adb_reverse(port: int) -> bool:
    adb = find_adb()
    if not adb:
        print("[serve-v33] WARN: adb executable not found; skipping adb reverse.", flush=True)
        return False
    res = subprocess.run([adb, "reverse", f"tcp:{port}", f"tcp:{port}"], capture_output=True, text=True)
    if res.returncode == 0:
        print(f"[serve-v33] ADB reverse active: device tcp:{port} -> host tcp:{port}", flush=True)
        return True
    print(f"[serve-v33] WARN: adb reverse failed ({res.stderr.strip() or res.stdout.strip()}).", flush=True)
    return False


def start_cloudflared_tunnel(port: int, log_path: Path, timeout_sec: float = 25.0) -> tuple[subprocess.Popen[str], str]:
    cf = find_cloudflared()
    if not cf:
        raise RuntimeError("cloudflared binary not found on PATH or C:\\Program Files (x86)\\cloudflared\\cloudflared.exe")
    log_fh = log_path.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        [cf, "tunnel", "--url", f"https://127.0.0.1:{port}", "--no-tls-verify"],
        cwd=str(REPO_ROOT),
        stdout=log_fh,
        stderr=subprocess.STDOUT,
        text=True,
    )
    deadline = time.monotonic() + timeout_sec
    url_re = re.compile(r"(https://[a-zA-Z0-9.-]+\.trycloudflare\.com)")
    found_url = ""
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"cloudflared exited early (rc={proc.returncode}): {log_path.read_text(errors='ignore')}")
        text = log_path.read_text(encoding="utf-8", errors="ignore")
        m = url_re.search(text)
        if m:
            found_url = m.group(1)
            break
        time.sleep(0.5)
    if not found_url:
        proc.terminate()
        raise TimeoutError(f"Timed out waiting for trycloudflare URL in {log_path}")
    return proc, found_url


def main() -> None:
    parser = argparse.ArgumentParser(description="SuSagi V3.3 Authoritative Research Serving Supervisor")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--quant-mode", default="nf4", choices=("auto", "nf4", "fp16", "cpu"))
    parser.add_argument("--adapter-dir", default=DEFAULT_ADAPTER_REL)
    parser.add_argument("--expected-adapter-sha256", default=DEFAULT_ADAPTER_SHA256)
    parser.add_argument("--runtime-dir", default="")
    parser.add_argument("--max-new-tokens", type=int, default=280)
    parser.add_argument("--extra-san", default="")
    parser.add_argument("--auto-restart", action="store_true", help="Restart child server if it exits unexpectedly")
    parser.add_argument("--max-restarts", type=int, default=5)
    parser.add_argument("--adb-reverse", action="store_true", help="Run adb reverse tcp:<port> tcp:<port> once ready")
    parser.add_argument("--tunnel", default="none", choices=("none", "cloudflared"), help="Optional remote HTTPS tunnel")
    parser.add_argument("--health-check", action="store_true", help="Verify running server health + SHA-256 and exit")
    parser.add_argument("--health-url", default="", help="Override health URL for --health-check")
    args = parser.parse_args()

    rt_dir = Path(args.runtime_dir).resolve() if args.runtime_dir else default_runtime_dir()
    rt_dir.mkdir(parents=True, exist_ok=True)
    cert_out = rt_dir / "ephemeral_cert.pem"
    ready_file = rt_dir / "ready.json"
    telemetry_out = rt_dir / "telemetry.json"
    server_log = rt_dir / "server.log"
    tunnel_log = rt_dir / "cloudflared.log"
    bundle_out = rt_dir / "connection_info.json"

    token = os.environ.get("SUSAGI_EPHEMERAL_REF_TOKEN", "").strip()
    if args.health_check:
        if not token and bundle_out.is_file():
            try:
                token = str(json.loads(bundle_out.read_text(encoding="utf-8")).get("bearer_token_file_hint_unavailable", ""))
            except Exception:
                pass
        if not token:
            raise SystemExit("Set SUSAGI_EPHEMERAL_REF_TOKEN env var to authenticate --health-check.")
        h_url = args.health_url or f"https://{args.host}:{args.port}/v1/health"
        data = check_health(h_url, token, cert_out if cert_out.is_file() else None, args.expected_adapter_sha256)
        print(json.dumps({"health_check": "PASS", "url": h_url, "health": data}, indent=2))
        return

    if not token:
        token = secrets.token_urlsafe(24)
        print(f"[serve-v33] Generated ephemeral SUSAGI_EPHEMERAL_REF_TOKEN ({len(token)} chars, prefix={token[:6]}...)", flush=True)
    else:
        print(f"[serve-v33] Using SUSAGI_EPHEMERAL_REF_TOKEN from env (prefix={token[:6]}...)", flush=True)

    stop_requested = False

    def _sig_handler(signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    for sn in ("SIGINT", "SIGTERM"):
        s = getattr(signal, sn, None)
        if s is not None:
            signal.signal(s, _sig_handler)

    restarts = 0
    tunnel_proc: subprocess.Popen[str] | None = None
    tunnel_url = ""

    try:
        while not stop_requested:
            ready_file.unlink(missing_ok=True)
            cmd = [
                sys.executable,
                str(SERVER_SCRIPT),
                "--model-id", DEFAULT_MODEL_ID,
                "--model-revision", DEFAULT_MODEL_REV,
                "--adapter-dir", args.adapter_dir,
                "--expected-adapter-sha256", args.expected_adapter_sha256,
                "--local-files-only",
                "--quant-mode", args.quant_mode,
                "--host", args.host,
                "--port", str(args.port),
                "--bearer-token-env", "SUSAGI_EPHEMERAL_REF_TOKEN",
                "--cert-out", str(cert_out),
                "--telemetry-out", str(telemetry_out),
                "--ready-file", str(ready_file),
                "--max-new-tokens", str(args.max_new_tokens),
            ]
            if args.extra_san:
                cmd.extend(["--extra-san", args.extra_san])

            env = dict(os.environ, SUSAGI_EPHEMERAL_REF_TOKEN=token)
            with server_log.open("w", encoding="utf-8") as log_fh:
                proc = subprocess.Popen(cmd, cwd=str(REPO_ROOT), env=env, stdout=log_fh, stderr=subprocess.STDOUT, text=True)

            deadline = time.monotonic() + 180.0
            while time.monotonic() < deadline and not stop_requested:
                if ready_file.is_file():
                    break
                if proc.poll() is not None:
                    err_tail = server_log.read_text(encoding="utf-8", errors="ignore")[-1200:]
                    raise SystemExit(f"V3.3 server failed closed during startup (rc={proc.returncode}):\n{err_tail}")
                time.sleep(0.5)

            if stop_requested:
                proc.terminate()
                break
            if not ready_file.is_file():
                proc.terminate()
                raise TimeoutError("Timed out waiting for ready.json")

            health = check_health(
                f"https://{args.host}:{args.port}/v1/health",
                token,
                cert_out,
                args.expected_adapter_sha256,
            )

            if args.adb_reverse:
                setup_adb_reverse(args.port)

            if args.tunnel == "cloudflared" and (tunnel_proc is None or tunnel_proc.poll() is not None):
                tunnel_proc, tunnel_url = start_cloudflared_tunnel(args.port, tunnel_log)
                remote_health: dict[str, Any] = {}
                last_tunnel_err: Exception | None = None
                for _ in range(15):
                    try:
                        remote_health = check_health(
                            f"{tunnel_url}/v1/health",
                            token,
                            cert_path=None,
                            expected_sha256=args.expected_adapter_sha256,
                        )
                        last_tunnel_err = None
                        break
                    except Exception as tex:
                        last_tunnel_err = tex
                        time.sleep(2.0)
                if last_tunnel_err is not None:
                    raise last_tunnel_err
                print(f"[serve-v33] Cloudflare HTTPS tunnel ready & Bearer-verified: {tunnel_url}/v1/chat/completions (adapter={remote_health.get('adapter_sha256')[:12]}...)", flush=True)

            info = {
                "status": "READY",
                "endpoint": f"https://{args.host}:{args.port}/v1/chat/completions",
                "health": f"https://{args.host}:{args.port}/v1/health",
                "remote_tunnel_endpoint": f"{tunnel_url}/v1/chat/completions" if tunnel_url else None,
                "cert_pem_path": str(cert_out),
                "telemetry_path": str(telemetry_out),
                "model_id": health.get("model_id"),
                "adapter_id": health.get("adapter_id"),
                "adapter_sha256": health.get("adapter_sha256"),
                "token_prefix": token[:6],
                "adb_reverse": bool(args.adb_reverse),
            }
            bundle_out.write_text(json.dumps(info, indent=2), encoding="utf-8")
            print(json.dumps(info, indent=2), flush=True)

            while not stop_requested:
                rc = proc.poll()
                if rc is not None:
                    print(f"[serve-v33] Child server exited with rc={rc}", flush=True)
                    break
                time.sleep(1.0)

            if stop_requested:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except Exception:
                    proc.kill()
                break

            if not args.auto_restart or restarts >= args.max_restarts:
                raise SystemExit(f"Server stopped unexpectedly (restarts={restarts}/{args.max_restarts}). See {server_log}")
            restarts += 1
            print(f"[serve-v33] Auto-restarting child server ({restarts}/{args.max_restarts})...", flush=True)
            time.sleep(2.0)
    finally:
        if tunnel_proc is not None and tunnel_proc.poll() is None:
            tunnel_proc.terminate()
        print("[serve-v33] Shutdown complete.", flush=True)


if __name__ == "__main__":
    main()
