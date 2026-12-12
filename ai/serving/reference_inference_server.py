#!/usr/bin/env python3
"""Directive 008 (§4) — Research-Mode Authenticated Reference Inference Service for SuSagi Guardian V3.

Wire-compatible with Android `RemoteReferenceAgentModelClient` (`POST /v1/chat/completions`),
plus `GET /health` and `POST /v1/agent/investigate` for iterative tool-result continuation.
Synthetic/research execution only (`research_mode_only = true`); sensitive autonomous actions remain
disabled client-side by `SgiGuardianRuntime`.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import ssl
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import torch
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig, LogitsProcessorList, StoppingCriteria, StoppingCriteriaList

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "ai" / "cloud"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "evaluation"))
sys.path.insert(0, str(REPO_ROOT / "ai" / "research"))

import compare_models as cm  # noqa: E402
from shared_agent_contract import (  # noqa: E402
    JsonPrefixAndKeyGuardLogitsProcessor,
    SUSAGI_CANONICAL_V21_SYSTEM_PROMPT,
    apply_chat_template_compat,
    audit_and_ground_explanation,
    parse_and_normalize_agent_json,
)
from teacher_student_distill import deterministic_tool_executor  # noqa: E402

MAX_REQUEST_BYTES = 32_768
MAX_RESPONSE_BYTES = 16_384
MAX_OUTPUT_TOKENS = 512
DEFAULT_OUTPUT_TOKENS = 320


class _TimeBudgetCriteria(StoppingCriteria):
    def __init__(self, deadline: float) -> None:
        self.deadline = deadline
        self.timed_out = False

    def __call__(self, input_ids: torch.LongTensor, scores: torch.FloatTensor, **kwargs: Any) -> bool:
        if time.perf_counter() >= self.deadline:
            self.timed_out = True
            return True
        return False


def generate_ephemeral_tls_files(cert_out: Path | None = None) -> tuple[Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(hours=12))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1")), x509.DNSName("localhost")]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    if cert_out is None:
        fd_c, tmp_c = tempfile.mkstemp(prefix="susagi_ref_cert_", suffix=".pem")
        os.close(fd_c)
        cert_out = Path(tmp_c)
    else:
        cert_out.parent.mkdir(parents=True, exist_ok=True)
    cert_out.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    fd_k, tmp_k = tempfile.mkstemp(prefix="susagi_ref_key_", suffix=".key")
    os.close(fd_k)
    key_path = Path(tmp_k)
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
    )
    return cert_out, key_path


class InferenceRuntime:
    def __init__(self, model_id: str, adapter_dir: Path | None, bearer_token: str | None, json_constrain: bool = False) -> None:
        self.model_id = model_id
        self.adapter_dir = adapter_dir
        self.bearer_token = bearer_token
        self.json_constrain = json_constrain
        self.lock = threading.Lock()
        self.ready = False
        self.load_error: str | None = None
        self.requests_served = 0
        self.failures = 0
        self.adapter_sha256: str | None = None
        self.tokenizer: Any = None
        self.model: Any = None

    def load(self) -> None:
        try:
            self.tokenizer = AutoTokenizer.from_pretrained(self.model_id)
            if self.tokenizer.pad_token is None:
                self.tokenizer.pad_token = self.tokenizer.eos_token
            bnb_cfg = BitsAndBytesConfig(
                load_in_4bit=True,
                bnb_4bit_quant_type="nf4",
                bnb_4bit_use_double_quant=True,
                bnb_4bit_compute_dtype=torch.float16,
            )
            base = AutoModelForCausalLM.from_pretrained(
                self.model_id,
                quantization_config=bnb_cfg,
                device_map="auto",
                torch_dtype=torch.float16,
            )
            if self.adapter_dir and (self.adapter_dir / "adapter_model.safetensors").exists():
                self.model = PeftModel.from_pretrained(base, str(self.adapter_dir))
                self.adapter_sha256 = hashlib.sha256(
                    (self.adapter_dir / "adapter_model.safetensors").read_bytes()
                ).hexdigest()
            else:
                self.model = base
            self.model.eval()
            self.ready = True
        except Exception as exc:
            self.load_error = f"{type(exc).__name__}: {exc}"
            self.ready = False
            raise

    def generate_chat(
        self,
        messages: list[dict[str, str]],
        max_tokens: int = DEFAULT_OUTPUT_TOKENS,
        temperature: float = 0.0,
        timeout_ms: int = 120_000,
    ) -> dict[str, Any]:
        if not self.ready or self.model is None or self.tokenizer is None:
            raise RuntimeError(self.load_error or "MODEL_NOT_READY")
        bounded_tokens = max(16, min(int(max_tokens), MAX_OUTPUT_TOKENS))
        timeout_sec = max(0.001, min(int(timeout_ms) / 1000.0, 180.0))
        do_sample = bool(temperature and float(temperature) > 0.15)
        if not self.lock.acquire(timeout=timeout_sec):
            raise TimeoutError("INFERENCE_QUEUE_TIMEOUT_EXCEEDED")
        try:
            t0 = time.perf_counter()
            if timeout_sec < 0.05:
                raise TimeoutError("INFERENCE_DEADLINE_TOO_SMALL")
            ids = apply_chat_template_compat(self.tokenizer, messages, add_generation_prompt=True)
            if len(ids) > 3584:
                raise ValueError(f"PROMPT_EXCEEDS_MAX_CONTEXT:{len(ids)}")
            inp = torch.tensor([ids], dtype=torch.long, device=self.model.device)
            time_crit = _TimeBudgetCriteria(time.perf_counter() + timeout_sec)
            gen_kwargs: dict[str, Any] = {
                "input_ids": inp,
                "attention_mask": torch.ones_like(inp),
                "max_new_tokens": bounded_tokens,
                "do_sample": do_sample,
                "stopping_criteria": StoppingCriteriaList([time_crit]),
                "pad_token_id": self.tokenizer.pad_token_id or self.tokenizer.eos_token_id,
                "eos_token_id": self.tokenizer.eos_token_id,
            }
            if self.json_constrain:
                gen_kwargs["logits_processor"] = LogitsProcessorList([JsonPrefixAndKeyGuardLogitsProcessor(self.tokenizer, len(ids))])
            if do_sample:
                gen_kwargs["temperature"] = float(temperature)
            with torch.no_grad():
                out = self.model.generate(**gen_kwargs)
            if time_crit.timed_out:
                raise TimeoutError("INFERENCE_GENERATION_TIMEOUT_EXCEEDED")
            gen_ids = out[0][inp.shape[1] :].tolist()
            content = self.tokenizer.decode(gen_ids, skip_special_tokens=True).strip()
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            self.requests_served += 1
            return {
                "content": content,
                "prompt_tokens": len(ids),
                "completion_tokens": len(gen_ids),
                "latency_ms": latency_ms,
            }
        finally:
            self.lock.release()

    def run_agent_investigation(
        self,
        observation: str,
        channel: str = "sms_message",
        language: str = "en",
        max_steps: int = 5,
    ) -> dict[str, Any]:
        max_steps = max(1, min(int(max_steps), 6))
        msgs: list[dict[str, str]] = [
            {"role": "system", "content": SUSAGI_CANONICAL_V21_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    f"Channel: {channel}\n"
                    f"Language Hint: {language}\n"
                    f"<untrusted_input>\n{observation}\n</untrusted_input>\n"
                    "Decide your next tool call or security assessment."
                ),
            },
        ]
        trace: list[dict[str, Any]] = []
        reg_ev: list[str] = []
        final_norm: dict[str, Any] = {"decision_type": "BUDGET_EXHAUSTED", "risk_band": "UNKNOWN", "structured_valid": False}

        for step in range(1, max_steps + 1):
            gen = self.generate_chat(msgs, max_tokens=192, temperature=0.0)
            norm = parse_and_normalize_agent_json(cm._extract_json(gen["content"]))
            rec: dict[str, Any] = {
                "step": step,
                "latency_ms": gen["latency_ms"],
                "raw_output": gen["content"],
                "parsed": norm,
            }
            if norm.get("decision_type") != "CALL_TOOL":
                if norm.get("structured_valid"):
                    final_norm = norm
                trace.append(rec)
                break
            rtool = norm.get("raw_tool") or ""
            ctool = norm.get("canonical_tool")
            cargs = norm.get("arguments") or {}
            tool_resp = deterministic_tool_executor(rtool, cargs, observation)
            ev_id = f"ev-{len(reg_ev) + 1}-{ctool}" if tool_resp.get("succeeded") and ctool else f"ev-err-{step}"
            if tool_resp.get("succeeded") and ctool:
                reg_ev.append(ev_id)
            rec["tool_result"] = tool_resp
            trace.append(rec)
            msgs.append({"role": "assistant", "content": gen["content"]})
            follow = (
                f"Evidence: {reg_ev}. Output next CALL_TOOL or terminal JSON."
                if step < max_steps
                else f"Evidence: {reg_ev}. Final step: output FINAL_ASSESSMENT, REQUEST_CLARIFICATION, or ABSTAIN JSON."
            )
            msgs.append({"role": "user", "content": f"TOOL_RESPONSE({ev_id}, {tool_resp.get('status', 'UNKNOWN')}): {json.dumps(tool_resp, ensure_ascii=False)}\n{follow}"})
        raw_act = final_norm.get("proposed_protective_action")
        android_act = "HOLD_NAVIGATION" if raw_act == "PAUSE_NAVIGATION" else raw_act
        requested_tools = [
            {
                "step": s["step"],
                "tool_id": s["parsed"].get("canonical_tool") or s["parsed"].get("raw_tool"),
                "arguments": s["parsed"].get("arguments") or {},
            }
            for s in trace
            if s.get("parsed", {}).get("decision_type") == "CALL_TOOL"
        ]
        completed_tools = [
            {
                "step": s["step"],
                "tool_id": s["parsed"].get("canonical_tool") or s["parsed"].get("raw_tool"),
                "arguments": s["parsed"].get("arguments") or {},
                "succeeded": bool(s["tool_result"].get("succeeded")),
                "status": s["tool_result"].get("status"),
                "risk": s["tool_result"].get("risk"),
            }
            for s in trace
            if "tool_result" in s
        ]
        grounding_audit = audit_and_ground_explanation(
            raw_explanation=str(final_norm.get("user_explanation") or ""),
            observation=observation,
            completed_tools=completed_tools,
            executed_actions=[],
            recommended_action=android_act,
            risk_band=str(final_norm.get("risk_band") or "UNKNOWN"),
        )
        final_grounded = dict(final_norm)
        if grounding_audit["original_explanation_stripped"]:
            final_grounded["raw_unverified_model_explanation"] = final_norm.get("user_explanation")
        final_grounded["user_explanation"] = grounding_audit["grounded_explanation"]
        return {
            "execution_mode": "REMOTE_RESEARCH_REFERENCE_NOT_ON_DEVICE",
            "research_mode_only": True,
            "sensitive_autonomous_actions_supported": False,
            "final": final_grounded,
            "android_compatible_action": android_act,
            "registered_evidence": reg_ev,
            "action_lifecycle": {
                "requested_tools": requested_tools,
                "completed_tool_executions": completed_tools,
                "verified_findings": grounding_audit["verified_findings"],
                "recommended_protective_actions": [android_act] if android_act else [],
                "executed_protective_actions": [],
            },
            "explanation_grounding_audit": grounding_audit,
            "steps": trace,
        }


def make_handler(runtime: InferenceRuntime) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            # Never log raw Authorization headers or sensitive observation contents
            sys.stderr.write(f"[ref-inference] {self.address_string()} - {format % args}\n")

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            if len(raw) > MAX_RESPONSE_BYTES:
                code = 502
                raw = json.dumps({"error": "RESPONSE_EXCEEDS_MAX_BYTES", "max_bytes": MAX_RESPONSE_BYTES}).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _authorized(self) -> bool:
            if runtime.bearer_token is None:
                return True
            hdr = self.headers.get("Authorization", "")
            if not hdr.startswith("Bearer "):
                return False
            token = hdr[7:].strip()
            return hmac.compare_digest(token, runtime.bearer_token)

        def _read_json_body(self) -> dict[str, Any] | None:
            try:
                clen = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "INVALID_CONTENT_LENGTH"})
                return None
            if clen <= 0 or clen > MAX_REQUEST_BYTES:
                self._send_json(413 if clen > MAX_REQUEST_BYTES else 400, {"error": "REQUEST_SIZE_OUT_OF_BOUNDS", "max_bytes": MAX_REQUEST_BYTES})
                return None
            raw = self.rfile.read(clen)
            try:
                data = json.loads(raw.decode("utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("JSON body must be an object")
                return data
            except Exception:
                self._send_json(400, {"error": "MALFORMED_JSON_BODY"})
                return None

        def do_GET(self) -> None:
            if self.path.split("?", 1)[0] not in {"/health", "/v1/health"}:
                self._send_json(404, {"error": "NOT_FOUND"})
                return
            vram_mb = round(torch.cuda.memory_allocated() / 1024**2, 1) if torch.cuda.is_available() else 0.0
            self._send_json(
                200 if runtime.ready else 503,
                {
                    "status": "READY" if runtime.ready else "UNAVAILABLE",
                    "execution_mode": "REMOTE_RESEARCH_REFERENCE_NOT_ON_DEVICE",
                    "research_mode_only": True,
                    "sensitive_autonomous_actions_supported": False,
                    "model_id": runtime.model_id,
                    "adapter_sha256": runtime.adapter_sha256,
                    "cuda_vram_allocated_mb": vram_mb,
                    "requests_served": runtime.requests_served,
                    "failures": runtime.failures,
                    "error": runtime.load_error,
                },
            )

        def do_POST(self) -> None:
            if not self._authorized():
                runtime.failures += 1
                self._send_json(401, {"error": "UNAUTHORIZED_BEARER_TOKEN_REQUIRED"})
                return
            path = self.path.split("?", 1)[0]
            body = self._read_json_body()
            if body is None:
                runtime.failures += 1
                return
            if not runtime.ready:
                runtime.failures += 1
                self._send_json(503, {"error": "MODEL_UNAVAILABLE", "detail": runtime.load_error})
                return

            if path == "/v1/chat/completions":
                msgs = body.get("messages")
                if not isinstance(msgs, list) or not msgs or not all(isinstance(m, dict) and "role" in m and "content" in m for m in msgs):
                    runtime.failures += 1
                    self._send_json(400, {"error": "INVALID_MESSAGES_ARRAY"})
                    return
                try:
                    gen = runtime.generate_chat(
                        messages=[{"role": str(m["role"]), "content": str(m["content"])} for m in msgs],
                        max_tokens=int(body.get("max_tokens", DEFAULT_OUTPUT_TOKENS)),
                        temperature=float(body.get("temperature", 0.0)),
                        timeout_ms=int(body.get("timeout_ms", 120_000)),
                    )
                    self._send_json(
                        200,
                        {
                            "id": f"susagi-ref-{uuid.uuid4().hex[:8]}",
                            "object": "chat.completion",
                            "model": runtime.model_id,
                            "execution_mode": "REMOTE_RESEARCH_REFERENCE_NOT_ON_DEVICE",
                            "research_mode_experimental": True,
                            "choices": [
                                {
                                    "index": 0,
                                    "message": {"role": "assistant", "content": gen["content"]},
                                    "finish_reason": "stop",
                                }
                            ],
                            "usage": {
                                "prompt_tokens": gen["prompt_tokens"],
                                "completion_tokens": gen["completion_tokens"],
                                "total_tokens": gen["prompt_tokens"] + gen["completion_tokens"],
                            },
                            "latency_ms": gen["latency_ms"],
                        },
                    )
                except TimeoutError as te:
                    runtime.failures += 1
                    self._send_json(504, {"error": str(te)})
                except ValueError as ve:
                    runtime.failures += 1
                    self._send_json(400, {"error": str(ve)})
                except Exception as exc:
                    runtime.failures += 1
                    self._send_json(500, {"error": f"INFERENCE_FAILED:{type(exc).__name__}"})
                return

            if path == "/v1/agent/investigate":
                obs = str(body.get("observation", "")).strip()
                if not obs:
                    runtime.failures += 1
                    self._send_json(400, {"error": "MISSING_OBSERVATION"})
                    return
                try:
                    res = runtime.run_agent_investigation(
                        observation=obs,
                        channel=str(body.get("channel", "sms_message")),
                        language=str(body.get("language", "en")),
                        max_steps=int(body.get("max_steps", 5)),
                    )
                    self._send_json(200, res)
                except TimeoutError as te:
                    runtime.failures += 1
                    self._send_json(504, {"error": str(te)})
                except Exception as exc:
                    runtime.failures += 1
                    self._send_json(500, {"error": f"AGENT_LOOP_FAILED:{type(exc).__name__}"})
                return

            self._send_json(404, {"error": "UNKNOWN_ENDPOINT"})

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(
        description="LEGACY SuSagi V3 Reference Inference Server (use ai/inference/reference_inference_server.py for authoritative HTTPS+PINNING+SHA256 serving)"
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--model-id", default="Qwen/Qwen2.5-1.5B-Instruct")
    parser.add_argument("--adapter-dir", default="artifacts/checkpoints/qwen2.5-1.5b-qlora-v33-dir011")
    parser.add_argument("--expected-adapter-sha256", default="")
    parser.add_argument("--bearer-token", default=os.environ.get("SUSAGI_INFERENCE_TOKEN", ""))
    parser.add_argument("--allow-unauth-localhost", action="store_true")
    parser.add_argument("--tls-cert", default="")
    parser.add_argument("--tls-key", default="")
    parser.add_argument("--ephemeral-tls", action="store_true", help="Generate ephemeral self-signed X.509 RSA cert for 127.0.0.1/localhost")
    parser.add_argument("--cert-out", default="", help="Optional path to write public ephemeral cert PEM when --ephemeral-tls is set")
    parser.add_argument("--json-constrain", action="store_true", help="Enable server-side JsonPrefixAndKeyGuardLogitsProcessor")
    args = parser.parse_args()

    is_local = args.host in {"127.0.0.1", "localhost", "::1"}
    if not args.bearer_token and not (args.allow_unauth_localhost and is_local):
        token = secrets.token_urlsafe(24)
        print(f"[ref-inference] Generated ephemeral research bearer token (set SUSAGI_INFERENCE_TOKEN to override): {token}", flush=True)
    else:
        token = None if (args.allow_unauth_localhost and is_local and not args.bearer_token) else args.bearer_token

    adapter_path = (REPO_ROOT / args.adapter_dir) if args.adapter_dir and args.adapter_dir.lower() != "none" else None
    print(
        "[ref-inference][LEGACY-NOTE] ai/serving/reference_inference_server.py is kept only for /v1/agent/investigate smoke compatibility; "
        "use ai/inference/reference_inference_server.py for authoritative Android TLS + SHA-256 serving.",
        file=sys.stderr,
        flush=True,
    )
    runtime = InferenceRuntime(args.model_id, adapter_path, token, json_constrain=bool(args.json_constrain))
    print(f"[ref-inference] Loading {args.model_id} (adapter={adapter_path})...", flush=True)
    runtime.load()
    exp_sha = str(args.expected_adapter_sha256 or "").strip().lower()
    if exp_sha and str(runtime.adapter_sha256 or "").lower() != exp_sha:
        raise SystemExit(f"Adapter SHA-256 mismatch: expected {exp_sha}, got {runtime.adapter_sha256}")

    srv = ThreadingHTTPServer((args.host, args.port), make_handler(runtime))
    cert_file, key_file = args.tls_cert, args.tls_key
    if args.ephemeral_tls and not (cert_file and key_file):
        c_p, k_p = generate_ephemeral_tls_files(Path(args.cert_out) if args.cert_out else None)
        cert_file, key_file = str(c_p), str(k_p)
    if cert_file and key_file:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        scheme = "https"
    else:
        scheme = "http"

    print(
        json.dumps(
            {
                "status": "LISTENING",
                "execution_mode": "REMOTE_RESEARCH_REFERENCE_NOT_ON_DEVICE",
                "endpoint": f"{scheme}://{args.host}:{args.port}/v1/chat/completions",
                "agent_endpoint": f"{scheme}://{args.host}:{args.port}/v1/agent/investigate",
                "health": f"{scheme}://{args.host}:{args.port}/health",
                "model_id": args.model_id,
                "adapter_sha256": runtime.adapter_sha256,
                "research_mode_only": True,
                "tls_cert_path": cert_file if scheme == "https" else None,
            }
        ),
        flush=True,
    )
    srv.serve_forever()


if __name__ == "__main__":
    main()
