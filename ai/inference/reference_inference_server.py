#!/usr/bin/env python3
"""
Authenticated HTTPS Reference Inference Runtime (Directive 024 §2 / Harsh Directive 007 bridge).

Security & Epistemic Guarantees:
- Loads genuine HuggingFace causal LM weights (default: Qwen/Qwen2.5-1.5B-Instruct) on CPU/GPU.
- Binds strictly to loopback (127.0.0.1) by default; refuses unauthenticated startup.
- Enforces constant-time Bearer token check (`hmac.compare_digest`) on ALL endpoints (401 on mismatch).
- Generates ephemeral 2048-bit RSA X.509 TLS certificate (`SAN: IP:127.0.0.1, DNS:localhost`) at startup
  so Android `RemoteReferenceAgentModelClient` connects over real TLS HTTPS with certificate pinning.
- Zero scripted responses: every token is produced by `model.generate(...)` over the model's weights.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import os
import ssl
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


def generate_ephemeral_tls_files(cert_out_path: Path) -> tuple[Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SuSagi Research Ephemeral CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1"),
        ]
    )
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
            x509.SubjectAlternativeName(
                [
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    x509.DNSName("localhost"),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )

    cert_out_path.parent.mkdir(parents=True, exist_ok=True)
    cert_bytes = cert.public_bytes(serialization.Encoding.PEM)
    cert_out_path.write_bytes(cert_bytes)

    fd, key_tmp = tempfile.mkstemp(prefix="susagi_ephemeral_tls_", suffix=".key")
    os.close(fd)
    key_path = Path(key_tmp)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    key_bytes = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    key_path.write_bytes(key_bytes)
    return cert_out_path, key_path


def is_balanced_json_complete(text: str) -> bool:
    idx = text.find("{")
    while idx != -1:
        depth = 0
        in_str = False
        esc = False
        for pos in range(idx, len(text)):
            ch = text[pos]
            if esc:
                esc = False
                continue
            if ch == "\\" and in_str:
                esc = True
                continue
            if ch == '"':
                in_str = not in_str
                continue
            if not in_str:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        candidate = text[idx : pos + 1]
                        try:
                            parsed = json.loads(candidate)
                            if isinstance(parsed, dict) and any(
                                k in parsed
                                for k in (
                                    "decision_type",
                                    "decision",
                                    "tool_id",
                                    "tool_name",
                                    "name",
                                    "tool_call",
                                    "function",
                                )
                            ):
                                return True
                        except Exception:
                            pass
                        break
        idx = text.find("{", idx + 1)
    return False


def compute_adapter_sha256(adapter_dir: Path) -> str:
    """Compute SHA-256 of PEFT adapter weights (adapter_model.safetensors or adapter_model.bin)."""
    for fname in ("adapter_model.safetensors", "adapter_model.bin"):
        candidate = adapter_dir / fname
        if candidate.is_file():
            h = hashlib.sha256()
            with candidate.open("rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
            return h.hexdigest()
    raise SystemExit(
        f"Refusing --adapter-dir '{adapter_dir}': neither adapter_model.safetensors nor adapter_model.bin found."
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="SuSagi Authenticated HTTPS Reference Inference Server")
    parser.add_argument("--model-id", default="Qwen/Qwen2.5-1.5B-Instruct")
    parser.add_argument("--model-revision", default="", help="Optional pinned base HuggingFace revision SHA")
    parser.add_argument("--adapter-dir", default="", help="Optional PEFT/QLoRA adapter directory (e.g. artifacts/checkpoints/qwen2.5-1.5b-qlora-v33-dir011)")
    parser.add_argument("--expected-adapter-sha256", default="", help="Optional expected SHA-256 of adapter weights; fails closed on mismatch")
    parser.add_argument("--quant-mode", default="auto", choices=("auto", "nf4", "fp16", "cpu"), help="Weight loading mode; auto uses CUDA NF4 when GPU present")
    parser.add_argument("--local-files-only", action="store_true", help="Load base model/tokenizer strictly from local HuggingFace cache")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--bearer-token-env", default="SUSAGI_EPHEMERAL_REF_TOKEN")
    parser.add_argument("--cert-out", required=True, help="Output path for ephemeral public X.509 cert")
    parser.add_argument("--rogue-cert-out", default="", help="Optional second distinct X.509 cert for negative pinning verification")
    parser.add_argument("--telemetry-out", required=True, help="Output path for sanitized inference telemetry JSON")
    parser.add_argument("--ready-file", default="", help="Optional marker file written once HTTPS socket is listening")
    parser.add_argument("--max-new-tokens", type=int, default=320)
    parser.add_argument("--threads", type=int, default=4)
    args = parser.parse_args()

    if args.host not in ("127.0.0.1", "localhost"):
        raise SystemExit(f"Refusing non-loopback bind host '{args.host}' for research reference server.")

    expected_token = os.environ.get(args.bearer_token_env, "").strip()
    if len(expected_token) < 16:
        raise SystemExit(
            f"Refusing unauthenticated startup: env var {args.bearer_token_env} missing or shorter than 16 chars."
        )

    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer, StoppingCriteria, StoppingCriteriaList

    torch.set_num_threads(max(1, args.threads))
    load_t0 = time.time()
    tok_kwargs: dict[str, Any] = {"local_files_only": bool(args.local_files_only)}
    if args.model_revision:
        tok_kwargs["revision"] = args.model_revision
    tokenizer = AutoTokenizer.from_pretrained(args.model_id, **tok_kwargs)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    has_avx512_bf16 = False
    try:
        if Path("/proc/cpuinfo").is_file():
            has_avx512_bf16 = "avx512_bf16" in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        has_avx512_bf16 = False
    use_cuda = torch.cuda.is_available() and args.quant_mode != "cpu"
    load_kwargs: dict[str, Any] = {
        "low_cpu_mem_usage": True,
        "local_files_only": bool(args.local_files_only),
    }
    if args.model_revision:
        load_kwargs["revision"] = args.model_revision
    if use_cuda and args.quant_mode in ("auto", "nf4"):
        from transformers import BitsAndBytesConfig

        dtype = torch.float16
        device = "cuda"
        actual_quant_mode = "nf4"
        load_kwargs["torch_dtype"] = dtype
        load_kwargs["device_map"] = {"": 0}
        load_kwargs["quantization_config"] = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_use_double_quant=True,
            bnb_4bit_compute_dtype=torch.float16,
        )
        model = AutoModelForCausalLM.from_pretrained(args.model_id, **load_kwargs)
    else:
        if use_cuda:
            dtype = torch.float16
            device = "cuda"
            actual_quant_mode = "fp16"
        elif has_avx512_bf16:
            dtype = torch.bfloat16
            device = "cpu"
            actual_quant_mode = "cpu_bf16"
        else:
            dtype = torch.float32
            device = "cpu"
            actual_quant_mode = "cpu_fp32"
        load_kwargs["torch_dtype"] = dtype
        model = AutoModelForCausalLM.from_pretrained(args.model_id, **load_kwargs).to(device)

    adapter_id = ""
    adapter_sha256 = ""
    adapter_raw = str(args.adapter_dir or "").strip()
    expected_adapter_sha256 = str(args.expected_adapter_sha256 or "").strip().lower()
    if adapter_raw and adapter_raw.lower() != "none":
        from peft import PeftModel

        repo_root = Path(__file__).resolve().parents[2]
        cand_path = Path(adapter_raw)
        if not cand_path.is_absolute():
            cand_path = (repo_root / cand_path).resolve()
        adapter_sha256 = compute_adapter_sha256(cand_path)
        if expected_adapter_sha256 and adapter_sha256.lower() != expected_adapter_sha256:
            raise SystemExit(
                f"Adapter SHA-256 mismatch: expected {expected_adapter_sha256}, got {adapter_sha256}"
            )
        adapter_id = cand_path.name
        model = PeftModel.from_pretrained(model, str(cand_path))
    elif expected_adapter_sha256:
        raise SystemExit("--expected-adapter-sha256 requires --adapter-dir.")

    is_specialized_model = bool(adapter_sha256)
    is_pretrained_only = not is_specialized_model
    model_origin = "SPECIALIZED_ADAPTER_RESEARCH" if is_specialized_model else "PRETRAINED_BASE_REFERENCE"
    if getattr(model, "generation_config", None) is not None:
        model.generation_config.do_sample = False
        model.generation_config.temperature = None
        model.generation_config.top_p = None
        model.generation_config.top_k = None
    model.eval()
    load_sec = round(time.time() - load_t0, 2)

    model_revision = args.model_revision or getattr(model.config, "_commit_hash", None) or ""
    if not model_revision:
        try:
            from huggingface_hub import try_to_load_from_cache

            cached_cfg = try_to_load_from_cache(args.model_id, "config.json")
            if isinstance(cached_cfg, str) and len(Path(cached_cfg).parent.name) == 40:
                model_revision = Path(cached_cfg).parent.name
        except Exception:
            pass
    if not model_revision:
        model_revision = "hf-resolved"
    cert_path, key_path = generate_ephemeral_tls_files(Path(args.cert_out))
    if args.rogue_cert_out:
        _, rogue_key = generate_ephemeral_tls_files(Path(args.rogue_cert_out))
        try:
            rogue_key.unlink(missing_ok=True)
        except OSError:
            pass
    telemetry_path = Path(args.telemetry_out)
    telemetry_path.parent.mkdir(parents=True, exist_ok=True)

    infer_lock = threading.Lock()
    telemetry_records: list[dict[str, Any]] = []

    class BalancedJsonStopper(StoppingCriteria):
        def __init__(self, prompt_len: int) -> None:
            super().__init__()
            self.prompt_len = prompt_len

        def __call__(self, input_ids: torch.LongTensor, scores: torch.FloatTensor, **kwargs: Any) -> bool:
            gen_ids = input_ids[0, self.prompt_len :]
            if gen_ids.numel() < 12:
                return False
            decoded = tokenizer.decode(gen_ids, skip_special_tokens=True)
            return is_balanced_json_complete(decoded)

    def write_telemetry() -> None:
        payload = {
            "model_id": args.model_id,
            "model_revision": model_revision,
            "adapter_id": adapter_id,
            "adapter_sha256": adapter_sha256,
            "is_specialized_model": is_specialized_model,
            "is_pretrained_only": is_pretrained_only,
            "model_origin": model_origin,
            "research_mode_only": True,
            "quant_mode": actual_quant_mode,
            "device": device,
            "dtype": str(dtype),
            "model_load_seconds": load_sec,
            "requests_served": len(telemetry_records),
            "calls": telemetry_records,
        }
        telemetry_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    write_telemetry()

    class ReferenceHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *log_args: Any) -> None:
            # Suppress raw HTTP access logging to avoid leaking headers/paths
            return

        def _check_auth(self) -> bool:
            auth_hdr = self.headers.get("Authorization", "")
            if not auth_hdr.startswith("Bearer "):
                return False
            supplied = auth_hdr[len("Bearer ") :].strip()
            return hmac.compare_digest(supplied, expected_token)

        def _send_json(self, status_code: int, obj: dict[str, Any]) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if not self._check_auth():
                self._send_json(401, {"error": "UNAUTHORIZED_BEARER_TOKEN_REQUIRED"})
                return
            if self.path == "/v1/health":
                self._send_json(
                    200,
                    {
                        "status": "ready",
                        "model_id": args.model_id,
                        "model_revision": model_revision,
                        "adapter_id": adapter_id,
                        "adapter_sha256": adapter_sha256,
                        "is_specialized_model": is_specialized_model,
                        "is_pretrained_only": is_pretrained_only,
                        "model_origin": model_origin,
                        "research_mode_only": True,
                        "quant_mode": actual_quant_mode,
                        "device": device,
                        "dtype": str(dtype),
                        "requests_served": len(telemetry_records),
                    },
                )
            else:
                self._send_json(404, {"error": "NOT_FOUND"})

        def do_POST(self) -> None:
            if not self._check_auth():
                self._send_json(401, {"error": "UNAUTHORIZED_BEARER_TOKEN_REQUIRED"})
                return
            if self.path != "/v1/chat/completions":
                self._send_json(404, {"error": "NOT_FOUND"})
                return

            try:
                content_len = int(self.headers.get("Content-Length", "0"))
                if content_len <= 0 or content_len > 65536:
                    self._send_json(400, {"error": "INVALID_CONTENT_LENGTH"})
                    return
                body = self.rfile.read(content_len).decode("utf-8")
                req_json = json.loads(body)
                messages = req_json.get("messages", [])
                if not isinstance(messages, list) or not messages:
                    self._send_json(400, {"error": "MESSAGES_REQUIRED"})
                    return
                raw_max_tokens = req_json.get("max_tokens", req_json.get("max_new_tokens", args.max_new_tokens))
                try:
                    effective_max_new_tokens = max(64, min(int(raw_max_tokens), 512))
                except (TypeError, ValueError):
                    effective_max_new_tokens = args.max_new_tokens

                with infer_lock:
                    t0 = time.time()
                    prompt_text = tokenizer.apply_chat_template(
                        messages,
                        tokenize=False,
                        add_generation_prompt=True,
                    )
                    inputs = tokenizer(prompt_text, return_tensors="pt").to(device)
                    prompt_len = int(inputs["input_ids"].shape[1])
                    stopper = StoppingCriteriaList([BalancedJsonStopper(prompt_len)])
                    with torch.no_grad():
                        out_ids = model.generate(
                            **inputs,
                            max_new_tokens=effective_max_new_tokens,
                            do_sample=False,
                            use_cache=True,
                            pad_token_id=tokenizer.eos_token_id,
                            stopping_criteria=stopper,
                        )
                    gen_ids = out_ids[0, prompt_len:]
                    completion_tokens = int(gen_ids.shape[0])
                    reply_text = tokenizer.decode(gen_ids, skip_special_tokens=True).strip()
                    elapsed_ms = round((time.time() - t0) * 1000.0, 1)
                    json_complete = is_balanced_json_complete(reply_text)
                    finish_reason = "length" if (completion_tokens >= effective_max_new_tokens and not json_complete) else "stop"

                    telemetry_records.append(
                        {
                            "call_index": len(telemetry_records) + 1,
                            "prompt_tokens": prompt_len,
                            "requested_max_new_tokens": effective_max_new_tokens,
                            "completion_tokens": completion_tokens,
                            "stop_reason": finish_reason,
                            "json_complete": json_complete,
                            "latency_ms": elapsed_ms,
                            "generated_output": reply_text,
                        }
                    )
                    write_telemetry()

                self._send_json(
                    200,
                    {
                        "id": f"sgi-ref-{len(telemetry_records)}",
                        "object": "chat.completion",
                        "model": args.model_id,
                        "model_revision": model_revision,
                        "adapter_id": adapter_id,
                        "adapter_sha256": adapter_sha256,
                        "is_specialized_model": is_specialized_model,
                        "is_pretrained_only": is_pretrained_only,
                        "model_origin": model_origin,
                        "research_mode_only": True,
                        "choices": [
                            {
                                "index": 0,
                                "message": {"role": "assistant", "content": reply_text},
                                "finish_reason": finish_reason,
                            }
                        ],
                        "usage": {
                            "prompt_tokens": prompt_len,
                            "completion_tokens": completion_tokens,
                            "total_tokens": prompt_len + completion_tokens,
                        },
                    },
                )
            except Exception as exc:
                self._send_json(500, {"error": f"INFERENCE_ERROR:{type(exc).__name__}"})

    httpd = ThreadingHTTPServer((args.host, args.port), ReferenceHandler)
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ssl_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    httpd.socket = ssl_ctx.wrap_socket(httpd.socket, server_side=True)

    if args.ready_file:
        Path(args.ready_file).write_text(
            json.dumps(
                {
                    "endpoint": f"https://{args.host}:{args.port}/v1/chat/completions",
                    "health": f"https://{args.host}:{args.port}/v1/health",
                    "model_id": args.model_id,
                    "model_revision": model_revision,
                    "adapter_id": adapter_id,
                    "adapter_sha256": adapter_sha256,
                    "is_specialized_model": is_specialized_model,
                    "is_pretrained_only": is_pretrained_only,
                    "model_origin": model_origin,
                    "quant_mode": actual_quant_mode,
                    "research_mode_only": True,
                    "load_seconds": load_sec,
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    try:
        httpd.serve_forever()
    finally:
        try:
            key_path.unlink(missing_ok=True)
        except OSError:
            pass


if __name__ == "__main__":
    main()
