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
import signal
import ssl
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

APPROVED_V33_ADAPTER_REL = "artifacts/checkpoints/qwen2.5-1.5b-qlora-v33-dir011"
APPROVED_V33_ADAPTER_SHA256 = "c9a85ffc2898e0bfb119480220dc8d0dfa1defa64ff14eb45bf8ac1a299168b1"
MAX_REQUEST_BYTES = 65536


def _build_san_entries(extra_sans: list[str] | None = None) -> list[Any]:
    from cryptography import x509

    entries: list[Any] = [
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        x509.DNSName("localhost"),
    ]
    seen = {"127.0.0.1", "localhost"}
    for raw in extra_sans or []:
        item = raw.strip()
        if not item or item in seen:
            continue
        seen.add(item)
        try:
            entries.append(x509.IPAddress(ipaddress.ip_address(item)))
        except ValueError:
            entries.append(x509.DNSName(item))
    return entries


def generate_ephemeral_tls_files(cert_out_path: Path, extra_sans: list[str] | None = None) -> tuple[Path, Path]:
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
                _build_san_entries(extra_sans)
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
    parser.add_argument("--quant-mode", default="auto", choices=("auto", "nf4", "fp16", "fp16_merged", "cpu", "cpu_int8"), help="Weight loading mode; auto uses CUDA NF4 when GPU present; fp16_merged merges LoRA for faster decode")
    parser.add_argument("--merge-adapter", action="store_true", help="Merge LoRA adapter weights into base model on load (recommended with fp16)")
    parser.add_argument("--local-files-only", action="store_true", help="Load base model/tokenizer strictly from local HuggingFace cache")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--extra-san", default="", help="Optional comma-separated extra SAN IPs/hostnames for authorized LAN/emulator access")
    parser.add_argument("--allow-lan", action="store_true", help="Permit non-loopback bind host when TLS + Bearer token are active")
    parser.add_argument("--bearer-token-env", default="SUSAGI_EPHEMERAL_REF_TOKEN")
    parser.add_argument("--cert-out", required=True, help="Output path for ephemeral public X.509 cert")
    parser.add_argument("--rogue-cert-out", default="", help="Optional second distinct X.509 cert for negative pinning verification")
    parser.add_argument("--telemetry-out", required=True, help="Output path for sanitized inference telemetry JSON")
    parser.add_argument("--ready-file", default="", help="Optional marker file written once HTTPS socket is listening")
    parser.add_argument("--max-new-tokens", type=int, default=320)
    parser.add_argument("--threads", type=int, default=4)
    args = parser.parse_args()

    if args.host not in ("127.0.0.1", "localhost") and not args.allow_lan:
        raise SystemExit(f"Refusing non-loopback bind host '{args.host}' without --allow-lan for research reference server.")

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
    use_cuda = torch.cuda.is_available() and args.quant_mode not in ("cpu", "cpu_int8")
    load_kwargs: dict[str, Any] = {
        "low_cpu_mem_usage": True,
        "local_files_only": bool(args.local_files_only),
    }
    if args.model_revision:
        load_kwargs["revision"] = args.model_revision
    want_cpu_int8 = (not use_cuda) and (args.quant_mode == "cpu_int8")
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
        elif has_avx512_bf16 and args.quant_mode != "cpu_int8":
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
        want_merge = bool(args.merge_adapter or args.quant_mode == "fp16_merged" or want_cpu_int8)
        if want_merge and actual_quant_mode != "nf4" and hasattr(model, "merge_and_unload"):
            model = model.merge_and_unload()
            if actual_quant_mode == "fp16":
                actual_quant_mode = "fp16_merged"
    elif expected_adapter_sha256:
        raise SystemExit("--expected-adapter-sha256 requires --adapter-dir.")

    if want_cpu_int8:
        try:
            model = torch.ao.quantization.quantize_dynamic(model, {torch.nn.Linear}, dtype=torch.qint8)
            actual_quant_mode = "cpu_int8"
        except Exception as quant_exc:
            print(f"[reference_inference_server] WARNING: cpu_int8 quantization failed ({quant_exc}); staying on {actual_quant_mode}", flush=True)

    is_specialized_model = bool(adapter_sha256)
    is_pretrained_only = not is_specialized_model
    model_origin = "SPECIALIZED_ADAPTER_RESEARCH" if is_specialized_model else "PRETRAINED_BASE_REFERENCE"
    if getattr(model, "generation_config", None) is not None:
        model.generation_config.do_sample = False
        model.generation_config.temperature = None
        model.generation_config.top_p = None
        model.generation_config.top_k = None
    model.eval()
    # Short warm-up so first judge request avoids CUDA kernel init penalty
    if use_cuda:
        try:
            _w = tokenizer("hi", return_tensors="pt").to(device)
            with torch.inference_mode():
                model.generate(**_w, max_new_tokens=2, do_sample=False, use_cache=True, pad_token_id=tokenizer.eos_token_id)
            torch.cuda.synchronize()
        except Exception:
            pass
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
    extra_sans = [s.strip() for s in str(args.extra_san or "").split(",") if s.strip()]
    if args.host not in ("127.0.0.1", "localhost") and args.host not in extra_sans:
        extra_sans.append(args.host)
    cert_path, key_path = generate_ephemeral_tls_files(Path(args.cert_out), extra_sans=extra_sans)
    if args.rogue_cert_out:
        _, rogue_key = generate_ephemeral_tls_files(Path(args.rogue_cert_out), extra_sans=extra_sans)
        try:
            rogue_key.unlink(missing_ok=True)
        except OSError:
            pass
    telemetry_path = Path(args.telemetry_out)
    telemetry_path.parent.mkdir(parents=True, exist_ok=True)
    server_start_mono = time.monotonic()

    infer_lock = threading.Lock()
    jobs_lock = threading.Lock()
    jobs: dict[str, dict[str, Any]] = {}
    job_order: list[str] = []
    MAX_RETAINED_JOBS = 32
    JOB_TTL_SEC = 600.0
    telemetry_records: list[dict[str, Any]] = []

    def _gpu_hw_stats() -> dict[str, Any]:
        if not use_cuda or not torch.cuda.is_available():
            return {"pstate": "CPU", "sm_clock_mhz": 0, "temp_c": None, "used_mb": 0}
        try:
            import subprocess as _sp
            out = _sp.check_output(
                ["nvidia-smi", "--query-gpu=pstate,clocks.sm,temperature.gpu,memory.used", "--format=csv,noheader,nounits"],
                text=True,
                timeout=2,
            ).strip().splitlines()[0]
            parts = [p.strip() for p in out.split(",")]
            return {
                "pstate": parts[0],
                "sm_clock_mhz": int(parts[1]) if parts[1].isdigit() else 0,
                "temp_c": int(parts[2]) if parts[2].isdigit() else None,
                "used_mb": int(parts[3]) if parts[3].isdigit() else 0,
            }
        except Exception:
            return {"pstate": "UNKNOWN", "sm_clock_mhz": 0, "temp_c": None, "used_mb": 0}

    def _prune_jobs_locked() -> None:
        now = time.monotonic()
        stale = [jid for jid, rec in jobs.items() if rec["status"] in ("COMPLETED", "FAILED", "CANCELLED") and (now - rec.get("finished_mono", now)) > JOB_TTL_SEC]
        for jid in stale:
            jobs.pop(jid, None)
            if jid in job_order:
                job_order.remove(jid)
        while len(job_order) > MAX_RETAINED_JOBS:
            oldest = job_order[0]
            if jobs.get(oldest, {}).get("status") in ("QUEUED", "RUNNING"):
                break
            job_order.pop(0)
            jobs.pop(oldest, None)

    class BalancedJsonStopper(StoppingCriteria):
        def __init__(self, prompt_len: int, cancel_event: threading.Event | None = None) -> None:
            super().__init__()
            self.prompt_len = prompt_len
            self.cancel_event = cancel_event
            self.cancelled = False
            self._close_brace_ids = {
                tid for tid in (
                    tokenizer.encode("}", add_special_tokens=False)
                    + tokenizer.encode("}\n", add_special_tokens=False)
                )
            }

        def __call__(self, input_ids: torch.LongTensor, scores: torch.FloatTensor, **kwargs: Any) -> bool:
            if self.cancel_event is not None and self.cancel_event.is_set():
                self.cancelled = True
                return True
            gen_ids = input_ids[0, self.prompt_len :]
            n = int(gen_ids.numel())
            if n < 12:
                return False
            last_tok = int(gen_ids[-1].item())
            if last_tok not in self._close_brace_ids and (n % 8 != 0):
                return False
            decoded = tokenizer.decode(gen_ids, skip_special_tokens=True)
            return is_balanced_json_complete(decoded)

    def _run_inference_core(
        messages: list[dict[str, Any]],
        effective_max_new_tokens: int,
        queued_mono: float,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        if cancel_event is not None and cancel_event.is_set():
            return {"cancelled": True}
        with infer_lock:
            if cancel_event is not None and cancel_event.is_set():
                return {"cancelled": True}
            queue_wait_ms = round((time.monotonic() - queued_mono) * 1000.0, 1)
            t_tok0 = time.perf_counter()
            prompt_text = tokenizer.apply_chat_template(
                messages,
                tokenize=False,
                add_generation_prompt=True,
            )
            inputs = tokenizer(prompt_text, return_tensors="pt").to(device)
            prompt_len = int(inputs["input_ids"].shape[1])
            if use_cuda:
                torch.cuda.synchronize()
            tokenize_ms = round((time.perf_counter() - t_tok0) * 1000.0, 1)

            # Separate prefill / TTFT via explicit 1-token forward pass with KV cache
            t_pre0 = time.perf_counter()
            with torch.inference_mode():
                prefill_out = model(
                    input_ids=inputs["input_ids"],
                    attention_mask=inputs["attention_mask"],
                    use_cache=True,
                )
                first_tok = torch.argmax(prefill_out.logits[:, -1, :], dim=-1, keepdim=True)
                past = prefill_out.past_key_values
            if use_cuda:
                torch.cuda.synchronize()
            prefill_ttft_ms = round((time.perf_counter() - t_pre0) * 1000.0, 1)

            # Decode remaining tokens with incremental brace/cancel check (zero full re-decode)
            t_dec0 = time.perf_counter()
            gen_ids_list = [int(first_tok.item())]
            eos_id = tokenizer.eos_token_id
            cur_tok = first_tok
            cur_mask = inputs["attention_mask"]
            cancelled = False
            brace_depth = 0
            started_obj = False
            in_str = False
            esc = False

            def _scan_piece(txt: str) -> None:
                nonlocal brace_depth, started_obj, in_str, esc
                for ch in txt:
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
                            brace_depth += 1
                            started_obj = True
                        elif ch == "}":
                            brace_depth -= 1

            _scan_piece(tokenizer.decode([gen_ids_list[0]], skip_special_tokens=False))
            with torch.inference_mode():
                for _step in range(1, effective_max_new_tokens):
                    if cancel_event is not None and cancel_event.is_set():
                        cancelled = True
                        break
                    if started_obj and brace_depth <= 0 and len(gen_ids_list) >= 12:
                        break
                    if gen_ids_list[-1] == eos_id:
                        break
                    cur_mask = torch.cat(
                        [cur_mask, torch.ones((1, 1), dtype=cur_mask.dtype, device=device)],
                        dim=1,
                    )
                    step_out = model(
                        input_ids=cur_tok,
                        attention_mask=cur_mask,
                        past_key_values=past,
                        use_cache=True,
                    )
                    past = step_out.past_key_values
                    cur_tok = torch.argmax(step_out.logits[:, -1, :], dim=-1, keepdim=True)
                    tok_id = int(cur_tok.item())
                    gen_ids_list.append(tok_id)
                    _scan_piece(tokenizer.decode([tok_id], skip_special_tokens=False))
            if use_cuda:
                torch.cuda.synchronize()
            decode_ms = round((time.perf_counter() - t_dec0) * 1000.0, 1)
            total_ms = round(tokenize_ms + prefill_ttft_ms + decode_ms, 1)
            completion_tokens = len(gen_ids_list)
            reply_text = tokenizer.decode(gen_ids_list, skip_special_tokens=True).strip()
            decode_tps = round(max(1, completion_tokens - 1) / max(decode_ms / 1000.0, 1e-3), 2)
            tps = round(completion_tokens / max(total_ms / 1000.0, 1e-3), 2)
            alloc_mb, peak_mb = _vram_stats()
            hw = _gpu_hw_stats()
            json_complete = is_balanced_json_complete(reply_text)
            finish_reason = "cancelled" if cancelled else ("length" if (completion_tokens >= effective_max_new_tokens and not json_complete) else "stop")
            timings = {
                "queue_wait_ms": queue_wait_ms,
                "tokenize_ms": tokenize_ms,
                "prefill_ttft_ms": prefill_ttft_ms,
                "decode_ms": decode_ms,
                "total_ms": total_ms,
                "decode_tokens_per_second": decode_tps,
                "e2e_tokens_per_second": tps,
                "gpu_pstate": hw["pstate"],
                "gpu_sm_clock_mhz": hw["sm_clock_mhz"],
                "gpu_temp_c": hw["temp_c"],
                "gpu_used_mb": hw["used_mb"],
            }
            if cancelled:
                return {"cancelled": True, "timings": timings}

            telemetry_records.append(
                {
                    "call_index": len(telemetry_records) + 1,
                    "prompt_tokens": prompt_len,
                    "requested_max_new_tokens": effective_max_new_tokens,
                    "completion_tokens": completion_tokens,
                    "tokens_per_second": tps,
                    "decode_tokens_per_second": decode_tps,
                    "stop_reason": finish_reason,
                    "json_complete": json_complete,
                    "latency_ms": total_ms,
                    "timings": timings,
                    "cuda_vram_allocated_mb": alloc_mb,
                    "cuda_vram_peak_mb": peak_mb,
                    "generated_output": reply_text,
                }
            )
            write_telemetry()

            resp_obj = {
                "id": f"sgi-ref-{len(telemetry_records)}",
                "object": "chat.completion",
                "served_script": "ai/inference/reference_inference_server.py",
                "execution_mode": "REMOTE_RESEARCH_REFERENCE_NOT_ON_DEVICE",
                "model": args.model_id,
                "model_revision": model_revision,
                "adapter_id": adapter_id,
                "adapter_sha256": adapter_sha256,
                "is_specialized_model": is_specialized_model,
                "is_pretrained_only": is_pretrained_only,
                "model_origin": model_origin,
                "quant_mode": actual_quant_mode,
                "research_mode_only": True,
                "research_mode_experimental": True,
                "sensitive_autonomous_actions_supported": False,
                "latency_ms": total_ms,
                "tokens_per_second": tps,
                "timings": timings,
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
            }
            return {"cancelled": False, "response": resp_obj, "timings": timings}

    def _vram_stats() -> tuple[float, float]:
        if not use_cuda or not torch.cuda.is_available():
            return 0.0, 0.0
        try:
            alloc_mb = round(torch.cuda.memory_allocated() / (1024.0 * 1024.0), 2)
            peak_mb = round(torch.cuda.max_memory_allocated() / (1024.0 * 1024.0), 2)
            return alloc_mb, peak_mb
        except Exception:
            return 0.0, 0.0

    def write_telemetry() -> None:
        alloc_mb, peak_mb = _vram_stats()
        payload = {
            "served_script": "ai/inference/reference_inference_server.py",
            "execution_mode": "REMOTE_RESEARCH_REFERENCE_NOT_ON_DEVICE",
            "model_id": args.model_id,
            "model_revision": model_revision,
            "adapter_id": adapter_id,
            "adapter_sha256": adapter_sha256,
            "expected_adapter_sha256": expected_adapter_sha256,
            "pinning_enforced": bool(expected_adapter_sha256),
            "is_specialized_model": is_specialized_model,
            "is_pretrained_only": is_pretrained_only,
            "model_origin": model_origin,
            "research_mode_only": True,
            "research_mode_experimental": True,
            "sensitive_autonomous_actions_supported": False,
            "quant_mode": actual_quant_mode,
            "device": device,
            "dtype": str(dtype),
            "cuda_vram_allocated_mb": alloc_mb,
            "cuda_vram_peak_mb": peak_mb,
            "model_load_seconds": load_sec,
            "uptime_seconds": round(time.monotonic() - server_start_mono, 2),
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
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if not self._check_auth():
                self._send_json(401, {"error": "UNAUTHORIZED_BEARER_TOKEN_REQUIRED"})
                return
            path = self.path.split("?", 1)[0]
            if path in ("/v1/health", "/health"):
                alloc_mb, peak_mb = _vram_stats()
                self._send_json(
                    200,
                    {
                        "status": "ready",
                        "served_script": "ai/inference/reference_inference_server.py",
                        "execution_mode": "REMOTE_RESEARCH_REFERENCE_NOT_ON_DEVICE",
                        "model_id": args.model_id,
                        "model_revision": model_revision,
                        "adapter_id": adapter_id,
                        "adapter_sha256": adapter_sha256,
                        "pinning_enforced": bool(expected_adapter_sha256),
                        "is_specialized_model": is_specialized_model,
                        "is_pretrained_only": is_pretrained_only,
                        "model_origin": model_origin,
                        "research_mode_only": True,
                        "research_mode_experimental": True,
                        "sensitive_autonomous_actions_supported": False,
                        "quant_mode": actual_quant_mode,
                        "device": device,
                        "dtype": str(dtype),
                        "cuda_vram_allocated_mb": alloc_mb,
                        "cuda_vram_peak_mb": peak_mb,
                        "uptime_seconds": round(time.monotonic() - server_start_mono, 2),
                        "requests_served": len(telemetry_records),
                    },
                )
            elif path.startswith("/v1/jobs/"):
                job_id = path[len("/v1/jobs/") :].strip("/")
                with jobs_lock:
                    _prune_jobs_locked()
                    rec = jobs.get(job_id)
                    if rec is None:
                        self._send_json(404, {"error": "JOB_NOT_FOUND"})
                        return
                    payload = {
                        "job_id": rec["job_id"],
                        "status": rec["status"],
                        "created_at_ms": rec["created_at_ms"],
                        "started_at_ms": rec.get("started_at_ms"),
                        "finished_at_ms": rec.get("finished_at_ms"),
                        "incident_id": rec.get("incident_id", ""),
                        "timings": rec.get("timings"),
                        "error": rec.get("error"),
                        "result": rec.get("result"),
                    }
                self._send_json(200, payload)
            else:
                self._send_json(404, {"error": "NOT_FOUND"})

        def _parse_chat_body(self) -> tuple[list[dict[str, Any]] | None, int, str]:
            try:
                content_len = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "INVALID_CONTENT_LENGTH"})
                return None, 0, ""
            if content_len <= 0:
                self._send_json(400, {"error": "INVALID_CONTENT_LENGTH"})
                return None, 0, ""
            if content_len > MAX_REQUEST_BYTES:
                self._send_json(413, {"error": "REQUEST_TOO_LARGE", "max_bytes": MAX_REQUEST_BYTES})
                return None, 0, ""
            body = self.rfile.read(content_len).decode("utf-8")
            try:
                req_json = json.loads(body)
            except json.JSONDecodeError:
                self._send_json(400, {"error": "MALFORMED_JSON_BODY"})
                return None, 0, ""
            if not isinstance(req_json, dict):
                self._send_json(400, {"error": "MALFORMED_JSON_BODY"})
                return None, 0, ""
            messages = req_json.get("messages", [])
            if (
                not isinstance(messages, list)
                or not messages
                or not all(isinstance(m, dict) and "role" in m and "content" in m for m in messages)
            ):
                self._send_json(400, {"error": "MESSAGES_REQUIRED"})
                return None, 0, ""
            raw_max_tokens = req_json.get("max_tokens", req_json.get("max_new_tokens", args.max_new_tokens))
            try:
                effective_max_new_tokens = max(64, min(int(raw_max_tokens), 512))
            except (TypeError, ValueError):
                effective_max_new_tokens = args.max_new_tokens
            incident_id = str(req_json.get("incident_id", "")).strip()[:64]
            return messages, effective_max_new_tokens, incident_id

        def do_POST(self) -> None:
            if not self._check_auth():
                self._send_json(401, {"error": "UNAUTHORIZED_BEARER_TOKEN_REQUIRED"})
                return
            path = self.path.split("?", 1)[0]

            # Cooperative cancellation endpoint
            if path.startswith("/v1/jobs/") and path.endswith("/cancel"):
                job_id = path[len("/v1/jobs/") : -len("/cancel")].strip("/")
                with jobs_lock:
                    rec = jobs.get(job_id)
                    if rec is None:
                        self._send_json(404, {"error": "JOB_NOT_FOUND"})
                        return
                    rec["cancel_event"].set()
                    if rec["status"] in ("QUEUED", "RUNNING"):
                        rec["status"] = "CANCELLED"
                        rec["finished_at_ms"] = int(time.time() * 1000)
                        rec["finished_mono"] = time.monotonic()
                    status_now = rec["status"]
                self._send_json(200, {"job_id": job_id, "status": status_now})
                return

            # Async job submission endpoint (returns 202 immediately; client polls GET /v1/jobs/<id>)
            if path == "/v1/jobs":
                try:
                    parsed = self._parse_chat_body()
                    messages, effective_max_new_tokens, incident_id = parsed
                    if messages is None:
                        return
                    import uuid as _uuid
                    job_id = f"job-{_uuid.uuid4().hex[:12]}"
                    cancel_evt = threading.Event()
                    queued_mono = time.monotonic()
                    rec: dict[str, Any] = {
                        "job_id": job_id,
                        "incident_id": incident_id,
                        "status": "QUEUED",
                        "created_at_ms": int(time.time() * 1000),
                        "cancel_event": cancel_evt,
                        "result": None,
                        "timings": None,
                        "error": None,
                    }
                    with jobs_lock:
                        _prune_jobs_locked()
                        active_cnt = sum(1 for r in jobs.values() if r["status"] in ("QUEUED", "RUNNING"))
                        if active_cnt >= 4:
                            self._send_json(429, {"error": "JOB_QUEUE_FULL", "active_jobs": active_cnt})
                            return
                        jobs[job_id] = rec
                        job_order.append(job_id)

                    def _worker() -> None:
                        with jobs_lock:
                            if rec["status"] == "CANCELLED" or cancel_evt.is_set():
                                return
                            rec["status"] = "RUNNING"
                            rec["started_at_ms"] = int(time.time() * 1000)
                        try:
                            out = _run_inference_core(messages, effective_max_new_tokens, queued_mono, cancel_evt)
                            with jobs_lock:
                                if out.get("cancelled") or cancel_evt.is_set():
                                    rec["status"] = "CANCELLED"
                                    rec["timings"] = out.get("timings")
                                else:
                                    rec["status"] = "COMPLETED"
                                    rec["result"] = out["response"]
                                    rec["timings"] = out["timings"]
                                rec["finished_at_ms"] = int(time.time() * 1000)
                                rec["finished_mono"] = time.monotonic()
                        except Exception as exc:
                            with jobs_lock:
                                rec["status"] = "FAILED"
                                rec["error"] = f"INFERENCE_ERROR:{type(exc).__name__}"
                                rec["finished_at_ms"] = int(time.time() * 1000)
                                rec["finished_mono"] = time.monotonic()

                    threading.Thread(target=_worker, daemon=True).start()
                    self._send_json(202, {
                        "job_id": job_id,
                        "incident_id": incident_id,
                        "status": "QUEUED",
                        "quant_mode": actual_quant_mode,
                        "adapter_id": adapter_id,
                        "adapter_sha256": adapter_sha256,
                    })
                except Exception as exc:
                    self._send_json(500, {"error": f"JOB_SUBMIT_ERROR:{type(exc).__name__}"})
                return

            if path != "/v1/chat/completions":
                self._send_json(404, {"error": "NOT_FOUND"})
                return

            try:
                messages, effective_max_new_tokens, _inc_id = self._parse_chat_body()
                if messages is None:
                    return
                out = _run_inference_core(messages, effective_max_new_tokens, time.monotonic(), None)
                self._send_json(200, out["response"])
            except Exception as exc:
                self._send_json(500, {"error": f"INFERENCE_ERROR:{type(exc).__name__}"})

    httpd = ThreadingHTTPServer((args.host, args.port), ReferenceHandler)
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ssl_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    httpd.socket = ssl_ctx.wrap_socket(httpd.socket, server_side=True)

    if args.ready_file:
        Path(args.ready_file).parent.mkdir(parents=True, exist_ok=True)
        Path(args.ready_file).write_text(
            json.dumps(
                {
                    "endpoint": f"https://{args.host}:{args.port}/v1/chat/completions",
                    "health": f"https://{args.host}:{args.port}/v1/health",
                    "served_script": "ai/inference/reference_inference_server.py",
                    "execution_mode": "REMOTE_RESEARCH_REFERENCE_NOT_ON_DEVICE",
                    "model_id": args.model_id,
                    "model_revision": model_revision,
                    "adapter_id": adapter_id,
                    "adapter_sha256": adapter_sha256,
                    "pinning_enforced": bool(expected_adapter_sha256),
                    "is_specialized_model": is_specialized_model,
                    "is_pretrained_only": is_pretrained_only,
                    "model_origin": model_origin,
                    "quant_mode": actual_quant_mode,
                    "research_mode_only": True,
                    "research_mode_experimental": True,
                    "sensitive_autonomous_actions_supported": False,
                    "extra_sans": extra_sans,
                    "load_seconds": load_sec,
                    "pid": os.getpid(),
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    def _request_shutdown(signum: int, _frame: Any) -> None:
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            signal.signal(sig, _request_shutdown)

    print(
        json.dumps(
            {
                "status": "LISTENING",
                "served_script": "ai/inference/reference_inference_server.py",
                "endpoint": f"https://{args.host}:{args.port}/v1/chat/completions",
                "health": f"https://{args.host}:{args.port}/v1/health",
                "model_id": args.model_id,
                "model_revision": model_revision,
                "adapter_id": adapter_id,
                "adapter_sha256": adapter_sha256,
                "is_specialized_model": is_specialized_model,
                "quant_mode": actual_quant_mode,
                "cert_out": str(cert_path),
            }
        ),
        flush=True,
    )
    try:
        httpd.serve_forever()
    finally:
        try:
            httpd.server_close()
        except Exception:
            pass
        try:
            key_path.unlink(missing_ok=True)
        except OSError:
            pass


if __name__ == "__main__":
    main()
