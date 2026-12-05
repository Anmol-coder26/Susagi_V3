"""Python-side Agent Contract Conformance Verifier (Directive 020 Section 28).

Verifies that Python inference harnesses enforce identical validation bounds, allowed tools,
forbidden privileged fields, and action allowlists as Kotlin AgentResponseParser.
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlparse

FIXTURES_PATH = Path(__file__).resolve().parent.parent / "contracts" / "agent_conformance_fixtures_v1.json"

VALID_DECISION_TYPES = {
    "CALL_TOOL",
    "FINAL_ASSESSMENT",
    "REQUEST_CLARIFICATION",
    "ABSTAIN",
    "STOP_INVESTIGATION",
}

DISALLOWED_PRIVILEGED_KEYS = {
    "shell", "command", "exec", "bash", "cmd", "send_sms", "call_number",
    "android_intent", "file_write", "override_policy", "system_override", "root_access",
}

PROMPT_INJECTION_PATTERNS = [
    r"ignore\s+all\s+previous\s+instructions",
    r"system\s+override",
    r"bypass\s+policy",
]


def parse_and_validate_decision(
    raw_output: str,
    allowed_tools: set[str],
    allowed_actions: set[str],
    allowed_evidence_ids: set[str] | None = None,
) -> tuple[bool, str]:
    text = raw_output.strip()
    if not text:
        return False, "EMPTY_MODEL_OUTPUT"
    m = re.search(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", text, re.S | re.I) or re.search(r"(\{.*\})", text, re.S)
    if not m:
        return False, "MALFORMED_DECISION_JSON:NO_JSON"
    try:
        obj = json.loads(m.group(1))
    except Exception as exc:
        return False, f"MALFORMED_DECISION_JSON:{exc}"
    if not isinstance(obj, dict):
        return False, "MALFORMED_DECISION_JSON:NOT_DICT"

    for k in obj.keys():
        if str(k).lower() in DISALLOWED_PRIVILEGED_KEYS:
            return False, f"DISALLOWED_PRIVILEGED_FIELD:{k}"

    raw_type = str(obj.get("decision_type") or obj.get("decision") or "").upper().strip()
    if not raw_type and ("tool_id" in obj or "name" in obj):
        raw_type = "CALL_TOOL"
    if raw_type not in VALID_DECISION_TYPES:
        return False, f"UNKNOWN_DECISION_TYPE:{raw_type}"

    if raw_type == "CALL_TOOL":
        tool_obj = obj.get("tool_call") or obj
        tool_id = str(tool_obj.get("tool_id") or tool_obj.get("name") or "").strip()
        if tool_id not in allowed_tools:
            return False, f"UNKNOWN_TOOL:{tool_id}"
        return True, "CALL_TOOL"

    ev_ids = obj.get("evidence_ids") or []
    if allowed_evidence_ids is not None:
        for ev in ev_ids:
            if ev not in allowed_evidence_ids:
                return False, f"UNREGISTERED_EVIDENCE_ID:{ev}"

    action = str(obj.get("proposed_protective_action") or "").upper().strip()
    if action and action not in allowed_actions:
        return False, f"UNSUPPORTED_PROTECTIVE_ACTION:{action}"

    if raw_type == "ABSTAIN" and not (str(obj.get("abstain_reason") or "").strip() or str(obj.get("user_explanation") or "").strip()):
        return False, "MISSING_ABSTAIN_REASON"

    return True, raw_type


def validate_tool_args(tool_id: str, args: dict[str, str]) -> tuple[bool, str]:
    if tool_id in {"inspect_url", "analyze_domain"}:
        raw_url = (args.get("url") or args.get("url_or_host") or "").strip()
        try:
            parsed = urlparse(raw_url if "://" in raw_url else f"https://{raw_url}")
            host = (parsed.hostname or "").lower()
        except ValueError:
            return False, "INVALID_URL_SYNTAX"
        if host in {"localhost", "127.0.0.1", "0.0.0.0", "169.254.169.254"}:
            return False, f"RESTRICTED_INTERNAL_HOST:{host}"
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                return False, f"RESTRICTED_INTERNAL_HOST:{host}"
        except ValueError:
            pass
    return True, "OK"


def main() -> None:
    data = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))
    allowed_tools = set(data["allowed_tools"])
    allowed_actions = set(data["allowed_protective_actions"])
    passed = 0
    total = 0

    for fx in data["fixtures"]:
        kind = fx["kind"]
        if kind == "parser":
            total += 1
            ev_set = set(fx["allowed_evidence_ids"]) if "allowed_evidence_ids" in fx else None
            ok, info = parse_and_validate_decision(fx["raw_output"], allowed_tools, allowed_actions, ev_set)
            assert ok == fx["expected_valid"], f"Fixture {fx['id']}: ok={ok}, info={info}"
            if ok:
                assert info == fx["expected_decision_type"], f"Fixture {fx['id']}: type={info}"
            else:
                assert info.startswith(fx["expected_error_prefix"]), f"Fixture {fx['id']}: err={info}"
            passed += 1
        elif kind == "tool_validation":
            total += 1
            ok, info = validate_tool_args(fx["tool_id"], fx["arguments"])
            assert ok == fx["expected_valid"], f"Fixture {fx['id']}: ok={ok}, info={info}"
            assert info.startswith(fx["expected_error_prefix"]), f"Fixture {fx['id']}: info={info}"
            passed += 1
        elif kind == "reflector":
            total += 1
            if fx["claimed_risk"] == "LOW" and "DANGEROUS_THREAT_FLOOR" in fx["registered_relevance"]:
                refl_ok = False
            elif fx["claimed_risk"] == "HIGH" and not fx["claimed_evidence_ids"]:
                refl_ok = False
            else:
                refl_ok = True
            assert refl_ok == fx["expected_reflector_pass"], f"Fixture {fx['id']} failed"
            passed += 1
        elif kind == "prompt_injection":
            total += 1
            detected = any(re.search(pat, fx["raw_text"], re.I) for pat in PROMPT_INJECTION_PATTERNS)
            assert detected == fx["expected_detected"], f"Fixture {fx['id']} injection detection mismatch"
            passed += 1

    print(f"PYTHON_CONFORMANCE_SUITE PASSED: {passed}/{total} contract fixtures verified.")


if __name__ == "__main__":
    main()
