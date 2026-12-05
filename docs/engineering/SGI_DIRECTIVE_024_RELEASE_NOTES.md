# SuSagi Guardian V3 — Directive 024 Internal Prototype Release & Capability Matrix

Canonical consolidated branch: `integration/anmol/sgi-functional-guardian` (preserving `D:\SuSagi_Guardian_V2@3c6dbb9`, `main`, `develop`, `baseline/arm-v2`).

## Honest Capability Classification
- **`DETERMINISTIC_PROTECTION` (OPERATIONAL & EMULATOR-VERIFIED):** Offline `SafetyBarrier`, `CanonicalSecurityEvaluator`, `ProtectedNavigationDispatcher`, 10-tool `SecurityToolRegistry`, `SgiMemorySystem` redaction & expiry, and companion notification interception.
- **`CONTROLLED_AGENTIC_DEMO` (OPERATIONAL ON ART EMULATOR):** Multi-step tool selection, adaptation, prompt-injection isolation, `ABSTAIN`/`REQUEST_CLARIFICATION`, cross-channel memory recall, and Harsh `RtcProtectiveActionExecutor` pause verification using controlled `AgentModelClient` test doubles.
- **`GENUINE_REMOTE_RESEARCH_INFERENCE` (CODE-READY, PENDING PROVISIONED ENDPOINT):** Authenticated HTTPS `RemoteReferenceAgentModelClient` with host allowlist, bearer token requirement, `researchModeExperimental` blocking sensitive autonomous actions, and full 9-field structured JSON trace capture. Unresolved blocker: Harsh's Directive 007 reference runtime endpoint & credentials are not provisioned on this laptop or pushed past `5cf6996`.
- **`UNAVAILABLE_NATIVE_INTELLIGENCE`:** No `.pte` weights exist locally; prior Harsh `Qwen2.5-0.5B` DPO/quantized candidates remain explicitly rejected (`BLOCKED_FAILED_EVALUATION`) even with valid checksums.
- **`UNCONFIGURED_COMMUNICATION_SERVICES`:** Harsh's RTC, SMS, and outbound calling executors are bridged via `HarshCommunicationExecutorsAdapter`, but live two-client Agora media, carrier SMS, and PSTN voice require real provisioned credentials outside sandbox CI.

## Datasets Delivered
- **Preserved Pilot:** `ai/dataset/sgi_agentic_v2_1` (`117` train / `12` val / `12` test / `10` qualification / `4` adversarial; manifest SHA-256 `2f639c784826833a39d1dc25cfda4372600b200ecd644affb42bd939fef8e08a`).
- **Expanded Revision v3.0:** `ai/dataset/sgi_agentic_v3` (`540` train / `80` val / `80` test / `80` qualification / `24` adversarial = `804` orthogonal records; manifest SHA-256 `62bd83f85373dbda941566e4c3a185d902b44e14f9585ada63085f6d05127d7a`; `40`-item `human_review_sample.jsonl` SHA-256 `68357a64e39e0df1c32a00387fb1834434ffcfa9852f631bac368d78a970a39c`; zero leakage & zero Jaccard >= 0.85 duplicates).
