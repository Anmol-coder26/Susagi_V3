# Project Context & Product Vision — SuSagi Guardian V3

**Product:** SuSagi Guardian  
**Generation:** V3 (migrated from V2 baseline `3c6dbb9`)  
**Tagline:** *Think before you click. Know before you trust.*  
**Repository:** `https://github.com/Anmol-coder26/Susagi_V3`  
**Developers:** Anmol Singh (`@Anmol-coder26`) & Harsh Bamer (SGSITS, Indore)

---

## 1. Product Philosophy

SuSagi Guardian is a context-aware, privacy-conscious Android cybersecurity assistant designed to help users recognize deceptive digital interactions, inspect verifiable evidence, and take safe defensive action.

V3 rejects the V2 anti-pattern of accumulating disconnected screens or surface-level prototypes. Every module in V3 must work reliably on real physical Android hardware (`arm64-v8a`) and contribute to a unified protection experience.

## 2. Core Design Principles

1. **Deterministic Shields First:** Rule-based URI decomposition, NFKC text normalization, contextual scam rules (`SafetyBarrier`), `upi://pay` inspection, and CSV NetFlow classification execute offline in milliseconds and serve as the authoritative baseline.
2. **Honest On-Device Edge AI:** Meta ExecuTorch (`v1.5.1`, `arm64-v8a` XNNPACK) provides optional on-device Llama (`3.2 1B`) reasoning and Whisper (`Tiny`/`Small INT8`) transcription. `Downloaded`, `Loaded`, and `Operational` are tracked separately; unverified AI components never masquerade as active.
3. **Privacy-Preserving Local-First Operation:** Core screening runs offline without uploading private SMS/notifications or audio unless explicit optional cloud features (`BACKEND_URL`, Agora VoIP) are invoked by user consent.
4. **Actionable Evidence Over Scary Popups:** Every alert surfaces plain-language reasoning, extracted indicators, risk band/score, and concrete next steps (1930 Cybercrime Helpline, official portal verification, trusted-contact alert).

## 3. Long-Term Product Direction & V3 Innovation

Unify authorized security telemetry across channels:
- **Messages & Permitted Notifications**
- **URLs & Share-Sheet Links (`ACTION_VIEW` / `ACTION_SEND`)**
- **CameraX QR & Payment Payloads (`upi://pay`)**
- **Voice Clips & Supported Call Audio**
- **Imported Network Flow Telemetry**
- **User-Reported Incidents & Call History**

**Proposed V3 Differentiation — Cross-Channel Threat Correlation:**
- Foundation prototype exists in `com.susagi.correlation.IncidentCorrelationEngine` (links events by verified domain/IP within a sliding temporal window without fabricating unverified links).
- **Important Honesty Rule:** Cross-channel correlation in live UI flows is **NOT** yet end-to-end operational across Android shields and remains a Phase 2 milestone.

## 4. Competition Independence

SuSagi Guardian's core architecture and roadmap are **product-driven and independent of any single hackathon or competition**.
- V2 competition artifacts (Bharat AI-SoC 2026–27 PS3 report, screenshots, submission manifests) are preserved cleanly under `archive/v2-competition/`.
- When targeting future competitions emphasizing **innovation, product-market fit, system design, design patterns, security, and scalability**, competition eligibility and prior-work reuse rules MUST be explicitly verified with organizers before submission.
