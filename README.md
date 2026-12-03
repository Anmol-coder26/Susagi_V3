<div align="center">

<img src="assets/branding/susagi-logo.svg" alt="SuSagi Guardian" width="80">

# SuSagi Guardian — V3 Engineering Baseline

**Think before you click. Know before you trust.**

*A context-aware Android cybersecurity assistant built for deterministic local safety and reliable on-device Edge AI.*

<p>
  <img src="https://img.shields.io/badge/Generation-SuSagi%20V3-059669?style=for-the-badge&logo=android&logoColor=white" alt="SuSagi V3">
  <img src="https://img.shields.io/badge/Android-8.0%E2%80%9315%20(API%2026%E2%80%9335)-0F172A?style=for-the-badge" alt="Android 8-15">
  <img src="https://img.shields.io/badge/ABI-arm64--v8a-0F172A?style=for-the-badge&logo=arm&logoColor=white" alt="ARM64-v8a">
  <img src="https://img.shields.io/badge/ExecuTorch-v1.5.1-0891B2?style=for-the-badge&logo=pytorch&logoColor=white" alt="ExecuTorch 1.5.1">
</p>

</div>

---

## Welcome to SuSagi V3

This repository (`https://github.com/Anmol-coder26/Susagi_V3`) is the clean, collaborative V3 engineering workspace migrated from the frozen V2 baseline ([`APP_Susagi-Arm`](https://github.com/Anmol-coder26/APP_Susagi-Arm)).

V3 focuses on **real physical-device reliability, honest verification, clean architecture, and cross-channel security intelligence** across two parallel developer workflows (**Anmol Singh** & **Harsh Bamer**, SGSITS Indore).

---

## Mandatory Engineering Knowledge Base

Every developer and Antigravity AI agent MUST inspect these files before modifying code:

- **[AGENTS.md](AGENTS.md)** — Permanent agent & developer operating contract
- **[Project Context & Vision](docs/engineering/PROJECT_CONTEXT.md)** — V3 philosophy, innovation direction & product goals
- **[Live Project State](docs/engineering/PROJECT_STATE.md)** — Current branches, build status, blockers & task assignments
- **[Feature Verification Matrix](docs/engineering/FEATURE_STATUS.md)** — Honest capability inventory (`VERIFIED_WORKING` vs `BROKEN` / `IMPLEMENTED_UNVERIFIED`)
- **[Known Issues & Root Causes](docs/engineering/KNOWN_ISSUES.md)** — Distilled 4-month V2 defect history & required fixes
- **[System Architecture](docs/engineering/SYSTEM_ARCHITECTURE.md)** — Current component graph, data flows & weaknesses
- **[Development Workflow](docs/engineering/DEVELOPMENT_WORKFLOW.md)** — `main` / `develop` / `baseline/arm-v2` / feature branch protocol
- **[Acceptance Tests](docs/engineering/ACCEPTANCE_TESTS.md)** — Measurable release gates across JVM and physical ARM64 devices
- **[Decision Log](docs/engineering/DECISION_LOG.md)** — Architecture & security decisions from V2 to V3
- **[V3 Roadmap](docs/engineering/V3_ROADMAP.md)** — Dependency-ordered engineering Phases 0–5
- **[V2 Handover Ledger](docs/engineering/V2_HANDOVER.md)** & **[Golden Recovery Guide](docs/engineering/RECOVERY_GUIDE.md)** — Exact baseline accounting & rollback steps
- **[New Agent Bootstrap Contract](docs/engineering/NEW_AGENT_BOOTSTRAP.md)** — Initialization prompt & checklist for V3 agents

---

## Local Setup (Developer Prerequisites)

1. Clone this repository and checkout `develop`:
   ```bash
   git clone https://github.com/Anmol-coder26/Susagi_V3.git
   cd Susagi_V3
   git checkout develop
   ```
2. Configure **untracked** local SDK and credentials:
   - Copy `local.properties.template` to `local.properties` and set `sdk.dir=<Android SDK Path>`.
   - Copy `app/google-services.json.template` to `app/google-services.json` using rotated Firebase config (required by `:app:processDebugGoogleServices` for full APK assembly).
   - For backend relay work, copy `server/.env.example` to `server/.env` with rotated Agora/Gemini/Ably credentials.
3. Run offline deterministic unit tests:
   ```bash
   ./gradlew testDebugUnitTest --offline
   ```
   *(If `app/google-services.json` is not yet provisioned locally, skip `:app:processDebugGoogleServices` when running JVM-only unit verification.)*

---

## Historical Archive

Competition-specific documentation and technical reports from V2 (`Bharat AI-SoC 2026–27 PS3`) are preserved separately in [`archive/v2-competition/`](archive/v2-competition/).
