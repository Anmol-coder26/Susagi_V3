# AGENTS.md — SuSagi Guardian V3 Operating Contract

Every AI coding agent (and human contributor) working on **SuSagi Guardian V3** (`https://github.com/Anmol-coder26/Susagi_V3`) MUST read and follow this contract before modifying any file.

---

## 1. Mandatory Startup Protocol

Before starting or proposing any task:
1. Read `docs/engineering/PROJECT_STATE.md`, `docs/engineering/FEATURE_STATUS.md`, and `docs/engineering/KNOWN_ISSUES.md`.
2. Inspect the actual source files you plan to change—never guess implementations from memory or docs.
3. Verify your workspace and Git context:
   - Workspace MUST be your V3 clone (e.g., `D:\SuSagi_V3` or developer-specific V3 directory).
   - Remote MUST be `https://github.com/Anmol-coder26/Susagi_V3` (NOT `APP_Susagi-Arm`).
   - Current branch MUST be a task-specific `feature/<dev>/<task>` or `fix/<dev>/<issue>` branch cut from updated `develop`.

---

## 2. Non-Negotiable Engineering Rules

- **Never modify the original V2 workspace or repository** (`D:\SuSagi_Guardian_V2` / `Anmol-coder26/APP_Susagi-Arm`). V2 is the frozen golden recovery baseline.
- **Never develop, commit, or force-push directly on `main` or `baseline/arm-v2`.**
- **Never claim a feature works without matching verification evidence.** You MUST distinguish six separate milestones:
  1. `Code implemented`
  2. `Unit tests passed` (`./gradlew testDebugUnitTest`)
  3. `Integration tests passed`
  4. `APK built` (`./gradlew assembleDebug`)
  5. `Physical-device test passed`
  6. `End-to-end functionality verified`
  A green Gradle compile or desktop JVM test NEVER proves hardware-dependent features (Whisper ASR, Llama generation, Agora VoIP, CameraX, speakerphone/mic audio, SMS/alert delivery).
- **Never fabricate or mask failures:**
  - Never invent benchmarks, tokens/sec, WER, or latency numbers.
  - Never fabricate test execution outputs.
  - Never hide runtime failures behind hardcoded canned answers, simulated streams presented as live, or silent fallbacks disguised as active AI (`SuSagi Core Mode`, `LOCAL_HEURISTIC`, and `DEMO — SYNTHETIC INPUT` must remain explicitly labeled).
  - Never mark a `BROKEN`, `PARTIALLY_WORKING`, or `IMPLEMENTED_UNVERIFIED` feature as `VERIFIED_WORKING`.
- **Deterministic Authority:** Keep `SafetyBarrier` and `UnifiedThreatEngine` deterministic findings authoritative. Generative AI (`Llama` or `Gemini`) must NEVER independently downgrade mandatory deterministic security warnings.
- **Credential & Privacy Safety:**
  - Never commit or print API keys, tokens, signing keystores, `local.properties`, `google-services.json`, `.env`, private LAN IPs, real phone numbers, or personal recordings.
  - Treat any V2-era Agora/Firebase/Cloud credentials as compromised unless rotated.
- **Hardware & Laptop Storage Constraints:**
  - Laptop disk space (especially `C:\`) is constrained. NEVER download Llama or Whisper `.pte` weights onto the laptop, duplicate APKs, or create extra build trees unless explicitly authorized.
  - Preserve existing on-phone downloaded model assets (`/sdcard/Download/...`, app `filesDir/models`). Do NOT change `applicationId` (`com.susagi.guardian2`) or incompatible signing configs without explicit owner approval, or app upgrades will lose phone-side data and models.
- **Collaboration Discipline:**
  - Two developers work in parallel: **Anmol** (`feature/anmol/*`, `fix/anmol/*`) and **Harsh** (`feature/harsh/*`, `fix/harsh/*`).
  - Confirm module ownership and check `PROJECT_STATE.md` before editing shared files (`AndroidManifest.xml`, `build.gradle.kts`, `Screens.kt`, `UnifiedThreatEngine.kt`, `SafetyBarrier.kt`, `Room` entities).
  - Never revert or overwrite another developer's work silently.
  - Do not repeat failed V2 approaches (see `docs/engineering/KNOWN_ISSUES.md` and `DECISION_LOG.md`) without new diagnostic evidence.
- **Communication Style:**
  - Prefer focused, complete engineering fixes over long narrative status reports.
  - Summarize work strictly with: **What changed**, **Why it changed**, **What was tested**, **What remains unverified**, **Commit reference**, and **Next actionable blocker**.
