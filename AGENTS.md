# AGENTS.md — SuSagi Guardian V3 Operating Contract

Every AI coding agent (and human contributor) working on **SuSagi Guardian V3** (`https://github.com/Anmol-coder26/Susagi_V3`) MUST read and follow this contract before modifying any file. These safeguards persist across every future V3 development session and conversation reset.

---

## 1. Mandatory Startup & Pre-Write Protocol

Before starting, proposing, or writing any file in any session:
1. Read `AGENTS.md`, `docs/engineering/PROJECT_STATE.md`, `docs/engineering/FEATURE_STATUS.md`, and `docs/engineering/KNOWN_ISSUES.md`.
2. Inspect the actual source files you plan to change—never guess implementations from memory or docs.
3. Verify your workspace and Git context:
   - Current workspace and Git repository root MUST be your V3 clone (e.g., `D:\SuSagi_V3` or developer-specific V3 directory).
   - Git `origin` MUST be `https://github.com/Anmol-coder26/Susagi_V3` (NOT `APP_Susagi-Arm`).
   - Fetch latest remote state (`git fetch origin`) and confirm working-tree status and assigned task ownership.
   - Active branch MUST be an isolated `feature/<dev>/<task>` or `fix/<dev>/<issue>` branch cut from the latest approved `origin/develop`.
   - **If workspace or remote points to V2, immediately stop all write operations.**
   - **If active branch is `main`, `develop`, or `baseline/arm-v2`, stop immediately and switch to the assigned task branch.**

---

## 2. Golden Baseline & Branch Isolation Rules

- **Absolute Golden V2 Protection:** Never modify the original V2 workspace (`D:\SuSagi_Guardian_V2`) or repository (`Anmol-coder26/APP_Susagi-Arm`). Never push commits, change branches/tags, delete files/backups, replace the golden APK, rewrite Git history, modify competition submission artifacts, or repair a V3 defect by changing V2. V2 is the frozen golden recovery baseline.
- **Mandatory Branch Isolation:**
  - **NEVER** develop, commit, or force-push directly on `main`, `develop`, or `baseline/arm-v2`.
  - **NEVER** force-push, silently overwrite another developer's work, or merge your own changes without review.
  - Every new feature, bug fix, experiment, optimization, UI improvement, and architectural change MUST have its own dedicated branch (`feature/anmol/<task>`, `fix/anmol/<issue>`, `feature/harsh/<task>`, `fix/harsh/<issue>`) created from the latest approved `origin/develop`.
  - Integration happens strictly via pull requests against `develop`; stop after opening the PR and requesting review—never merge automatically. Only an explicitly approved release candidate from `develop` may merge into `main`.
  - **Failure Recovery:** If a feature fails, isolate or revert its changes on the relevant task branch without affecting other developers or the stable baseline.

---

## 3. Non-Negotiable Engineering, Truthfulness & Preservation Rules

- **Preserve the Complete Application:** Preserve existing legitimate functionality. Never solve one problem by breaking another feature, never remove an existing module simply because it is complicated, and never replace sophisticated functionality with simplistic alternatives without technical justification and owner approval.
- **Change Discipline:** Before significant architectural changes, identify dependent modules and affected interfaces, evaluate regression risks, establish tests, and define a rollback procedure. Prefer reversible, isolated changes and evaluate necessity before adding dependencies.
- **Mandatory Root-Cause Analysis:** Before repairing any defect:
  1. Inspect the relevant production implementation.
  2. Reproduce the reported failure.
  3. Trace the complete execution pathway.
  4. Identify the actual failure point and collect supporting evidence.
  5. Define the intended behavior.
  6. Implement a focused solution.
  7. Test the repaired pathway and related functionality for regressions.
  If the root cause remains unknown, state that explicitly—never invent a diagnosis or repeatedly patch code speculatively.
- **Verification Milestones:** Never claim a feature works without matching verification evidence. Distinguish six separate milestones:
  1. `Code implemented`
  2. `Unit tests passed` (`./gradlew testDebugUnitTest`)
  3. `Integration tests passed`
  4. `APK built` (`./gradlew assembleDebug`)
  5. `Physical-device test passed`
  6. `End-to-end functionality verified`
  A green Gradle compile or desktop JVM test NEVER proves hardware-dependent features (Whisper ASR, Llama generation, Agora VoIP, CameraX, speakerphone/mic audio, SMS/alert delivery). If a physical device is unavailable, report `DEVICE_VALIDATION_PENDING` and do not mark hardware-dependent tasks complete.
- **Absolute Functionality Contract:** Every displayed application state must accurately reflect underlying system state (`Downloaded` != `Loaded` != `Operational`; `Sent` != `Delivered`; `Compiled` != `Working`). The following are strictly forbidden:
  - Hardcoded AI responses masquerading as native inference.
  - Fake SMS delivery or simulated VoIP connections presented as genuine calls.
  - Synthetic transcripts presented as real speech recognition.
  - Fake benchmark numbers (`tokens/sec`, `WER`, `latency`) or fabricated test outputs.
  - Hardcoded successful risk assessments, misleading model-readiness indicators, or green success badges for broken functionality.
  - Suppressing runtime errors behind canned answers, simulated streams, or silent fallbacks disguised as active AI (`SuSagi Core Mode`, `LOCAL_HEURISTIC`, and `DEMO — SYNTHETIC INPUT` must remain explicitly labeled) and declaring the defect fixed.
  - Claiming functionality works merely because an interface exists, or marking a `BROKEN`, `PARTIALLY_WORKING`, or `IMPLEMENTED_UNVERIFIED` feature as `VERIFIED_WORKING`.
- **Deterministic Authority:** Keep `SafetyBarrier` and `UnifiedThreatEngine` deterministic findings authoritative. Generative AI (`Llama` or `Gemini`) must NEVER independently downgrade mandatory deterministic security warnings or execute sensitive actions without authorization.
- **Security & Privacy Safety:**
  - Never commit, expose, or print API keys, tokens, signing keystores, `local.properties`, `google-services.json`, `.env`, private LAN IPs, real phone numbers, private conversations, or unredacted sensitive logs/recordings.
  - Never embed unrestricted service secrets in APKs; treat any V2-era Agora/Firebase/Cloud credentials as compromised unless rotated.
  - Enforce proper permission handling and explicit user consent. Automated emergency communication must safeguard against unauthorized sending, repeated alerts, and accidental disclosure. Treat all inspected messages, links, and transcripts as untrusted inputs.
- **Hardware & Laptop Storage Constraints:**
  - Laptop disk space (especially `C:\`) is constrained. NEVER download Llama or Whisper `.pte` weights onto the laptop, duplicate APKs, create excessive duplicate build environments, or delete existing dependency caches without approval.
  - Preserve existing on-phone downloaded model assets (`/sdcard/Download/...`, app `filesDir/models`). NEVER uninstall `com.susagi.guardian2`, clear application data, delete downloaded phone models, or perform irreversible device operations without explicit owner approval.
  - Do NOT change `applicationId` (`com.susagi.guardian2`) or incompatible signing configs without explicit owner approval; verify compatibility before installing a V3 APK over V2.
- **Collaboration Discipline:**
  - Two developers work in parallel: **Anmol** (`feature/anmol/*`, `fix/anmol/*`) and **Harsh** (`feature/harsh/*`, `fix/harsh/*`).
  - Confirm module ownership and check `PROJECT_STATE.md` before editing shared files (`AndroidManifest.xml`, `build.gradle.kts`, `Screens.kt`, `UnifiedThreatEngine.kt`, `SafetyBarrier.kt`, `Room` entities, backend contracts).
  - Never implement functionality assigned to the other developer or revert/overwrite their work silently.
  - Do not repeat failed V2 approaches (see `docs/engineering/KNOWN_ISSUES.md` and `DECISION_LOG.md`) without new diagnostic evidence.

---

## 4. Mandatory Quality Gates & Completion Contract

Every task MUST satisfy all applicable gates before being declared ready for review:
1. **Scope:** Correct repository, workspace, branch, and task ownership.
2. **Diagnosis:** Actual failure reproduced and supported by evidence.
3. **Implementation:** Focused, maintainable solution.
4. **Compilation:** Relevant build tasks succeed.
5. **Automated Testing:** Relevant unit and integration tests pass.
6. **Regression Testing:** Existing functionality preserved.
7. **Physical-Device Validation:** Hardware-dependent functionality genuinely works (else `DEVICE_VALIDATION_PENDING`).
8. **Security Review:** No credential exposure, privacy leakage, or unsafe behavior.
9. **Code Review:** Actual diff inspected and approved via PR.
10. **Integration:** Reviewed changes merge only through the approved PR workflow into `develop` (never auto-merged).

**Token & Time Efficiency:** Prefer focused investigation and complete engineering fixes over long narrative reports. Avoid scanning unchanged files repeatedly, unnecessary documentation, unrelated refactoring, repeating failed experiments without new evidence, or unnecessary full rebuilds.

**Definition of Done (Required in Every Task Completion Summary):**
- Assigned task ID and active branch (plus starting commit)
- Root cause or technical objective
- Actual files changed
- Implementation summary
- Tests executed and actual results (plus regression-test results)
- Physical-device evidence (or `DEVICE_VALIDATION_PENDING`)
- Remaining limitations / actionable blockers
- Final commit hash and pull request URL
- Explicit confirmation that `D:\SuSagi_Guardian_V2` and `APP_Susagi-Arm` were not modified
