# Development Workflow & Collaboration Protocol — SuSagi V3

## 1. Branch Architecture (`https://github.com/Anmol-coder26/Susagi_V3`)

| Branch | Purpose | Rules |
| :--- | :--- | :--- |
| `main` | Stable, reviewed release candidates only | Protected from direct commits and force-push; merges only from tested `develop` or `release/*` via PR |
| `baseline/arm-v2` | Immutable snapshot of migrated V2 baseline | **Read-only archive**; never commit or force-push |
| `develop` | Shared integration and testing branch | Target for all reviewed feature/fix PRs |
| `feature/anmol/<task>` | Feature work owned by Anmol | Branched from latest `origin/develop` |
| `feature/harsh/<task>` | Feature work owned by Harsh | Branched from latest `origin/develop` |
| `fix/<owner>/<issue>` | Isolated bug-fix branch | Branched from `origin/develop` |
| `release/<version>` | Release hardening & verification | Created from `develop` when preparing APK releases |

*Note on GitHub Branch Protection:* Verify actual GitHub branch protection rules in Repository **Settings -> Branches** (`main`, `baseline/arm-v2`); local policy alone does not enforce remote server locks until configured by the repository owner.

---

## 2. Two-Developer Collaboration Protocol (Anmol & Harsh)

### Before Starting Any Task
1. Fetch latest remote state: `git fetch origin`
2. Inspect assigned GitHub issue and `docs/engineering/PROJECT_STATE.md`.
3. Confirm module ownership and identify shared files (`AndroidManifest.xml`, `app/build.gradle.kts`, `Screens.kt`, `UnifiedThreatEngine.kt`, Room schema) to avoid merge collisions.
4. Create branch from approved `origin/develop`:
   `git checkout -b fix/<owner>/<issue> origin/develop`
5. Announce active task & touched modules in `PROJECT_STATE.md` (via task PR) / GitHub issue.

### Standard 12-Step Engineering Loop
1. Inspect the actual source implementation (never patch blindly).
2. Reproduce the defect cleanly (unit test, ADB logcat, or reproducible steps).
3. Identify root cause (check `KNOWN_ISSUES.md` for V2 history).
4. Define measurable acceptance criteria (`ACCEPTANCE_TESTS.md`).
5. Identify all affected modules and callers.
6. Implement a minimal, focused change adhering to codebase conventions.
7. Run host JVM unit tests (`./gradlew testDebugUnitTest --offline`).
8. Self-review `git diff` for leaked secrets, unintended edits, or regressions.
9. Run physical-device verification whenever audio, camera, ExecuTorch, Agora, or Android OS permissions/intents are touched. Mark device test `PENDING` if hardware is unavailable.
10. Commit cleanly with descriptive Conventional Commit messages and push branch.
11. Open a Pull Request into `develop` attaching actual test outputs and device logs/screenshots.
12. Obtain peer review from the other developer before merging into `develop`, then update `PROJECT_STATE.md` and `FEATURE_STATUS.md`.

### Shared Interfaces Requiring Coordinated Approval
- `app/build.gradle.kts` & `gradle.properties`
- `app/src/main/AndroidManifest.xml`
- `com.guardian.app.Screens.kt` navigation routes
- `com.susagi.safety.SafetyBarrier` & `com.susagi.intelligence.UnifiedThreatEngine` public contracts
- `com.guardian.app.callprotect.GuardianDatabase` Room schema / entities
- `server/` REST endpoints and JSON payload schemas
