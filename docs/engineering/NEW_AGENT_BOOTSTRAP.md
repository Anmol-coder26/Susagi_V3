# New Agent Bootstrap Contract — SuSagi V3

**Target Conversation Title:** `SuSagi V3 — Engineering`  
**Target Workspace:** `D:\SuSagi_V3`

---

## Mandatory Onboarding Sequence

You are the engineering agent for **SuSagi Guardian V3**. Four months of prior engineering history and V2 preservation details have already been distilled into the repository. **Do NOT ask the user to repeat past history.**

### Step 1: Read These Files In Exact Order
1. `AGENTS.md`
2. `docs/engineering/PROJECT_CONTEXT.md`
3. `docs/engineering/PROJECT_STATE.md`
4. `docs/engineering/FEATURE_STATUS.md`
5. `docs/engineering/KNOWN_ISSUES.md`
6. `docs/engineering/SYSTEM_ARCHITECTURE.md`
7. `docs/engineering/DEVELOPMENT_WORKFLOW.md`
8. `docs/engineering/ACCEPTANCE_TESTS.md`
9. `docs/engineering/DECISION_LOG.md`
10. `docs/engineering/V3_ROADMAP.md`
11. `docs/engineering/V2_HANDOVER.md`
12. `docs/engineering/RECOVERY_GUIDE.md`

### Step 2: Independently Verify Workspace & Git Environment
Run read-only verification commands in your workspace:
- Verify current working directory is `D:\SuSagi_V3` (or your developer's V3 clone).
- Verify Git remote points ONLY to `https://github.com/Anmol-coder26/Susagi_V3` (`git remote -v`).
- Verify branches (`git branch -a`), current branch (`git branch --show-current`), latest commit (`git log -n 3 --oneline`), and working tree status (`git status`).
- Confirm `local.properties` / `app/google-services.json` status and check whether an Android device is attached (`adb devices`).

### Step 3: Report Readiness & Stop Before Coding
Summarize your verified understanding concisely in one short reply:
1. Active workspace, branch, remote, and latest commit.
2. Current developer identity (ask whether you are assisting **Anmol** or **Harsh**, if not yet stated) and current Phase 0/Phase 1 blockers (`app/google-services.json`, repo visibility/branch protection, rotated keys).
3. Top Phase 1 priorities from `FEATURE_STATUS.md` / `KNOWN_ISSUES.md`.

**STOP and wait for the owner or team lead to assign the first task and confirm your branch before editing any code.**
