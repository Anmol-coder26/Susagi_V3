# Golden V2 Preservation & Recovery Guide

This guide documents exact recovery details for **SuSagi Guardian V2** in case V3 migration or refactoring requires comparison, rollback, or emergency reference.

---

## 1. Frozen Golden V2 Baseline

| Attribute | Verified Value |
| :--- | :--- |
| **Original Repository URL** | `https://github.com/Anmol-coder26/APP_Susagi-Arm` |
| **Original Local Workspace** | `D:\SuSagi_Guardian_V2` (must remain untouched by V3 agents) |
| **Git Branch** | `main` |
| **Exact Golden Commit** | `3c6dbb99c3aea0ec2a5f50202e04aa507afe5c07` |
| **Secondary Branch State** | `feature/gravity-product-calling` at `11c7191cb63a9f0c2977c71c7927ea8a9765c029` (strict ancestor of `main`; 0 unique commits missing from `main`) |
| **Tracked File Count** | `605` tracked files (`243` under `app/src`) |
| **Application ID / Package** | `com.susagi.guardian2` (`namespace = "com.guardian.app"`) |
| **Version** | `versionCode = 3`, `versionName = "3.0.0"` (`Build D74` benchmark label) |
| **Compile / Target / Min SDK** | `compileSdk = 35`, `targetSdk = 35`, `minSdk = 26` (`Android 8.0–15`) |
| **V3 Immutable Snapshot Branch** | `baseline/arm-v2` in `https://github.com/Anmol-coder26/Susagi_V3` |

## 2. Preserved Golden APK Artifacts (In V2 Workspace)

Located locally inside `D:\SuSagi_Guardian_V2` (excluded from V3 Git to avoid binary bloat):
1. `D:\SuSagi_Guardian_V2\susagi-guardian-v2.apk` (and identical `app\build\outputs\apk\debug\app-debug.apk`): `137,990,789` bytes, SHA-256 prefix `395474996bd0119a...` (signed with default Android debug keystore at `C:\Users\Tanya\.android\debug.keystore`).
2. `D:\SuSagi_Guardian_V2\app\build\outputs\apk\release\app-release.apk`: `122,147,749` bytes, SHA-256 prefix `d57f81f1720bfb1a...` (note: fell back to debug keystore because `keystore.properties` was unconfigured).

## 3. Package Identity & Phone Model Preservation Warning

- Downloaded ExecuTorch weights on the owner's test handset (Vivo iQOO Z7 Pro 5G / Vivo V2141) live in public `/sdcard/Download/...` AND app-private `/data/data/com.susagi.guardian2/files/models` / `whisper/`.
- **Critical Rule:** Preserving `applicationId = "com.susagi.guardian2"` AND the signing key (`~/.android/debug.keystore` for debug builds) lets V3 APKs install as in-place upgrades via `adb install -r` WITHOUT wiping app data or internal models. Changing either forces uninstall/reinstall and risks wiping app-private files.

## 4. Recovery Procedures

### A. Restore Original V2 APK onto Handset
```powershell
adb install -r D:\SuSagi_Guardian_V2\susagi-guardian-v2.apk
```
*(Never run `adb uninstall com.susagi.guardian2` unless explicitly approved by owner, as that deletes app-private files/databases.)*

### B. Inspect or Diff Against Original V2 Source Without Touching V2
Inside `D:\SuSagi_V3`:
```bash
git diff baseline/arm-v2..develop -- <path>
git show baseline/arm-v2:<path>
```
Or read-only inspection against `D:\SuSagi_Guardian_V2`:
```powershell
git -C D:\SuSagi_Guardian_V2 show 3c6dbb99c3aea0ec2a5f50202e04aa507afe5c07:<path>
```

### C. Preserved Uncommitted Work in V2 Workspace
The following untracked local artifacts remain preserved inside `D:\SuSagi_Guardian_V2` (excluded from V3 Git to protect privacy and disk space):
- `OWNER_MASTER_UNEDITED_BACKUP/` (raw owner phone screen recording)
- `SUSAGI_VIDEO_PRODUCTION/` (219 clip edits, narration audio, report generation Python scripts in `scripts/`)
- `AUTHENTIC_PRODUCT_ASSETS/` & `AUTHENTIC_SUSAGI_MEDIA/`
- `assets/diagrams/Figure_*.png` & `assets/screenshots/*.png` (untracked supplementary diagrams)
- `local.properties` & `app/google-services.json` (V2 local credentials — rotate before V3 production use)
