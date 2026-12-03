# V2-to-V3 Migration Handover Ledger

**Migration Date:** 3 December 2026  
**Source Repository:** `https://github.com/Anmol-coder26/APP_Susagi-Arm` (`main` @ `3c6dbb99c3aea0ec2a5f50202e04aa507afe5c07`)  
**Destination Repository:** `https://github.com/Anmol-coder26/Susagi_V3`  
**Source Workspace:** `D:\SuSagi_Guardian_V2` (frozen & untouched)  
**Destination Workspace:** `D:\SuSagi_V3` (clean Git history)

---

## 1. Accounting of V2 Tracked Files (`605` Total at `3c6dbb9`)

| Disposition | Count | Details |
| :--- | :---: | :--- |
| **Direct Migrated Core Files** | **492** | Complete `app/` (`243` files under `app/src`), `server/`, `gradle/`, `assets/`, `docs/`, `tools/`, `LICENSE`, `NOTICE.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `README.md`, config templates |
| **Relocated to Competition Archive** | **97** | `FINAL_SUBMISSION/` (sans MP4), `SUSAGI_FINAL_SUBMISSION/` (sans MP4 & duplicate reports), `submission/`, canonical `reports/SuSagi_Guardian_Final_Technical_Report.{pdf,docx}` moved cleanly to `archive/v2-competition/` |
| **Intentionally Excluded** | **16** | Redundant/large MP4 videos & MP3s (`8` files across `FINAL_SUBMISSION`, `SUSAGI_FINAL_SUBMISSION`, `AUTHENTIC_SUSAGI_MEDIA`, `tools/demo`), duplicate report copies (`8` files in `reports/` and `SUSAGI_FINAL_SUBMISSION/`) |
| **Total Accounted For** | **605** | **100% (`492 + 97 + 16 = 605`)** |

## 2. Additional Excluded Local / Untracked Materials (Preserved in `D:\SuSagi_Guardian_V2`)
- **Original V2 `.git/` History:** Excluded to purge historical exposed API keys and >100 MB video churn.
- **Secrets / Local Credentials:** `local.properties` (historical `AGORA_APP_ID` / `BACKEND_URL`), `app/google-services.json` (V2 Firebase config), any keystores/env files. *(Note: `D:\SuSagi_V3\local.properties` was created locally with ONLY `sdk.dir` and remains gitignored.)*
- **Private & Production Media:** `OWNER_MASTER_UNEDITED_BACKUP/`, `SUSAGI_VIDEO_PRODUCTION/` (219 production clips/scripts), `AUTHENTIC_PRODUCT_ASSETS/`, root `.mp4` files.
- **Build Caches & Duplicate APKs:** `.gradle/`, `.kotlin/`, `build/`, `app/build/`, `susagi-guardian-v2.apk` (~400 MB saved on laptop disk).

## 3. Security Sanitization Applied During Migration
The following tracked V2 references were sanitized in `D:\SuSagi_V3` prior to the baseline commit:
1. Removed hardcoded 32-hex fallback Agora App ID from `app/src/main/java/com/guardian/app/AgoraEngine.kt:216` and `server/server.js:79`.
2. Replaced hardcoded personal LAN IP fallback in `app/build.gradle.kts:69` with `"http://10.0.2.2:3001"`.
3. Removed personal LAN IP domains from `app/src/main/res/xml/network_security_config.xml` and `app/src/debug/res/xml/network_security_config.xml`.
4. Redacted placeholder/historical Agora App IDs, LAN IPs, and sample `AIza...` documentation strings across `docs/` and `tools/`.

## 4. Known Setup Requirements After Cloning `Susagi_V3`
1. **Repository Visibility (Owner Action):** At migration time, `https://github.com/Anmol-coder26/Susagi_V3` was observed to be **PUBLIC**. Owner should switch it to **Private** in GitHub Settings (`Settings -> General -> Danger Zone -> Change repository visibility`) during active V3 development.
2. **Firebase Config (`app/google-services.json`):** Excluded intentionally during migration. Until a rotated/fresh `app/google-services.json` is placed locally (from `app/google-services.json.template` or Firebase Console), Gradle task `:app:processDebugGoogleServices` will halt full APK compilation.
3. **Branch Protection (Owner Action):** Enable GitHub branch protection rules on `main` and `baseline/arm-v2` (require PR reviews, disallow force-push/deletion).
4. **Rotated Credentials:** Rotate Agora App ID/Certificate, Gemini API Key, Ably Key, and Bhashini tokens before enabling optional cloud/VoIP flows.
