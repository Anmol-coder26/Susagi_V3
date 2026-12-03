# System Architecture — SuSagi Guardian V3 Baseline

This document describes the **actual implemented V2-migrated architecture** (observed directly in source code) and clearly distinguishes **proposed V3 target improvements**.

---

## 1. High-Level Component Architecture (Current Verified State)

```mermaid
flowchart TB
    subgraph AndroidUI ["1. Android UI & Entry Points (Compose + Activities)"]
        MA["MainActivity / Screens.kt<br/>(Home, Tools, History, Settings)"]
        LC["LinkCheckActivity<br/>(ACTION_VIEW / ACTION_SEND)"]
        QR["QrScannerActivity<br/>(CameraX 1.3.4 + ML Kit 17.2.0)"]
        AS["SuSagiAssistantScreen<br/>(Chat + Inline Tool Modes)"]
        VC["VoiceClipScannerScreen<br/>(16kHz AudioRecord Mic)"]
        CR["CallRiskActivity<br/>(Legacy Speaker Guard + Agora)"]
        VP["VoipCallActivity / RoomCodeActivity<br/>(VoipCallViewModel Stack)"]
        MM["ModelManagerScreen<br/>(Download / SAF Import / ET12 Gate)"]
        TC["TrustedContactSettingsScreen"]
    end

    subgraph CoreDeterministic ["2. Deterministic & Contextual Security Core"]
        SB["SafetyBarrier.kt<br/>(URL/UPI/Message + Prize/Fraud/Cred Intents)"]
        PF["PaymentFields.kt"]
        NA["NetworkAnomalyClassifier.kt +<br/>NetworkFlowImporter (CSV)"]
        AP["ApkRiskScanner.kt"]
        SA["SemanticAnalyzer.kt + KeywordScorer<br/>(DUPLICATE / DIVERGENT SCORER)"]
    end

    subgraph EdgeAI ["3. Optional ExecuTorch Edge AI (arm64-v8a XNNPACK)"]
        MGR["ModelManager.kt / ModelManifest.kt"]
        LLM["ExecuTorchLlamaEngine.kt<br/>(LlmModule + Heuristic Fallback)"]
        WHP["WhisperSttEngine.kt / WhisperAudioProcessor.kt<br/>(AsrModule + RMS VAD WAV)"]
        IC["IntelligenceCapabilityController.kt"]
    end

    subgraph IntelligenceAndCall ["4. Orchestration, Storage & Communication"]
        UT["UnifiedThreatEngine.kt"]
        IH["IncidentHistoryStore.kt (SharedPrefs)"]
        GD["GuardianDatabase (Room: CallHistory, ContactProfile)"]
        GPC["GuardianPipelineCoordinator -> AudioFrameBridge -> DualSttController -> LiveRiskEngine"]
        AG["AgoraEngine.kt / VoiceCallManager.kt"]
        TA["TrustedContactAlertSender.kt"]
    end

    subgraph ExternalServices ["5. External & Backend Boundaries"]
        BE["Node.js Relay (server/server.js)<br/>/agora/token, /rte, /risk/evaluate, /alerts/trusted-contact (stub)"]
        AGORA["Agora RTC 4.4.1 / RTM 2.2.1"]
        BH["Bhashini Dhruva ASR REST/WS"]
        FB["Firebase FCM / Auth / Firestore + Ably"]
    end

    LC --> SB
    QR --> LC
    AS -->|"Message tool calls"| SB
    AS -.->|"URL/UPI tools use local duplicate checks!" .-> AS
    AS --> LLM
    VC --> WHP --> UT
    MA --> NA
    MA --> AP
    CR -->|"Mic uses AndroidSpeechTranscriber!"| SA
    VP --> AG --> GPC --> UT
    UT --> SB
    UT --> LLM
    MM --> MGR --> LLM
    IC --> MGR
    UT --> IH
    CR --> GD
    TA --> BE
    GPC --> BH
    AG --> AGORA
    BE --> FB
```

---

## 2. Core Data Flows (Observed in Source)

### A. Security Inspection Data Flow
- **URL / Share (`LinkCheckActivity`):** Intent (`VIEW` or `SEND` `EXTRA_TEXT`) -> `extractUrlFromIntent()` -> `LinkCheckActivity.evaluateLinkSafety()` + `SafetyBarrier.analyzeUrl()` / `PaymentFields` -> `LinkSafetyBarrierScreen` warning gate (`OFFER_OPEN`, `ASK_CONFIRMATION`, `RECOMMEND_BLOCK`, `DO_NOT_OPEN`) -> explicit user tap required before launching `SafeBrowsingActivity` or external browser.
- **Message (`MessageScanScreen` / `NotificationScannerService`):** Opt-in notification text (never reads WhatsApp DBs) or pasted text -> `SafetyBarrier.analyzeMessage()` -> Unicode NFKC normalization -> quoted-warning stripping -> sentence-clause splitting -> `PrizeIntent` + `FraudIntent` + `CredentialIntent` + `ContextualScamRules` -> `UnifiedThreatEngine.withBarrier()` score floor enforcement (`HIGH >= 85`, `REVIEW >= 40`).
- **Network (`NetworkShieldScreen`):** User imports CSV NetFlow -> `NetworkFlowImporter` parses `NetworkFlowRecord` -> `NetworkAnomalyClassifier` checks outbound admin ports (`22, 23, 3389, 445, 135, 5555`), SYN bursts (`>100 pps`), port scans, and periodic beaconing (`beaconMaxJitterRatio = 0.15f`) -> local display. (No live packet/VPN capture exists yet.)

### B. AI Runtime & Model Lifecycle (`com.susagi.edgeai` & `com.susagi.stt.whisper`)
- **Runtime:** `org.pytorch:executorch-android:1.5.1` (`arm64-v8a` XNNPACK CPU/NEON).
- **Llama (`ModelManager` + `ExecuTorchLlamaEngine`):**
  - Manifest profiles: `Llama 3.2 1B SpinQuant INT4` (`~1.08 GB` `.pte` + `9.45 MB` `tokenizer.json`), `Llama 3.2 1B FP16` (`~2.47 GB` + `2.08 MB` `tokenizer.model`).
  - Candidate directories scanned: `filesDir/models`, `/sdcard/Download{,/llama,/susagi}`, SAF user imports.
  - States: `NOT_PROVISIONED`, `PROVISIONING`, `READY`, `MODEL_INVALID`, `MODEL_INCOMPATIBLE`, `TOKENIZER_MISMATCH`, `UNVERIFIED`, `ERROR`.
  - Pre-flight validates FlatBuffer `ET12` magic bytes, file size tolerances (`±50 MB`), and SHA-256 before `LlmModule.load()`. When unready/failing, `analyzeThreat` falls back to `executeLocalHeuristicIntelligence`; `generateConversationResponse` returns `SuSagi Core Mode` or error notice.
- **Whisper (`WhisperModelManager` + `WhisperSttEngine` + `WhisperAudioProcessor`):**
  - Manifest profiles: `Whisper Tiny INT8` (`~116.58 MB` + `78 KB` preprocessor + `2.37 MB` tokenizer) and `Whisper Small INT8` (`~395.05 MB`).
  - `WhisperAudioProcessor` accumulates 16 kHz mono PCM16 (`32,000` B/s), applies RMS VAD (`vadThresholdRms = 120.0`, `minTurnBytes = 25,600` [0.8s], `maxSegmentBytes = 160,000` [5.0s], `5`-frame hangover), writes 44-byte RIFF WAV -> `AsrModule.transcribe(...)` -> `WhisperDecoder.decode(...)`.

### C. Communication & Call Analysis Architecture (Split Legacy vs Pipeline Stack)
There are **two competing call stacks** in V2:
1. **Legacy Speakerphone / Agora Stack (`CallRiskActivity`):**
   - Speakerphone mode uses `AndroidSpeechTranscriber` (`android.speech.SpeechRecognizer`), NOT Whisper!
   - Risk analysis calls `SemanticAnalyzer.analyzeChunk()` -> `BACKEND_URL/risk/evaluate` -> fallback `KeywordScorer.score()`, bypassing `SafetyBarrier` & `UnifiedThreatEngine`!
2. **Newer Pipeline VoIP Stack (`VoipCallActivity` -> `VoipCallViewModel` -> `VoiceCallManager` -> `GuardianPipelineCoordinator`):**
   - Uses `AgoraEngineManager` singleton (`RtcEngine.create`) -> `AudioFrameBridge` (`IAudioFrameObserver`) extracts owned PCM -> `AudioFramePipeline` -> `DualSttController` (defaults to `BHASHINI_ONLINE` in `GuardianPipelineCoordinator` constructor, switchable to `WHISPER_OFFLINE` / `AUTO_HYBRID`) -> `TranscriptMerger` -> `LiveRiskEngine` (checks `UnifiedThreatEngine.llamaEngine`, else `GeminiRoleClient` -> `BACKEND_URL/risk/evaluate`).

### D. Persistence & External Boundaries
- **Persistence:** `IncidentHistoryStore` (`SharedPreferences` JSON array, max 100 entries) + `GuardianDatabase` (`Room 2.6.1`: `CallHistoryEntity`, `ContactProfile`, `NumberReputation`) + `TrustedContactManager` (`SharedPreferences`: `guardian_trusted_contact`).
- **External Services (`server/server.js`):** Node.js/Express relay providing `/agora/token`, `/rte/:channel/:uid`, `/stt/start|stop`, `/risk/evaluate` (Gemini proxy), `/alerts/family` (Firebase/Ably), and `/alerts/trusted-contact` (`server/routes/trusted_alerts.js` — currently `console-stub`!).

---

## 3. Identified Architectural Weaknesses & V3 Target Direction

| Weakness Observed in V2 Source | V3 Proposed Target |
| :--- | :--- |
| **Duplicate Calling Stacks:** `CallRiskActivity` (`AgoraEngine` + `AndroidSpeechTranscriber`) coexists alongside `VoipCallActivity` (`VoiceCallManager` + `GuardianPipelineCoordinator`) | Consolidate into one canonical call pipeline backed by `GuardianPipelineCoordinator` |
| **Bypassed Threat Core:** `SemanticAnalyzer` (`KeywordScorer`) and `SuSagiAssistantScreen` (`executeInspectUrlTool`/`executeInspectUpiTool`) duplicate weak local regex checks instead of using `SafetyBarrier` + `UnifiedThreatEngine` | Enforce **Facade / Strategy** pattern: ALL channels (`Link`, `Message`, `UPI`, `Assistant`, `Voice`, `Call`) route through `UnifiedThreatEngine` + `SafetyBarrier` |
| **Stubbed Alert Delivery:** `TrustedContactAlertSender` posts to backend `/alerts/trusted-contact` (`console-stub`) without real SMS or confirmation | Implement verified explicit-consent dispatch + honest delivery state reporting |
| **Disconnected Correlation:** `IncidentCorrelationEngine` exists with unit tests only (`app/src/main/java/com/susagi/correlation/`), unwired from UI shields | Wire `IncidentCorrelationEngine` into `UnifiedThreatEngine` + `IncidentHistoryStore` in Phase 2 |
| **Manual Singletons & Tight UI Coupling:** `Screens.kt` (3,545 lines) & `SuSagiAssistantScreen.kt` (1,743 lines) embed network/regex/business logic | Split UI cleanly using MVVM ViewModels, Repository/Adapter interfaces, and focused feature packages |
