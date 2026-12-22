#!/usr/bin/env pwsh
<#
.SYNOPSIS
  One-command launcher for SuSagi Guardian V3 + TrustLedger + Local Qwen Research AI (Nexathon 2026 PS-27).
  PowerShell 5.1+ compatible. Loads persistent protected secrets from server/.env.demo.local (never printing
  signing secrets), starts Node backend + optional local Qwen HTTPS/NF4 server, boots or reuses Android
  emulator, sets up adb reverse, installs APK if needed, stages runtime AI connection JSON (zero baked APK
  secrets), launches SuSagi, and verifies live health.
#>
param(
    [int]$BackendPort = 3001,
    [int]$AiPort = 8443,
    [int]$WhisperPort = 8765,
    [ValidateSet("v33", "v34r2", "base", "none")]
    [string]$AiModel = "v33",
    [ValidateSet("nf4", "fp16", "fp16_merged")]
    [string]$AiQuantMode = "fp16_merged",
    [switch]$OpenCompanion,
    [string]$AvdName = "Pixel_7",
    [string]$ApkPath = "",
    [string]$ArtifactsRoot = "C:\Users\harsh\.gemini\antigravity\scratch\Susagi_V3\artifacts",
    [string]$PythonExe = "C:\Users\harsh\.venv_susagi_v3\Scripts\python.exe",
    [string]$WhisperPythonExe = "C:\Users\harsh\.venv_susagi_whisper\Scripts\python.exe",
    [switch]$SkipWhisper,
    [switch]$NoWindow,
    [switch]$SkipEmulator,
    [switch]$ForceInstall,
    [switch]$RotateSecrets
)
$ErrorActionPreference = "Stop"
$LaunchStopwatch = [System.Diagnostics.Stopwatch]::StartNew()

$RepoRoot = Split-Path -Parent $PSScriptRoot
$ServerDir = Join-Path $RepoRoot "server"
$DataDir = Join-Path $ServerDir ".data"
$ConfigFile = Join-Path $ServerDir ".env.demo.local"
$StorePath = Join-Path $DataDir "trustledger_demo_store.json"
$PidFile = Join-Path $DataDir "demo_pids.json"
$AiRtDir = Join-Path $DataDir "local_ai_runtime"
if (-not (Test-Path $DataDir)) { New-Item -ItemType Directory -Path $DataDir -Force | Out-Null }
if (-not (Test-Path $AiRtDir)) { New-Item -ItemType Directory -Path $AiRtDir -Force | Out-Null }

# 1. Dependency checks
if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    Write-Error "Missing dependency: Node.js >= 20 not found in PATH."
    exit 1
}
$NodeVer = (node -v).Trim()
Write-Host "[Demo 1/8] Node.js detected: $NodeVer"
try {
    $osMem = Get-CimInstance Win32_OperatingSystem
    $freeGb = [math]::Round($osMem.FreePhysicalMemory / 1MB, 2)
    $totGb = [math]::Round($osMem.TotalVisibleMemorySize / 1MB, 2)
    Write-Host "[Demo 1/8] Host RAM: $freeGb GB free / $totGb GB total (AI quant=$AiQuantMode; pass -AiQuantMode nf4 if VRAM tight)"
} catch { }

$AdbExe = (Get-Command adb -ErrorAction SilentlyContinue).Source
if (-not $AdbExe) {
    $cand = Join-Path $env:LOCALAPPDATA "Android\Sdk\platform-tools\adb.exe"
    if (Test-Path $cand) { $AdbExe = $cand }
}
$EmuExe = (Get-Command emulator -ErrorAction SilentlyContinue).Source
if (-not $EmuExe) {
    $cand = Join-Path $env:LOCALAPPDATA "Android\Sdk\emulator\emulator.exe"
    if (Test-Path $cand) { $EmuExe = $cand }
}
if (-not $SkipEmulator -and -not $AdbExe) {
    Write-Error "Missing dependency: Android adb.exe not found in PATH or %LOCALAPPDATA%\Android\Sdk\platform-tools."
    exit 1
}

if (-not (Test-Path (Join-Path $ServerDir "node_modules"))) {
    Write-Host "[Demo] Installing backend node_modules (npm ci --prefer-offline)..."
    npm --prefix $ServerDir ci --prefer-offline
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

# 2. Protected persistent local configuration (generated once, reused across restarts)
function New-RandomHex([int]$Bytes = 32) {
    $buf = New-Object byte[] $Bytes
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buf)
    return ([System.BitConverter]::ToString($buf) -replace "-", "").ToLowerInvariant()
}
function Read-DotEnv([string]$Path) {
    $map = [ordered]@{}
    if (-not (Test-Path $Path)) { return $map }
    foreach ($line in (Get-Content $Path -Encoding UTF8)) {
        $t = $line.Trim()
        if (-not $t -or $t.StartsWith("#")) { continue }
        $idx = $t.IndexOf("=")
        if ($idx -lt 1) { continue }
        $map[$t.Substring(0, $idx).Trim()] = $t.Substring($idx + 1).Trim()
    }
    return $map
}
function Write-ProtectedDotEnv([string]$Path, $Map) {
    $lines = @("# Protected local SuSagi demo configuration (GITIGNORED - DO NOT COMMIT OR SHARE)")
    foreach ($k in $Map.Keys) { $lines += "$k=$($Map[$k])" }
    $tmp = "$Path.tmp"
    [System.IO.File]::WriteAllLines($tmp, $lines, [System.Text.UTF8Encoding]::new($false))
    Move-Item -Path $tmp -Destination $Path -Force
    try {
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        & icacls $Path /inheritance:r /grant:r "${me}:(R,W)" | Out-Null
    } catch { }
}

if (Test-Path $ConfigFile) {
    try {
        $null = Get-Content $ConfigFile -Encoding UTF8 -ErrorAction Stop
    } catch {
        Write-Error "Existing protected config $ConfigFile cannot be read ($($_.Exception.Message)). Refusing to silently overwrite checkpoint secrets."
        exit 1
    }
}
$cfg = Read-DotEnv $ConfigFile
if ((Test-Path $ConfigFile) -and (-not $cfg.Contains("TRUSTLEDGER_CHECKPOINT_SECRET") -or -not $cfg["TRUSTLEDGER_CHECKPOINT_SECRET"])) {
    Write-Error "Existing $ConfigFile is missing TRUSTLEDGER_CHECKPOINT_SECRET. Refusing to silently rotate checkpoint key; inspect or pass -RotateSecrets explicitly."
    exit 1
}
$changed = $false
foreach ($entry in @(
    @{ k = "SESSION_TOKEN_SECRET"; n = 32; p = "" },
    @{ k = "TRUSTLEDGER_CHECKPOINT_SECRET"; n = 32; p = "" },
    @{ k = "CALLING_APP_KEY"; n = 12; p = "susagi-local-demo-" },
    @{ k = "SUSAGI_LOCAL_REF_TOKEN"; n = 24; p = "" },
    @{ k = "SUSAGI_LOCAL_STT_TOKEN"; n = 24; p = "" }
)) {
    if (-not $cfg.Contains($entry.k) -or -not $cfg[$entry.k]) {
        $cfg[$entry.k] = $entry.p + (New-RandomHex $entry.n)
        $changed = $true
    }
}
if (-not $cfg.Contains("TRUSTLEDGER_PREVIOUS_CHECKPOINT_SECRETS")) {
    $cfg["TRUSTLEDGER_PREVIOUS_CHECKPOINT_SECRETS"] = ""
    $changed = $true
}
if ($RotateSecrets) {
    $old = $cfg["TRUSTLEDGER_CHECKPOINT_SECRET"]
    $prev = @()
    if ($cfg["TRUSTLEDGER_PREVIOUS_CHECKPOINT_SECRETS"]) { $prev = $cfg["TRUSTLEDGER_PREVIOUS_CHECKPOINT_SECRETS"].Split(",") | Where-Object { $_ } }
    if ($old -and ($prev -notcontains $old)) { $prev = @($old) + $prev }
    $cfg["TRUSTLEDGER_PREVIOUS_CHECKPOINT_SECRETS"] = ($prev -join ",")
    $cfg["TRUSTLEDGER_CHECKPOINT_SECRET"] = New-RandomHex 32
    $cfg["SESSION_TOKEN_SECRET"] = New-RandomHex 32
    $changed = $true
    Write-Host "[Demo 2/8] Explicit checkpoint/session key rotation performed (previous key retained)."
}
if ($changed) { Write-ProtectedDotEnv -Path $ConfigFile -Map $cfg }
Write-Host "[Demo 2/8] Protected local config ready: $ConfigFile (secrets suppressed)"

$pids = [ordered]@{ backendPid = $null; aiPid = $null; backendPort = $BackendPort; aiPort = $AiPort; startedAt = (Get-Date -Format o) }
if (Test-Path $PidFile) {
    try {
        $oldP = Get-Content $PidFile -Raw | ConvertFrom-Json
        if ($oldP.backendPid) { $pids.backendPid = $oldP.backendPid }
        if ($oldP.aiPid) { $pids.aiPid = $oldP.aiPid }
    } catch { }
}

# 3. Start or reuse Node backend
$backendHealthy = $false
try {
    $h = Invoke-RestMethod -Uri "http://127.0.0.1:$BackendPort/health" -TimeoutSec 2
    if ($h.status -eq "ok") { $backendHealthy = $true }
} catch { }

if (-not $backendHealthy) {
    $env:PORT = "$BackendPort"
    $env:SESSION_TOKEN_SECRET = $cfg["SESSION_TOKEN_SECRET"]
    $env:TRUSTLEDGER_CHECKPOINT_SECRET = $cfg["TRUSTLEDGER_CHECKPOINT_SECRET"]
    $env:TRUSTLEDGER_PREVIOUS_CHECKPOINT_SECRETS = $cfg["TRUSTLEDGER_PREVIOUS_CHECKPOINT_SECRETS"]
    $env:CALLING_APP_KEY = $cfg["CALLING_APP_KEY"]
    $env:TRUSTLEDGER_STORE_PATH = $StorePath
    if (-not $env:ALLOW_DEV_AUDIO_RELAY) { $env:ALLOW_DEV_AUDIO_RELAY = "true" }
    $bLog = Join-Path $DataDir "backend_demo.log"
    $bErr = Join-Path $DataDir "backend_demo.err.log"
    $bProc = Start-Process -FilePath "node" -ArgumentList "server.js" -WorkingDirectory $ServerDir `
        -RedirectStandardOutput $bLog -RedirectStandardError $bErr -WindowStyle Hidden -PassThru
    $pids.backendPid = $bProc.Id
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 500
        if ($bProc.HasExited) {
            Write-Error "Backend exited early (code $($bProc.ExitCode)). See $bErr"
            exit 1
        }
        try {
            $h = Invoke-RestMethod -Uri "http://127.0.0.1:$BackendPort/health" -TimeoutSec 2
            if ($h.status -eq "ok") { $backendHealthy = $true; break }
        } catch { }
    }
}
if (-not $backendHealthy) {
    Write-Error "Backend failed readiness check at http://127.0.0.1:$BackendPort/health"
    exit 1
}
$Spec = Invoke-RestMethod -Uri "http://127.0.0.1:$BackendPort/api/trustledger/spec" -TimeoutSec 5
$Health = Invoke-RestMethod -Uri "http://127.0.0.1:$BackendPort/health" -TimeoutSec 5
Write-Host "[Demo 3/8] Backend READY: http://127.0.0.1:$BackendPort | schema=$($Spec.schemaVersion) keyMode=$($Spec.checkpointKeyMode) keyId=$($Spec.checkpointKeyId) prevKeys=$($Spec.previousKeyCount) | agora=$($Health.agora.mode) devRelay=$($Health.agora.devRelayAvailable)"

# 4. Start genuine local Qwen neural AI TLS server (optional, fail-honest)
$aiReadyInfo = $null
$certPath = Join-Path $AiRtDir "ephemeral_cert.pem"
$readyFile = Join-Path $AiRtDir "ready.json"
$telemetryOut = Join-Path $AiRtDir "telemetry.json"
$aiLog = Join-Path $AiRtDir "ai_server.log"
$aiErr = Join-Path $AiRtDir "ai_server.err.log"

$adapterMap = @{
    "v33" = @{ dir = (Join-Path $ArtifactsRoot "checkpoints\qwen2.5-1.5b-qlora-v33-dir011"); sha = "c9a85ffc2898e0bfb119480220dc8d0dfa1defa64ff14eb45bf8ac1a299168b1"; label = "qwen2.5-1.5b-qlora-v33-dir011" }
    "v34r2" = @{ dir = (Join-Path $ArtifactsRoot "checkpoints\qwen2.5-1.5b-qlora-v34-r2-dir014"); sha = "6dd418b6efe30a9d8e69a4c2d704f3d313d2435d5d4bd28d251dcbf156d71eb5"; label = "qwen2.5-1.5b-qlora-v34-r2-dir014" }
}

if ($AiModel -ne "none") {
    $sel = if ($adapterMap.ContainsKey($AiModel)) { $adapterMap[$AiModel] } else { $null }
    $canRunAi = (Test-Path $PythonExe) -and (($null -eq $sel) -or (Test-Path (Join-Path $sel.dir "adapter_model.safetensors")))
    if (-not $canRunAi) {
        Write-Host "[Demo 4/8] WARN: Local Qwen AI ($AiModel) unavailable (missing python venv or adapter weights). App will run honestly in Deterministic Screening mode."
    } else {
        # Check if an already-running AI server responds
        $existingReady = $false
        if (Test-Path $readyFile) {
            try {
                $rObj = Get-Content $readyFile -Raw | ConvertFrom-Json
                if ($rObj.pid -and (Get-Process -Id $rObj.pid -ErrorAction SilentlyContinue)) {
                    $aiReadyInfo = $rObj
                    $existingReady = $true
                }
            } catch { }
        }
        if (-not $existingReady) {
            Remove-Item $readyFile -Force -ErrorAction SilentlyContinue
            $env:SUSAGI_EPHEMERAL_REF_TOKEN = $cfg["SUSAGI_LOCAL_REF_TOKEN"]
            $srvPy = Join-Path $RepoRoot "ai\inference\reference_inference_server.py"
            $pyArgs = @(
                $srvPy,
                "--model-id", "Qwen/Qwen2.5-1.5B-Instruct",
                "--model-revision", "989aa7980e4cf806f80c7fef2b1adb7bc71aa306",
                "--local-files-only",
                "--quant-mode", $AiQuantMode,
                "--host", "127.0.0.1",
                "--port", "$AiPort",
                "--bearer-token-env", "SUSAGI_EPHEMERAL_REF_TOKEN",
                "--cert-out", $certPath,
                "--telemetry-out", $telemetryOut,
                "--ready-file", $readyFile,
                "--max-new-tokens", "200"
            )
            if ($AiQuantMode -eq "fp16_merged") { $pyArgs += "--merge-adapter" }
            if ($sel) {
                $pyArgs += @("--adapter-dir", $sel.dir, "--expected-adapter-sha256", $sel.sha)
            }
            Write-Host "[Demo 4/8] Starting genuine local Qwen HTTPS/$AiQuantMode server ($AiModel) on 127.0.0.1:$AiPort..."
            $aProc = Start-Process -FilePath $PythonExe -ArgumentList $pyArgs -WorkingDirectory $RepoRoot `
                -RedirectStandardOutput $aiLog -RedirectStandardError $aiErr -WindowStyle Hidden -PassThru
            $pids.aiPid = $aProc.Id
            for ($i = 0; $i -lt 180; $i++) {
                Start-Sleep -Seconds 1
                if (Test-Path $readyFile) {
                    $aiReadyInfo = Get-Content $readyFile -Raw | ConvertFrom-Json
                    break
                }
                if ($aProc.HasExited) {
                    Write-Host "[Demo 4/8] WARN: Local AI server exited early (code $($aProc.ExitCode)). See $aiErr"
                    break
                }
            }
        }
        if ($aiReadyInfo) {
            Write-Host "[Demo 4/8] Local Qwen AI READY (Experimental RESEARCH_REFERENCE): adapter=$($aiReadyInfo.adapter_id) sha256=$($aiReadyInfo.adapter_sha256.Substring(0, [Math]::Min(12, $aiReadyInfo.adapter_sha256.Length)))... quant=$($aiReadyInfo.quant_mode)"
        } else {
            Write-Host "[Demo 4/8] WARN: Local Qwen AI did not report ready within timeout; continuing with Deterministic Screening."
        }
    }
} else {
    Write-Host "[Demo 4/8] Local Qwen AI skipped (-AiModel none)."
}

# 4b. Start isolated CPU INT8 Whisper STT server (faster-whisper-base, 0 bytes VRAM!)
$whisperReadyInfo = $null
$whisperReadyFile = Join-Path $AiRtDir "whisper_ready.json"
$whisperLog = Join-Path $AiRtDir "whisper_stdout.log"
$whisperErr = Join-Path $AiRtDir "whisper_stderr.log"
$whisperTel = Join-Path $AiRtDir "whisper_telemetry.json"
if (-not $SkipWhisper -and (Test-Path $WhisperPythonExe)) {
    $wExists = $false
    if (Test-Path $whisperReadyFile) {
        try {
            $wr = Get-Content $whisperReadyFile -Raw | ConvertFrom-Json
            if ($wr.port -eq $WhisperPort) {
                $wResp = Invoke-RestMethod -Uri "http://127.0.0.1:$WhisperPort/v1/health" -Headers @{ Authorization = "Bearer $($cfg['SUSAGI_LOCAL_STT_TOKEN'])" } -TimeoutSec 2 -ErrorAction Stop
                if ($wResp.status -eq "ok") { $whisperReadyInfo = $wr; $wExists = $true }
            }
        } catch { }
    }
    if (-not $wExists) {
        Remove-Item $whisperReadyFile -Force -ErrorAction SilentlyContinue
        $env:SUSAGI_EPHEMERAL_STT_TOKEN = $cfg["SUSAGI_LOCAL_STT_TOKEN"]
        $wSrv = Join-Path $RepoRoot "ai\inference\whisper_stt_server.py"
        $wArgs = @(
            $wSrv,
            "--model-size", "base",
            "--compute-type", "int8",
            "--cpu-threads", "4",
            "--host", "127.0.0.1",
            "--port", "$WhisperPort",
            "--bearer-token-env", "SUSAGI_EPHEMERAL_STT_TOKEN",
            "--telemetry-out", $whisperTel,
            "--ready-file", $whisperReadyFile
        )
        Write-Host "[Demo 4b/8] Starting CPU INT8 Whisper STT server (base) on 127.0.0.1:$WhisperPort..."
        $wProc = Start-Process -FilePath $WhisperPythonExe -ArgumentList $wArgs -WorkingDirectory $RepoRoot `
            -RedirectStandardOutput $whisperLog -RedirectStandardError $whisperErr -WindowStyle Hidden -PassThru
        $pids | Add-Member -NotePropertyName whisperPid -NotePropertyValue $wProc.Id -Force
        for ($i = 0; $i -lt 90; $i++) {
            Start-Sleep -Seconds 1
            if (Test-Path $whisperReadyFile) {
                $whisperReadyInfo = Get-Content $whisperReadyFile -Raw | ConvertFrom-Json
                break
            }
            if ($wProc.HasExited) {
                Write-Host "[Demo 4b/8] WARN: Whisper STT exited early (code $($wProc.ExitCode)). See $whisperErr"
                break
            }
        }
    }
    if ($whisperReadyInfo) {
        Write-Host "[Demo 4b/8] Whisper STT READY (CPU INT8): model=$($whisperReadyInfo.model_id) port=$WhisperPort"
    }
}

($pids | ConvertTo-Json) | Set-Content -Path $PidFile -Encoding UTF8

if ($SkipEmulator) {
    Write-Host "[Demo] -SkipEmulator set. Backend and optional AI services are live."
    exit 0
}

# 5. Detect or boot Android emulator
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$devLine = (& $AdbExe devices 2>$null | Select-String "emulator-\d+\s+device" | Select-Object -First 1)
if (-not $devLine) {
    if (-not $EmuExe) { $ErrorActionPreference = $prevEap; Write-Error "emulator.exe not found and no emulator running."; exit 1 }
    Write-Host "[Demo 5/8] Booting Android emulator '$AvdName' (4096 MB RAM, GPU host)..."
    $eArgs = @("-avd", $AvdName, "-memory", "4096", "-cores", "4", "-gpu", "host", "-no-boot-anim", "-no-audio")
    if ($NoWindow) { $eArgs += "-no-window" }
    Start-Process -FilePath $EmuExe -ArgumentList $eArgs -WindowStyle Minimized | Out-Null
    for ($i = 0; $i -lt 120; $i++) {
        Start-Sleep -Seconds 2
        $bootOut = (& $AdbExe shell getprop sys.boot_completed 2>$null)
        if ($LASTEXITCODE -eq 0 -and $bootOut -and ("$bootOut".Trim() -eq "1")) { break }
    }
    $devLine = (& $AdbExe devices 2>$null | Select-String "emulator-\d+\s+device" | Select-Object -First 1)
}
$ErrorActionPreference = $prevEap
if (-not $devLine) { Write-Error "No Android emulator device became ready."; exit 1 }
Write-Host "[Demo 5/8] Emulator connected: $($devLine.Line.Trim())"

# 6. Configure authorized local loopback routes
& $AdbExe reverse "tcp:$BackendPort" "tcp:$BackendPort" | Out-Null
if ($aiReadyInfo) {
    & $AdbExe reverse "tcp:$AiPort" "tcp:$AiPort" | Out-Null
}
if ($whisperReadyInfo) {
    & $AdbExe reverse "tcp:$WhisperPort" "tcp:$WhisperPort" | Out-Null
}
$RInfo = ($(if ($aiReadyInfo) { "+ AI tcp:$AiPort " } else { "" }) + $(if ($whisperReadyInfo) { "+ Whisper tcp:$WhisperPort" } else { "" })).Trim()
Write-Host "[Demo 6/8] adb reverse active: backend tcp:$BackendPort $RInfo"

# 7. Install APK if missing or forced
if (-not $ApkPath) {
    $parentRoot = Split-Path -Parent $RepoRoot
    $v6Cand = Join-Path $parentRoot "SUSAGI_NEXATHON_FINAL_V6\01_APK\susagi-v3-dir025-debug.apk"
    $v5Cand = Join-Path $parentRoot "SUSAGI_NEXATHON_FINAL_V5\01_APK\susagi-v3-dir024-debug.apk"
    $bldCand = Join-Path $RepoRoot "app\build\outputs\apk\debug\app-debug.apk"
    $ApkPath = if (Test-Path $v6Cand) { $v6Cand } elseif (Test-Path $v5Cand) { $v5Cand } else { $bldCand }
}
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$installed = (& $AdbExe shell pm path com.susagi.guardian2 2>$null)
$ErrorActionPreference = $prevEap
if ((-not $installed) -or $ForceInstall) {
    if (-not (Test-Path $ApkPath)) { Write-Error "APK not found at $ApkPath"; exit 1 }
    Write-Host "[Demo 7/8] Installing APK: $ApkPath"
    & $AdbExe install -r -d $ApkPath
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    Write-Host "[Demo 7/8] SuSagi APK already installed (use -ForceInstall to overwrite)."
}

# 8. Stage runtime local AI connection config into app-private filesDir (debug APK only, zero secrets baked in APK)
if ($aiReadyInfo -and (Test-Path $certPath)) {
    $pem = [System.IO.File]::ReadAllText($certPath)
    $shaFull = [string]($aiReadyInfo.adapter_sha256)
    $isSpec = [bool]($aiReadyInfo.is_specialized_model)
    $stageObj = [ordered]@{
        endpointUrl = "https://127.0.0.1:$AiPort/v1/chat/completions"
        bearerToken = [string]$cfg["SUSAGI_LOCAL_REF_TOKEN"]
        modelName = "Qwen/Qwen2.5-1.5B-Instruct"
        modelLabel = if ($aiReadyInfo.adapter_id) { [string]$aiReadyInfo.adapter_id } else { "Qwen2.5-1.5B Base" }
        pinnedCertPem = $pem
        adapterSha256 = $shaFull
        isSpecialized = $isSpec
        researchOnly = $true
    }
    $tmpStage = Join-Path $AiRtDir "staged_config.json"
    [System.IO.File]::WriteAllText($tmpStage, ($stageObj | ConvertTo-Json -Depth 4), [System.Text.UTF8Encoding]::new($false))
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $AdbExe push $tmpStage "/data/local/tmp/susagi_ai_cfg.json" 2>$null | Out-Null
    & $AdbExe shell "run-as com.susagi.guardian2 cp /data/local/tmp/susagi_ai_cfg.json files/local_research_ai_config.json && rm -f /data/local/tmp/susagi_ai_cfg.json" 2>$null
    $ErrorActionPreference = $prevEap
    Remove-Item $tmpStage -Force -ErrorAction SilentlyContinue
}
if ($whisperReadyInfo) {
    $wObj = [ordered]@{
        baseUrl = "http://127.0.0.1:$WhisperPort"
        bearerToken = [string]$cfg["SUSAGI_LOCAL_STT_TOKEN"]
        modelId = [string]$whisperReadyInfo.model_id
    }
    $tmpW = Join-Path $AiRtDir "staged_whisper.json"
    [System.IO.File]::WriteAllText($tmpW, ($wObj | ConvertTo-Json -Depth 4), [System.Text.UTF8Encoding]::new($false))
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $AdbExe push $tmpW "/data/local/tmp/susagi_whisper_cfg.json" 2>$null | Out-Null
    & $AdbExe shell "run-as com.susagi.guardian2 cp /data/local/tmp/susagi_whisper_cfg.json files/local_whisper_config.json && rm -f /data/local/tmp/susagi_whisper_cfg.json" 2>$null
    $ErrorActionPreference = $prevEap
    Remove-Item $tmpW -Force -ErrorAction SilentlyContinue
}

# Launch SuSagi and verify process alive (retry up to 20s on cold-booting emulators)
& $AdbExe shell am start -n "com.susagi.guardian2/com.guardian.app.MainActivity" | Out-Null
$appPid = ""
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
for ($try = 1; $try -le 10; $try++) {
    Start-Sleep -Seconds 2
    $rawPid = (& $AdbExe shell pidof com.susagi.guardian2 2>$null)
    $appPid = if ($rawPid) { "$rawPid".Trim() } else { "" }
    if ($appPid) { break }
}
$ErrorActionPreference = $prevEap
if (-not $appPid) {
    Write-Error "SuSagi failed to start (no PID found for com.susagi.guardian2 after 20s)."
    exit 1
}
Write-Host "[Demo 8/8] SuSagi launched and running (PID $appPid)."
if ($OpenCompanion) {
    try {
        Start-Process "http://127.0.0.1:$BackendPort/companion" | Out-Null
        Write-Host "[Demo 8/8] Opened Trusted-Contact Companion: http://127.0.0.1:$BackendPort/companion"
    } catch { }
}
$LaunchStopwatch.Stop()
$totalSec = [math]::Round($LaunchStopwatch.Elapsed.TotalSeconds, 1)
$companionOk = $false
try {
    $cr = Invoke-WebRequest -Uri "http://127.0.0.1:$BackendPort/companion" -UseBasicParsing -TimeoutSec 3
    $companionOk = ($cr.StatusCode -eq 200)
} catch { }
$aiLiveOk = $false
if ($aiReadyInfo -and $aiReadyInfo.pid) {
    $aiLiveOk = ($null -ne (Get-Process -Id $aiReadyInfo.pid -ErrorAction SilentlyContinue))
    if ($aiLiveOk -and (Get-Command curl.exe -ErrorAction SilentlyContinue)) {
        $hc = (& curl.exe -sk --max-time 3 -H "Authorization: Bearer $($cfg['SUSAGI_LOCAL_REF_TOKEN'])" "https://127.0.0.1:$AiPort/v1/health" 2>$null)
        if ($LASTEXITCODE -ne 0 -or -not ($hc -match '"status"\s*:\s*"(ok|ready)"')) { $aiLiveOk = $false }
    }
}
$wLiveOk = ($null -ne $whisperReadyInfo)
$devCallReady = [bool]($Health.agora.devRelayAvailable -eq $true)
Write-Host ""
Write-Host "=== READINESS SUMMARY (DIRECTIVE 025) - startup=${totalSec}s ==="
Write-Host ("  {0,-22} {1}" -f "Backend", $(if ($backendHealthy) { "READY (http://127.0.0.1:$BackendPort)" } else { "UNAVAILABLE" }))
Write-Host ("  {0,-22} {1}" -f "TrustLedger", $(if ($Spec.schemaVersion) { "READY ($($Spec.schemaVersion), keyId=$($Spec.checkpointKeyId), mode=$($Spec.checkpointKeyMode))" } else { "UNAVAILABLE" }))
Write-Host ("  {0,-22} {1}" -f "Whisper", $(if ($wLiveOk) { "READY ($($whisperReadyInfo.model_id) CPU INT8 on :$WhisperPort)" } else { "UNAVAILABLE" }))
Write-Host ("  {0,-22} {1}" -f "Neural AI", $(if ($aiLiveOk) { "READY (Experimental $($aiReadyInfo.adapter_id), quant=$($aiReadyInfo.quant_mode))" } else { "UNAVAILABLE (Deterministic Screening active)" }))
Write-Host ("  {0,-22} {1}" -f "Companion", $(if ($companionOk) { "READY (http://127.0.0.1:$BackendPort/companion, zero admin key)" } else { "UNAVAILABLE" }))
Write-Host ("  {0,-22} {1}" -f "Android Emulator", $(if ($appPid) { "READY ($($devLine.Line.Trim()), app PID $appPid)" } else { "UNAVAILABLE" }))
Write-Host ("  {0,-22} {1}" -f "Development Calling", $(if ($devCallReady) { "AVAILABLE (DEV_ONLY_AUDIO_RELAY_NOT_PRODUCTION_AGORA)" } else { "UNAVAILABLE" }))
Write-Host "  Selected APK:          $ApkPath"
Write-Host "  TrustLedger Store:     $StorePath"
Write-Host "  Backend Calling Key:   stored in $ConfigFile (never logged)"
Write-Host "  Safe Shutdown:         powershell -ExecutionPolicy Bypass -File .\scripts\STOP_SUSAGI_DEMO.ps1"
