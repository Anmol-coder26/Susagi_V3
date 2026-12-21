#!/usr/bin/env pwsh
<#
.SYNOPSIS
  Persistent local startup for SuSagi Guardian V3 + TrustLedger Backend (Nexathon 2026 PS-27).
  Generates local demo secrets ONCE into protected gitignored server/.env.demo.local,
  reuses them across restarts so previously authenticated checkpoints remain valid,
  supports explicit key rotation (-RotateSecrets), and never prints signing secrets.
#>
param(
    [int]$Port = 3001,
    [string]$StorePath = "",
    [string]$ConfigFile = "",
    [switch]$RotateSecrets,
    [switch]$ShowCallingKey
)
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$ServerDir = Join-Path $RepoRoot "server"
if (-not $ConfigFile) { $ConfigFile = Join-Path $ServerDir ".env.demo.local" }
if (-not $StorePath) { $StorePath = Join-Path $ServerDir ".data\trustledger_demo_store.json" }

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    Write-Error "Node.js >= 20 is required but 'node' was not found in PATH."
    exit 1
}
$NodeVer = (node -v).Trim()
Write-Host "[SuSagi Backend] Node version: $NodeVer"

if (-not (Test-Path (Join-Path $ServerDir "node_modules"))) {
    Write-Host "[SuSagi Backend] Installing server dependencies (npm ci --prefer-offline)..."
    npm --prefix $ServerDir ci --prefer-offline
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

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
        $k = $t.Substring(0, $idx).Trim()
        $v = $t.Substring($idx + 1).Trim()
        $map[$k] = $v
    }
    return $map
}

function Write-ProtectedDotEnv([string]$Path, $Map) {
    $dir = Split-Path -Parent $Path
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $lines = @(
        "# Protected local SuSagi demo configuration (GITIGNORED - DO NOT COMMIT OR SHARE)"
    )
    foreach ($k in $Map.Keys) {
        $lines += "$k=$($Map[$k])"
    }
    $tmp = "$Path.tmp"
    [System.IO.File]::WriteAllLines($tmp, $lines, [System.Text.UTF8Encoding]::new($false))
    Move-Item -Path $tmp -Destination $Path -Force
    try {
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        & icacls $Path /inheritance:r /grant:r "${me}:(R,W)" | Out-Null
    } catch {
        # Best-effort Windows ACL tightening
    }
}

$cfg = Read-DotEnv $ConfigFile
$changed = $false
if (-not $cfg.Contains("SESSION_TOKEN_SECRET") -or -not $cfg["SESSION_TOKEN_SECRET"]) {
    $cfg["SESSION_TOKEN_SECRET"] = New-RandomHex 32
    $changed = $true
}
if (-not $cfg.Contains("TRUSTLEDGER_CHECKPOINT_SECRET") -or -not $cfg["TRUSTLEDGER_CHECKPOINT_SECRET"]) {
    $cfg["TRUSTLEDGER_CHECKPOINT_SECRET"] = New-RandomHex 32
    $changed = $true
}
if (-not $cfg.Contains("CALLING_APP_KEY") -or -not $cfg["CALLING_APP_KEY"]) {
    $cfg["CALLING_APP_KEY"] = "susagi-local-demo-" + (New-RandomHex 12)
    $changed = $true
}
if (-not $cfg.Contains("SUSAGI_LOCAL_REF_TOKEN") -or -not $cfg["SUSAGI_LOCAL_REF_TOKEN"]) {
    $cfg["SUSAGI_LOCAL_REF_TOKEN"] = New-RandomHex 24
    $changed = $true
}
if (-not $cfg.Contains("TRUSTLEDGER_PREVIOUS_CHECKPOINT_SECRETS")) {
    $cfg["TRUSTLEDGER_PREVIOUS_CHECKPOINT_SECRETS"] = ""
    $changed = $true
}

if ($RotateSecrets) {
    $oldCkpt = $cfg["TRUSTLEDGER_CHECKPOINT_SECRET"]
    $prevList = @()
    if ($cfg["TRUSTLEDGER_PREVIOUS_CHECKPOINT_SECRETS"]) {
        $prevList = $cfg["TRUSTLEDGER_PREVIOUS_CHECKPOINT_SECRETS"].Split(",") | Where-Object { $_ }
    }
    if ($oldCkpt -and ($prevList -notcontains $oldCkpt)) {
        $prevList = @($oldCkpt) + $prevList
    }
    $cfg["TRUSTLEDGER_PREVIOUS_CHECKPOINT_SECRETS"] = ($prevList -join ",")
    $cfg["TRUSTLEDGER_CHECKPOINT_SECRET"] = New-RandomHex 32
    $cfg["SESSION_TOKEN_SECRET"] = New-RandomHex 32
    $changed = $true
    Write-Host "[SuSagi Backend] Explicit key rotation performed; prior checkpoint secret retained for historical verification."
}

if ($changed) {
    Write-ProtectedDotEnv -Path $ConfigFile -Map $cfg
    Write-Host "[SuSagi Backend] Protected local demo config updated: $ConfigFile"
} else {
    Write-Host "[SuSagi Backend] Reusing persistent local demo config: $ConfigFile"
}

foreach ($k in $cfg.Keys) {
    if (-not [Environment]::GetEnvironmentVariable($k, "Process")) {
        [Environment]::SetEnvironmentVariable($k, $cfg[$k], "Process")
    }
}
$env:PORT = "$Port"
$env:TRUSTLEDGER_STORE_PATH = $StorePath
if (-not $env:ALLOW_DEV_AUDIO_RELAY) { $env:ALLOW_DEV_AUDIO_RELAY = "true" }

$StoreDir = Split-Path -Parent $StorePath
if (-not (Test-Path $StoreDir)) { New-Item -ItemType Directory -Path $StoreDir -Force | Out-Null }

$HasAgora = [bool]($env:APP_ID -and $env:APP_CERTIFICATE)
$HasSms = [bool]($env:TRUSTED_SMS_PROVIDER -or $env:TWILIO_ACCOUNT_SID)

Write-Host "[SuSagi Backend] Starting on http://127.0.0.1:$Port (Emulator URL: http://10.0.2.2:$Port)"
Write-Host "[SuSagi Backend] Persistent Ledger Store: $StorePath"
Write-Host "[SuSagi Backend] Signing secrets loaded securely from local config (values suppressed)."
if ($ShowCallingKey) {
    Write-Host "[SuSagi Backend] CALLING_APP_KEY: $env:CALLING_APP_KEY"
} else {
    Write-Host "[SuSagi Backend] CALLING_APP_KEY: [configured in $ConfigFile; pass -ShowCallingKey to display]"
}
Write-Host "[SuSagi Backend] External Integrations: Agora=$($HasAgora) | CarrierSMS=$($HasSms) | DevAudioRelay=$($env:ALLOW_DEV_AUDIO_RELAY)"

$Proc = Start-Process -FilePath "node" -ArgumentList "server.js" -WorkingDirectory $ServerDir -NoNewWindow -PassThru
$Ready = $false
for ($i = 0; $i -lt 20; $i++) {
    Start-Sleep -Milliseconds 500
    if ($Proc.HasExited) {
        Write-Error "[SuSagi Backend] server.js exited unexpectedly with code $($Proc.ExitCode)."
        exit 1
    }
    try {
        $Health = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/health" -TimeoutSec 3
        $Spec = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/api/trustledger/spec" -TimeoutSec 3
        if ($Health.status -eq "ok" -and $Spec.schemaVersion -eq "trustledger-v1") {
            $Ready = $true
            break
        }
    } catch { }
}
if (-not $Ready) {
    if (-not $Proc.HasExited) { Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue }
    Write-Error "[SuSagi Backend] Timed out waiting for /health and /api/trustledger/spec."
    exit 1
}

try {
    Write-Host "[SuSagi Backend] READY: /health ok | TrustLedger schema=$($Spec.schemaVersion) keyMode=$($Spec.checkpointKeyMode) keyId=$($Spec.checkpointKeyId) prevKeys=$($Spec.previousKeyCount)"
    Write-Host "[SuSagi Backend] Tip for USB device / emulator: adb reverse tcp:$Port tcp:$Port"
    Write-Host "[SuSagi Backend] Press Ctrl+C to stop (PID $($Proc.Id))."
    Wait-Process -Id $Proc.Id
} finally {
    if (-not $Proc.HasExited) {
        Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue
    }
}
