#!/usr/bin/env pwsh
<#
.SYNOPSIS
  One-command local startup for SuSagi Guardian V3 + TrustLedger Backend (Nexathon 2026 PS-27).
  Validates Node, installs dependencies if missing, generates ephemeral process-only dev secrets
  when absent (never writing secrets to git), starts server/server.js, and verifies /health and
  /api/trustledger/spec.
#>
param(
    [int]$Port = 3001,
    [string]$StorePath = ""
)
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$ServerDir = Join-Path $RepoRoot "server"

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

if (-not $env:SESSION_TOKEN_SECRET) { $env:SESSION_TOKEN_SECRET = New-RandomHex 32 }
if (-not $env:TRUSTLEDGER_CHECKPOINT_SECRET) { $env:TRUSTLEDGER_CHECKPOINT_SECRET = New-RandomHex 32 }
if (-not $env:CALLING_APP_KEY) { $env:CALLING_APP_KEY = "susagi-local-demo-" + (New-RandomHex 8) }
$env:PORT = "$Port"
if ($StorePath) { $env:TRUSTLEDGER_STORE_PATH = $StorePath }

$HasAgora = [bool]($env:APP_ID -and $env:APP_CERTIFICATE)
$HasSms = [bool]($env:TRUSTED_SMS_PROVIDER -or $env:TWILIO_ACCOUNT_SID)
$RelayMode = if ($env:ALLOW_DEV_AUDIO_RELAY) { $env:ALLOW_DEV_AUDIO_RELAY } else { "auto-when-no-agora" }

Write-Host "[SuSagi Backend] Starting on http://127.0.0.1:$Port (Emulator URL: http://10.0.2.2:$Port)"
Write-Host "[SuSagi Backend] CALLING_APP_KEY (paste into app Backend Config if auth needed): $env:CALLING_APP_KEY"
Write-Host "[SuSagi Backend] External Integrations: Agora=$($HasAgora) | CarrierSMS=$($HasSms) | DevAudioRelay=$($RelayMode)"

$Proc = Start-Process -FilePath "node" -ArgumentList "server.js" -WorkingDirectory $ServerDir -NoNewWindow -PassThru
Start-Sleep -Seconds 2

try {
    $Health = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/health" -TimeoutSec 5
    $Spec = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/api/trustledger/spec" -TimeoutSec 5
    Write-Host "[SuSagi Backend] READY: /health ok | TrustLedger schema=$($Spec.schemaVersion) keyMode=$($Spec.checkpointKeyMode)"
    Write-Host "[SuSagi Backend] Tip for USB device / emulator: adb reverse tcp:$Port tcp:$Port"
    Write-Host "[SuSagi Backend] Press Ctrl+C to stop (PID $($Proc.Id))."
    Wait-Process -Id $Proc.Id
} finally {
    if (-not $Proc.HasExited) {
        Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue
    }
}
