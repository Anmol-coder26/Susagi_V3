#!/usr/bin/env pwsh
<#
.SYNOPSIS
  Safe shutdown for SuSagi Guardian V3 + TrustLedger + Local Qwen Demo Launcher.
  Preserves server/.env.demo.local and server/.data/trustledger_demo_store.json so
  previous authenticated checkpoints and records remain intact for the next restart.
#>
param(
    [switch]$StopEmulator
)
$ErrorActionPreference = "Continue"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DataDir = Join-Path $RepoRoot "server\.data"
$PidFile = Join-Path $DataDir "demo_pids.json"

$AdbExe = (Get-Command adb -ErrorAction SilentlyContinue).Source
if (-not $AdbExe) {
    $cand = Join-Path $env:LOCALAPPDATA "Android\Sdk\platform-tools\adb.exe"
    if (Test-Path $cand) { $AdbExe = $cand }
}

if (Test-Path $PidFile) {
    $p = Get-Content $PidFile -Raw | ConvertFrom-Json
    foreach ($label in @("aiPid", "whisperPid", "backendPid")) {
        $procId = $p.$label
        if ($procId) {
            $proc = Get-Process -Id $procId -ErrorAction SilentlyContinue
            if ($proc) {
                Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
                Write-Host "[Stop] Stopped $label (PID $procId)."
            }
        }
    }
    Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
} else {
    Write-Host "[Stop] No demo_pids.json found."
}

if ($AdbExe) {
    & $AdbExe reverse --remove-all 2>$null | Out-Null
    if ($StopEmulator) {
        & $AdbExe emu kill 2>$null | Out-Null
        Write-Host "[Stop] Requested emulator shutdown."
    }
}

Write-Host "[Stop] Complete. Persistent secrets (server/.env.demo.local) and ledger store (server/.data/) were preserved."
