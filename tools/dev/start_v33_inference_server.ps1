# One-command startup, ADB forwarding, health check, & optional remote TLS tunnel for V3.3 (Directive 013 P0)
# Never prints full secret tokens or private keys.
param(
    [int]$Port = 8443,
    [ValidateSet("auto", "nf4", "fp16", "cpu")]
    [string]$QuantMode = "nf4",
    [switch]$AdbReverse,
    [ValidateSet("none", "cloudflared")]
    [string]$Tunnel = "none",
    [switch]$AutoRestart,
    [switch]$HealthCheck
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$Py = "C:\Users\harsh\.venv_susagi_v3\Scripts\python.exe"
if (-not (Test-Path $Py)) {
    $Py = "python"
}

$CmdArgs = @(
    "ai/inference/serve_v33_research.py",
    "--port", "$Port",
    "--quant-mode", "$QuantMode",
    "--tunnel", "$Tunnel"
)
if ($AdbReverse) { $CmdArgs += "--adb-reverse" }
if ($AutoRestart) { $CmdArgs += "--auto-restart" }
if ($HealthCheck) { $CmdArgs += "--health-check" }

Push-Location $RepoRoot
try {
    & $Py @CmdArgs
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
