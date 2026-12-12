# One-command local calling backend startup & auth/RTC token chain verification (Step 4).
# Never echoes secret values to stdout.
param(
    [int]$Port = 3001,
    [string]$Channel = "gx_999888",
    [switch]$VerifyOnly
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$ServerDir = Join-Path $RepoRoot "server"
$EnvFile = Join-Path $ServerDir ".env"
$LocalProps = Join-Path $RepoRoot "local.properties"

Write-Host "=== SuSagi Calling Backend Dev Startup ==="
Write-Host "RepoRoot: $RepoRoot"

# 1. Presence check without printing secret values
$hasEnv = Test-Path $EnvFile
Write-Host ("server/.env present: {0}" -f $hasEnv)
$envMap = @{}
if ($hasEnv) {
    Get-Content $EnvFile | ForEach-Object {
        if ($_ -match '^\s*([A-Za-z0-9_]+)\s*=(.*)$') {
            $envMap[$matches[1]] = $matches[2].Trim()
        }
    }
}
if (Test-Path $LocalProps) {
    Get-Content $LocalProps | ForEach-Object {
        if ($_ -match '^\s*([A-Za-z0-9_]+)\s*=(.*)$' -and -not $envMap.ContainsKey($matches[1])) {
            $envMap[$matches[1]] = $matches[2].Trim()
        }
    }
}

$appIdSet = -not [string]::IsNullOrWhiteSpace($envMap["APP_ID"]) -or -not [string]::IsNullOrWhiteSpace($envMap["AGORA_APP_ID"]) -or -not [string]::IsNullOrWhiteSpace($env:APP_ID) -or -not [string]::IsNullOrWhiteSpace($env:AGORA_APP_ID)
$certSet = -not [string]::IsNullOrWhiteSpace($envMap["APP_CERTIFICATE"]) -or -not [string]::IsNullOrWhiteSpace($envMap["AGORA_APP_CERTIFICATE"]) -or -not [string]::IsNullOrWhiteSpace($env:APP_CERTIFICATE)
$secretSet = -not [string]::IsNullOrWhiteSpace($envMap["SESSION_TOKEN_SECRET"]) -or -not [string]::IsNullOrWhiteSpace($env:SESSION_TOKEN_SECRET)
$appKey = if (-not [string]::IsNullOrWhiteSpace($env:CALLING_APP_KEY)) { $env:CALLING_APP_KEY } elseif ($envMap.ContainsKey("CALLING_APP_KEY")) { $envMap["CALLING_APP_KEY"] } else { "" }
$keySet = -not [string]::IsNullOrWhiteSpace($appKey)

Write-Host ("Config presence -> APP_ID={0}, APP_CERTIFICATE={1}, SESSION_TOKEN_SECRET={2}, CALLING_APP_KEY={3}" -f $appIdSet, $certSet, $secretSet, $keySet)

if (-not (Test-Path (Join-Path $ServerDir "node_modules"))) {
    Write-Host "Installing server Node dependencies..."
    Push-Location $ServerDir
    npm install --no-audit --no-fund
    Pop-Location
}

$healthUrl = "http://127.0.0.1:$Port/health"
$alreadyUp = $false
try {
    $null = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 2
    $alreadyUp = $true
} catch {}

if (-not $alreadyUp -and -not $VerifyOnly) {
    Write-Host "Starting local calling backend on port $Port..."
    Start-Process -FilePath "node" -ArgumentList "server.js" -WorkingDirectory $ServerDir -WindowStyle Hidden | Out-Null
    for ($i = 0; $i -lt 15; $i++) {
        Start-Sleep -Milliseconds 400
        try {
            $null = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 2
            $alreadyUp = $true
            break
        } catch {}
    }
}

if (-not $alreadyUp) {
    Write-Error "Backend is not reachable at $healthUrl"
    exit 1
}

$health = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 5
Write-Host ("/health -> status={0}, appIdConfigured={1}, certificateConfigured={2}, mode={3}, signedSessionConfigured={4}" -f `
    $health.status, $health.agora.appIdConfigured, $health.agora.certificateConfigured, $health.agora.mode, $health.auth.signedSessionConfigured)

if (-not $keySet -or -not $health.auth.signedSessionConfigured) {
    Write-Warning "BLOCKED ON CALLING CREDENTIALS: Configure SESSION_TOKEN_SECRET and CALLING_APP_KEY in server/.env to test /auth/session."
    exit 0
}

# Verify two-client /auth/session -> /agora/token -> /agora/token/renew without echoing tokens
foreach ($pidName in @("dev_host_a", "dev_guest_b")) {
    $sess = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$Port/auth/session" `
        -Headers @{ "x-calling-app-key" = $appKey } `
        -ContentType "application/json" `
        -Body (@{ participantId = $pidName; deviceId = $pidName } | ConvertTo-Json)
    Write-Host ("/auth/session [{0}] -> uid={1}, tokenPrefix={2}" -f $pidName, $sess.rtcUid, ($sess.sessionToken.Substring(0, [Math]::Min(7, $sess.sessionToken.Length))))

    try {
        $tokResp = Invoke-RestMethod -Method Get -Uri ("http://127.0.0.1:{0}/agora/token?channelName={1}&uid={2}" -f $Port, $Channel, $sess.rtcUid) `
            -Headers @{ "Authorization" = "Bearer $($sess.sessionToken)"; "x-participant-uid" = $pidName }
        Write-Host ("/agora/token [{0}] -> uid={1}, tokenRequired={2}, tokenLen={3}" -f $pidName, $tokResp.uid, $tokResp.tokenRequired, ($tokResp.token.Length))

        $renewResp = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$Port/agora/token/renew" `
            -Headers @{ "Authorization" = "Bearer $($sess.sessionToken)"; "x-participant-uid" = $pidName } `
            -ContentType "application/json" `
            -Body (@{ channelName = $Channel; uid = $sess.rtcUid } | ConvertTo-Json)
        Write-Host ("/agora/token/renew [{0}] -> uid={1}, renewedLen={2}" -f $pidName, $renewResp.uid, ($renewResp.token.Length))
    } catch {
        $statusCode = [int]$_.Exception.Response.StatusCode
        Write-Warning ("/agora/token [{0}] returned HTTP {1}: Check APP_ID / APP_CERTIFICATE in server/.env" -f $pidName, $statusCode)
    }
}
