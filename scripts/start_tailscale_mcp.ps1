param(
    [int]$Port = 8765,
    [switch]$KeepFunnel
)

$ErrorActionPreference = "Stop"
$ProjectDir = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectDir

function Find-Tailscale {
    $cmd = Get-Command tailscale -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $candidates = @(
        "C:\Program Files\Tailscale\tailscale.exe",
        "C:\Program Files (x86)\Tailscale\tailscale.exe"
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    return $null
}

function Get-OrCreatePassphrase {
    if ($env:MCP_AUTH_PASSPHRASE) {
        return $env:MCP_AUTH_PASSPHRASE.Trim()
    }
    $envFile = Join-Path $ProjectDir ".env.local"
    if (Test-Path $envFile) {
        foreach ($line in (Get-Content $envFile -Encoding UTF8)) {
            if ($line -match '^\s*MCP_AUTH_PASSPHRASE\s*=\s*(.+?)\s*$') {
                return $Matches[1].Trim().Trim('"').Trim("'")
            }
        }
    }
    $pass = (& uv run python -c "from auth import load_or_create_passphrase; print(load_or_create_passphrase())").Trim()
    return $pass
}

$tsExe = Find-Tailscale
if (-not $tsExe) {
    Write-Host "[ERROR] tailscale.exe not found." -ForegroundColor Red
    Write-Host "Run in Administrator PowerShell:" -ForegroundColor Yellow
    Write-Host "  Set-Service iphlpsvc -StartupType Automatic; Start-Service iphlpsvc" -ForegroundColor Cyan
    Write-Host "  winget install --id Tailscale.Tailscale --accept-package-agreements --accept-source-agreements" -ForegroundColor Cyan
    exit 1
}

$statusRaw = & $tsExe status --json 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "[ERROR] Failed to query Tailscale status:" -ForegroundColor Red
    Write-Host $statusRaw
    Write-Host "Please launch Tailscale and sign in first (tailscale up)." -ForegroundColor Yellow
    exit 1
}

$status = $statusRaw | ConvertFrom-Json
if ($status.BackendState -ne "Running") {
    Write-Host "[ERROR] Tailscale is not running/logged in (BackendState=$($status.BackendState))." -ForegroundColor Red
    Write-Host "Open the Tailscale tray icon (or run 'tailscale up') and sign in with Google/GitHub, then re-run this script." -ForegroundColor Yellow
    exit 1
}

$dnsName = ""
if ($status.Self -and $status.Self.DNSName) {
    $dnsName = $status.Self.DNSName.TrimEnd(".")
}
if (-not $dnsName) {
    Write-Host "[ERROR] Tailscale MagicDNS name not found. Ensure MagicDNS is enabled in Tailscale Admin Console." -ForegroundColor Red
    exit 1
}

$publicUrl = "https://$dnsName"
$funnelStarted = $false

try {
    Write-Host "[1/2] Enabling Tailscale Funnel: $publicUrl -> http://127.0.0.1:$Port ..." -ForegroundColor Cyan
    Write-Host "      (If this is your first time using Funnel, Tailscale will print an authorization URL below - open it in your browser and click Enable.)" -ForegroundColor DarkYellow
    & $tsExe funnel --bg --https=443 $Port
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[ERROR] Failed to enable Tailscale Funnel (exit code $LASTEXITCODE)." -ForegroundColor Red
        exit 1
    }
    $funnelStarted = $true
    $passphrase = Get-OrCreatePassphrase

    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Green
    Write-Host "  Local PC MCP Server Ready (Permanent Tailscale Funnel)" -ForegroundColor Green
    Write-Host "============================================================" -ForegroundColor Green
    Write-Host "  1. Gemini MCP URL  : $publicUrl/mcp" -ForegroundColor Yellow
    Write-Host "     (Permanent URL! Paste the FULL URL above ending with /mcp)" -ForegroundColor DarkYellow
    Write-Host "  2. Auth Passphrase : $passphrase" -ForegroundColor Yellow
    Write-Host "  3. Health Check    : $publicUrl/health" -ForegroundColor Cyan
    Write-Host "  4. Kill Switch     : scripts\toggle_kill_switch.bat" -ForegroundColor Cyan
    Write-Host "  Press Ctrl+C to stop server and close Funnel." -ForegroundColor DarkGray
    Write-Host "============================================================" -ForegroundColor Green
    Write-Host ""

    & uv run python server.py --transport streamable-http --host 127.0.0.1 --port $Port --public-url $publicUrl
}
finally {
    if ($funnelStarted -and -not $KeepFunnel) {
        Write-Host "`nDisabling Tailscale Funnel on port 443 ..." -ForegroundColor DarkYellow
        & $tsExe funnel --https=443 off 2>&1 | Out-Null
    }
}
