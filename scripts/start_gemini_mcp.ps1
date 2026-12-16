param(
    [int]$Port = 8765,
    [string]$PublicUrl = "",
    [string]$Protocol = "http2"
)

$ErrorActionPreference = "Stop"
$ProjectDir = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectDir

$LogsDir = Join-Path $ProjectDir "logs"
if (-not (Test-Path $LogsDir)) {
    New-Item -ItemType Directory -Path $LogsDir | Out-Null
}

function Find-Cloudflared {
    $cmd = Get-Command cloudflared -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $candidates = @(
        "C:\Program Files (x86)\cloudflared\cloudflared.exe",
        "C:\Program Files\cloudflared\cloudflared.exe",
        (Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Links\cloudflared.exe")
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

$cfProc = $null
try {
    if (-not $PublicUrl) {
        $cfExe = Find-Cloudflared
        if (-not $cfExe) {
            Write-Host "[ERROR] cloudflared not found. Install via: winget install --id Cloudflare.cloudflared" -ForegroundColor Red
            exit 1
        }
        $cfLog = Join-Path $LogsDir "cloudflared.log"
        $cfErrLog = Join-Path $LogsDir "cloudflared.err.log"
        Remove-Item $cfLog, $cfErrLog -ErrorAction SilentlyContinue

        Write-Host "[1/3] Starting Cloudflare Quick Tunnel (--protocol $Protocol) -> http://127.0.0.1:$Port ..." -ForegroundColor Cyan
        $cfProc = Start-Process -FilePath $cfExe `
            -ArgumentList @("tunnel", "--no-autoupdate", "--protocol", $Protocol, "--url", "http://127.0.0.1:$Port") `
            -RedirectStandardOutput $cfLog `
            -RedirectStandardError $cfErrLog `
            -PassThru `
            -WindowStyle Hidden

        $registered = $false
        $deadline = (Get-Date).AddSeconds(30)
        while ((Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 500
            if ($cfProc.HasExited) {
                Write-Host "[ERROR] cloudflared exited prematurely." -ForegroundColor Red
                if (Test-Path $cfErrLog) { Get-Content $cfErrLog -Tail 20 }
                exit 1
            }
            $combined = @()
            if (Test-Path $cfLog) { $combined += Get-Content $cfLog -ErrorAction SilentlyContinue }
            if (Test-Path $cfErrLog) { $combined += Get-Content $cfErrLog -ErrorAction SilentlyContinue }
            foreach ($ln in $combined) {
                if (-not $PublicUrl -and $ln -match '(https://[a-zA-Z0-9-]+\.trycloudflare\.com)') {
                    $PublicUrl = $Matches[1]
                }
                if ($ln -match 'Registered tunnel connection') {
                    $registered = $true
                }
            }
            if ($PublicUrl -and $registered) { break }
        }

        if (-not $PublicUrl) {
            Write-Host "[ERROR] Timed out waiting for trycloudflare.com URL. Check logs/cloudflared.err.log" -ForegroundColor Red
            exit 1
        }
        if (-not $registered) {
            Write-Host "[WARN] Tunnel URL obtained, still waiting briefly for edge registration..." -ForegroundColor Yellow
            Start-Sleep -Seconds 2
        }
    }

    $PublicUrl = $PublicUrl.TrimEnd('/')
    $passphrase = Get-OrCreatePassphrase

    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Green
    Write-Host "  Local PC MCP Server Ready for Gemini Web / Desktop App" -ForegroundColor Green
    Write-Host "============================================================" -ForegroundColor Green
    Write-Host "  1. Gemini MCP URL  : $PublicUrl/mcp" -ForegroundColor Yellow
    Write-Host "     (Paste the FULL URL above ending with /mcp)" -ForegroundColor DarkYellow
    Write-Host "  2. Auth Passphrase : $passphrase" -ForegroundColor Yellow
    Write-Host "  3. Health Check    : http://127.0.0.1:$Port/health" -ForegroundColor Cyan
    Write-Host "  4. Kill Switch     : scripts\toggle_kill_switch.bat" -ForegroundColor Cyan
    Write-Host "  Press Ctrl+C to stop server and tunnel." -ForegroundColor DarkGray
    Write-Host "============================================================" -ForegroundColor Green
    Write-Host ""

    & uv run python server.py --transport streamable-http --host 127.0.0.1 --port $Port --public-url $PublicUrl
}
finally {
    if ($cfProc -and -not $cfProc.HasExited) {
        Write-Host "`nStopping cloudflared (PID $($cfProc.Id))..." -ForegroundColor DarkYellow
        Stop-Process -Id $cfProc.Id -Force -ErrorAction SilentlyContinue
    }
}
