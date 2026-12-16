param(
    [int]$Port = 8765,
    [int]$TailscaleWaitSec = 120
)

$ErrorActionPreference = "Continue"
$ProjectDir = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectDir

$LogsDir = Join-Path $ProjectDir "logs"
if (-not (Test-Path $LogsDir)) {
    New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null
}
$LogFile = Join-Path $LogsDir "autostart.log"

# Rotate log if larger than 5 MB
if ((Test-Path $LogFile) -and ((Get-Item $LogFile).Length -gt 5MB)) {
    Move-Item -Path $LogFile -Destination "$LogFile.old" -Force -ErrorAction SilentlyContinue
}

function Write-Log([string]$Message) {
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Add-Content -Path $LogFile -Value "[$ts] $Message" -Encoding UTF8
}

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

function Test-McpAlreadyRunning([int]$CheckPort) {
    try {
        $resp = Invoke-RestMethod -Uri "http://127.0.0.1:$CheckPort/health" -TimeoutSec 2 -ErrorAction Stop
        return ($resp.status -eq "ok")
    } catch {
        return $false
    }
}

Write-Log "=== Starting LocalPCControl autostart runner (Port=$Port) ==="

if (Test-McpAlreadyRunning -CheckPort $Port) {
    Write-Log "MCP server is already healthy on 127.0.0.1:$Port. Exiting duplicate instance."
    exit 0
}

$PythonExe = Join-Path $ProjectDir ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    Write-Log "ERROR: Virtualenv python not found at $PythonExe"
    exit 1
}

$tsExe = Find-Tailscale
if (-not $tsExe) {
    Write-Log "ERROR: tailscale.exe not found."
    exit 1
}

# Wait for Tailscale daemon & MagicDNS to become ready after Windows boot
$deadline = (Get-Date).AddSeconds($TailscaleWaitSec)
$dnsName = ""
while ((Get-Date) -lt $deadline) {
    try {
        $statusRaw = & $tsExe status --json 2>$null
        if ($LASTEXITCODE -eq 0 -and $statusRaw) {
            $status = $statusRaw | ConvertFrom-Json
            if ($status.BackendState -eq "Running" -and $status.Self -and $status.Self.DNSName) {
                $dnsName = $status.Self.DNSName.TrimEnd(".")
                if ($dnsName) { break }
            }
        }
    } catch {
        # Ignore transient boot errors and retry
    }
    Start-Sleep -Seconds 5
}

if (-not $dnsName) {
    Write-Log "ERROR: Timed out after ${TailscaleWaitSec}s waiting for Tailscale Running state and MagicDNS."
    exit 1
}

$publicUrl = "https://$dnsName"
Write-Log "Tailscale ready. Public URL: $publicUrl"

# Ensure Funnel is enabled in background
$funnelOut = & $tsExe funnel --bg --https=443 $Port 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Log "ERROR: Failed to enable Tailscale Funnel (exit $LASTEXITCODE): $funnelOut"
    exit 1
}
Write-Log "Tailscale Funnel active: $publicUrl -> http://127.0.0.1:$Port"

# Fix wsl.exe UTF-16LE stderr garbling
$env:WSL_UTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

# Run server with crash-recovery loop + non-TUN Tailscale Funnel watchdog
$rapidFailures = 0
$lastHealAt = [DateTime]::MinValue
$unhealthyStreak = 0

while ($true) {
    $startedAt = Get-Date
    Write-Log "Launching MCP server: $PythonExe server.py --transport streamable-http --host 127.0.0.1 --port $Port --public-url $publicUrl"

    $serverLog = Join-Path $LogsDir "server.stdout.log"
    $serverErr = Join-Path $LogsDir "server.stderr.log"
    if ((Test-Path $serverErr) -and ((Get-Item $serverErr).Length -gt 0)) {
        Copy-Item -Path $serverErr -Destination (Join-Path $LogsDir "server.stderr.prev.log") -Force -ErrorAction SilentlyContinue
    }

    $proc = Start-Process -FilePath $PythonExe `
        -ArgumentList @("server.py", "--transport", "streamable-http", "--host", "127.0.0.1", "--port", "$Port", "--public-url", $publicUrl) `
        -WorkingDirectory $ProjectDir `
        -RedirectStandardOutput $serverLog `
        -RedirectStandardError $serverErr `
        -WindowStyle Hidden `
        -PassThru

    $lastWatchdogCheck = Get-Date
    while (-not $proc.HasExited) {
        Start-Sleep -Seconds 15
        if ($proc.HasExited) { break }

        if (((Get-Date) - $lastWatchdogCheck).TotalSeconds -lt 60) { continue }
        $lastWatchdogCheck = Get-Date

        try {
            $funnelText = (& $tsExe funnel status 2>&1 | Out-String)
            if ($LASTEXITCODE -ne 0 -or $funnelText -notmatch "Funnel on" -or $funnelText -notmatch ":$Port") {
                Write-Log "WATCHDOG: Funnel mapping missing/stopped. Re-enabling Funnel on port $Port..."
                & $tsExe funnel --bg --https=443 $Port 2>&1 | Out-Null
            }

            $stRaw = & $tsExe status --json 2>$null
            $needsHeal = $false
            if ($LASTEXITCODE -ne 0 -or -not $stRaw) {
                $needsHeal = $true
            } else {
                $stObj = $stRaw | ConvertFrom-Json
                $healthJoined = ($stObj.Health -join " | ")
                if ($stObj.BackendState -ne "Running" -or $healthJoined -match "Relay server unavailable|not connected|offline") {
                    $needsHeal = $true
                    Write-Log "WATCHDOG: Tailscale unhealthy (BackendState=$($stObj.BackendState), Health=$healthJoined)"
                }
            }

            if ($needsHeal) {
                $unhealthyStreak++
                $sinceHeal = ((Get-Date) - $lastHealAt).TotalSeconds
                if ($unhealthyStreak -ge 2 -and $sinceHeal -ge 300) {
                    Write-Log "WATCHDOG: Triggering non-TUN Tailscale reconnect (streak=$unhealthyStreak)..."
                    & $tsExe down 2>&1 | Out-Null
                    Start-Sleep -Seconds 2
                    & $tsExe up 2>&1 | Out-Null
                    Start-Sleep -Seconds 2
                    & $tsExe funnel --bg --https=443 $Port 2>&1 | Out-Null
                    $lastHealAt = Get-Date
                    $unhealthyStreak = 0
                    Write-Log "WATCHDOG: Tailscale reconnect and Funnel restore completed."
                }
            } else {
                $unhealthyStreak = 0
            }
        } catch {
            Write-Log "WATCHDOG: Transient check error: $_"
        }
    }

    $exitCode = $proc.ExitCode
    $uptimeSec = ((Get-Date) - $startedAt).TotalSeconds
    Write-Log "MCP server exited (code=$exitCode, uptime=$([math]::Round($uptimeSec, 1))s)."

    if ($uptimeSec -lt 15) {
        $rapidFailures++
    } else {
        $rapidFailures = 0
    }

    $backoff = if ($rapidFailures -ge 5) { 60 } else { 5 }
    Write-Log "Restarting in ${backoff}s (rapidFailures=$rapidFailures)..."
    Start-Sleep -Seconds $backoff
}
