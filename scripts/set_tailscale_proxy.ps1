param(
    [string]$ProxyUrl = "http://127.0.0.1:10809",
    [int]$FunnelPort = 8765,
    [switch]$Disable,
    [switch]$NoPause
)

$ErrorActionPreference = "Stop"

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "[ERROR] Administrator privileges required." -ForegroundColor Red
    if (-not $NoPause) { Read-Host "Press Enter to exit" }
    exit 1
}

$regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tailscale"
if (-not (Test-Path $regPath)) {
    Write-Host "[ERROR] Tailscale service registry key not found: $regPath" -ForegroundColor Red
    if (-not $NoPause) { Read-Host "Press Enter to exit" }
    exit 1
}

if ($Disable) {
    $existing = Get-ItemProperty -Path $regPath -Name "Environment" -ErrorAction SilentlyContinue
    if ($existing) {
        Remove-ItemProperty -Path $regPath -Name "Environment" -ErrorAction SilentlyContinue
        Write-Host "[OK] Removed Environment proxy settings from Tailscale service." -ForegroundColor Green
    } else {
        Write-Host "[INFO] No Environment proxy settings found on Tailscale service." -ForegroundColor Cyan
    }
} else {
    [string[]]$envVars = @(
        "HTTPS_PROXY=$ProxyUrl",
        "HTTP_PROXY=$ProxyUrl",
        "NO_PROXY=127.0.0.1,localhost,::1,100.64.0.0/10,*.ts.net"
    )
    New-ItemProperty -Path $regPath -Name "Environment" -Value $envVars -PropertyType MultiString -Force | Out-Null
    Write-Host "[OK] Configured Tailscale service proxy -> $ProxyUrl" -ForegroundColor Green
}

Write-Host "Restarting Windows Tailscale service..." -ForegroundColor Yellow
Restart-Service -Name "Tailscale" -Force
Start-Sleep -Seconds 3

$tsExe = "C:\Program Files\Tailscale\tailscale.exe"
if (Test-Path $tsExe) {
    $ErrorActionPreference = "Continue"
    & $tsExe funnel --bg --https=443 $FunnelPort 2>&1 | Out-Null
    $ErrorActionPreference = "Stop"
    Write-Host "[OK] Tailscale service restarted and Funnel restored on port $FunnelPort." -ForegroundColor Green
}

if (-not $NoPause) {
    Read-Host "Press Enter to close"
}
