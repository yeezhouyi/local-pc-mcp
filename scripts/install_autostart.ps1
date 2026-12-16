param(
    [switch]$Uninstall,
    [int]$Port = 8765
)

$ErrorActionPreference = "Stop"
$TaskName = "LocalPCMCP_Tailscale"
$RunnerScript = Join-Path $PSScriptRoot "start_tailscale_mcp_autostart.ps1"
$VbsLauncher = Join-Path $PSScriptRoot "launch_autostart_hidden.vbs"
$StartupDir = [Environment]::GetFolderPath("Startup")
$ShortcutPath = Join-Path $StartupDir "LocalPCMCP_Tailscale.lnk"

if ($Uninstall) {
    $removed = $false
    try {
        if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
            Write-Host "[OK] Removed Scheduled Task: $TaskName" -ForegroundColor Green
            $removed = $true
        }
    } catch {
        Write-Host "[WARN] Could not remove Scheduled Task (try running as Admin if it exists): $_" -ForegroundColor Yellow
    }

    if (Test-Path $ShortcutPath) {
        Remove-Item -Path $ShortcutPath -Force
        Write-Host "[OK] Removed Startup shortcut: $ShortcutPath" -ForegroundColor Green
        $removed = $true
    }

    if (-not $removed) {
        Write-Host "[INFO] No autostart entry found." -ForegroundColor Cyan
    }
    exit 0
}

if (-not (Test-Path $RunnerScript)) {
    Write-Host "[ERROR] Runner script not found: $RunnerScript" -ForegroundColor Red
    exit 1
}
if (-not (Test-Path $VbsLauncher)) {
    Write-Host "[ERROR] Silent launcher not found: $VbsLauncher" -ForegroundColor Red
    exit 1
}

$wscriptArgs = "//B //Nologo `"$VbsLauncher`" $Port"

# Prefer Scheduled Task when elevated; fall back cleanly to Startup folder shortcut without UAC
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

if ($isAdmin) {
    $action = New-ScheduledTaskAction -Execute "wscript.exe" -Argument $wscriptArgs
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -ExecutionTimeLimit (New-TimeSpan -Seconds 0) `
        -MultipleInstances IgnoreNew
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited

    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
    # Remove any duplicate Startup shortcut if switching to Task Scheduler
    if (Test-Path $ShortcutPath) { Remove-Item -Path $ShortcutPath -Force }
    Write-Host "[OK] Registered Windows Scheduled Task '$TaskName' (At Logon, silent wscript, no time limit, battery-safe)." -ForegroundColor Green
} else {
    $wsh = New-Object -ComObject WScript.Shell
    $lnk = $wsh.CreateShortcut($ShortcutPath)
    $lnk.TargetPath = "wscript.exe"
    $lnk.Arguments = $wscriptArgs
    $lnk.WorkingDirectory = Split-Path -Parent $PSScriptRoot
    $lnk.WindowStyle = 7
    $lnk.Description = "Auto-start LocalPCControl MCP Server via Tailscale Funnel"
    $lnk.Save()
    Write-Host "[OK] Created Windows Startup shortcut: $ShortcutPath" -ForegroundColor Green
    Write-Host "     (Tip: Run as Administrator if you prefer Windows Task Scheduler instead.)" -ForegroundColor DarkGray
}

Write-Host ""
Write-Host "Verification:" -ForegroundColor Cyan
Write-Host "  - Log file : $(Join-Path (Split-Path -Parent $PSScriptRoot) 'logs\autostart.log')" -ForegroundColor White
Write-Host "  - Health   : http://127.0.0.1:$Port/health" -ForegroundColor White
Write-Host "  - Uninstall: scripts\uninstall_autostart.bat" -ForegroundColor White
