@echo off
setlocal
set "KILL_FILE=%USERPROFILE%\.mcp_kill_switch"
if exist "%KILL_FILE%" (
    del /f /q "%KILL_FILE%"
    echo [MCP Kill Switch] OFF - Write and execution tools are ENABLED.
) else (
    echo active > "%KILL_FILE%"
    echo [MCP Kill Switch] ON - Write and execution tools are BLOCKED!
)
pause
