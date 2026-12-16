Option Explicit

Dim fso, shell, scriptDir, psScript, port, cmd, rc
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")

scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
psScript = fso.BuildPath(scriptDir, "start_tailscale_mcp_autostart.ps1")

port = "8765"
If WScript.Arguments.Count > 0 Then
    port = WScript.Arguments(0)
End If

cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & psScript & """ -Port " & port
rc = shell.Run(cmd, 0, True)
WScript.Quit rc
