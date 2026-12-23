@echo off
setlocal
cd /d "%~dp0..\.."
set "NODE_OPTIONS="
set "NODE_PATH="
"%ProgramFiles%\PowerShell\7\pwsh.exe" -NoLogo -NoProfile -File "%~dp0..\..\Start-Probe.ps1" -Desktop -UnrestrictedSession
if errorlevel 1 pause
endlocal
