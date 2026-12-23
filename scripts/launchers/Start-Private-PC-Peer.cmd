@echo off
setlocal
cd /d "%~dp0..\.."
set "NODE_OPTIONS="
set "NODE_PATH="
"%ProgramFiles%\PowerShell\7\pwsh.exe" -NoLogo -NoProfile -File "%~dp0..\..\Start-Private-PC-Peer.ps1"
if errorlevel 1 pause
endlocal
