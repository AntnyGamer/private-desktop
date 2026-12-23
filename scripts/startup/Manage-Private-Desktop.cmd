@echo off
setlocal
cd /d "%~dp0..\.."
set "NODE_OPTIONS="
set "NODE_PATH="
"%ProgramFiles%\PowerShell\7\pwsh.exe" -NoLogo -NoProfile -File "%~dp0Manage-Private-Desktop.ps1"
pause
endlocal
