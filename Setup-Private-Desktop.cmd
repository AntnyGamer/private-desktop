@echo off
setlocal
cd /d "%~dp0"
set "NODE_OPTIONS="
set "NODE_PATH="
if not exist "%ProgramFiles%\PowerShell\7\pwsh.exe" (
    echo Install PowerShell 7 x64 from https://aka.ms/powershell-release and rerun setup.
    pause
    exit /b 1
)
"%ProgramFiles%\PowerShell\7\pwsh.exe" -NoLogo -NoProfile -File "%~dp0Setup-Private-Desktop.ps1"
if errorlevel 1 pause
endlocal
