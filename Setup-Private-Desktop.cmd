@echo off
setlocal
cd /d "%~dp0"
set "NODE_OPTIONS="
set "NODE_PATH="
if not exist "%ProgramFiles%\PowerShell\7\pwsh.exe" (
    echo PowerShell 7.2 or newer x64 is required.
    where winget >nul 2>nul && (
        choice /C YN /N /M "Install PowerShell 7 using Windows Package Manager? [Y/N] "
        if errorlevel 1 if not errorlevel 2 winget install --id Microsoft.PowerShell --exact --source winget --architecture x64
    )
    if not exist "%ProgramFiles%\PowerShell\7\pwsh.exe" (
        echo Install PowerShell 7.2 or newer from https://aka.ms/powershell-release and rerun setup.
        pause
        exit /b 1
    )
)
"%ProgramFiles%\PowerShell\7\pwsh.exe" -NoLogo -NoProfile -NonInteractive -Command "if ($PSVersionTable.PSVersion -lt [version]'7.2') { exit 1 }"
if errorlevel 1 (
    echo Upgrade to PowerShell 7.2 or newer and rerun setup.
    pause
    exit /b 1
)
"%ProgramFiles%\PowerShell\7\pwsh.exe" -NoLogo -NoProfile -File "%~dp0scripts\Setup-Private-Desktop.ps1" -OfferPythonInstall
set "SETUP_EXIT=%ERRORLEVEL%"
if not "%SETUP_EXIT%"=="0" pause
endlocal & exit /b %SETUP_EXIT%
