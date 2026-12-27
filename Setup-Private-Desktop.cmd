@echo off
setlocal
cd /d "%~dp0"
set "NODE_OPTIONS="
set "NODE_PATH="
set "PWSH=%ProgramFiles%\PowerShell\7\pwsh.exe"
call :checkPowerShell
if errorlevel 1 (
    echo PowerShell 7.2 or newer is required. Please upgrade PowerShell and try again.
    where winget >nul 2>nul && (
        choice /C YN /N /M "Install or upgrade PowerShell using Windows Package Manager? [Y/N] "
        if errorlevel 1 if not errorlevel 2 winget install --id Microsoft.PowerShell --exact --source winget --architecture x64
    )
    call :checkPowerShell
    if errorlevel 1 (
        echo https://aka.ms/powershell-release
        pause
        exit /b 1
    )
)
"%PWSH%" -NoLogo -NoProfile -File "%~dp0scripts\Setup-Private-Desktop.ps1" -OfferPythonInstall
set "SETUP_EXIT=%ERRORLEVEL%"
if not "%SETUP_EXIT%"=="0" pause
endlocal & exit /b %SETUP_EXIT%

:checkPowerShell
if not exist "%PWSH%" exit /b 1
"%PWSH%" -NoLogo -NoProfile -NonInteractive -Command "if ($PSVersionTable.PSVersion -lt [version]'7.2') { exit 1 }"
exit /b %ERRORLEVEL%
