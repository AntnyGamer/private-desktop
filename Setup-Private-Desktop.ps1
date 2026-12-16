#Requires -Version 7.0
[CmdletBinding()]
param(
    [ValidateSet('FixedDrives','AllLocalDrives','Workspace')][string]$Scope,
    [switch]$ConfigureOnly,
    [switch]$FullTests
)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run setup as a standard, non-elevated Windows user.'
}
if (-not [Environment]::Is64BitProcess -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne [Runtime.InteropServices.Architecture]::X64) {
    throw 'Private Desktop currently requires x64 Windows and x64 PowerShell 7.'
}
Push-Location -LiteralPath $PSScriptRoot
try {
    if (-not (Test-Path -LiteralPath 'settings.json')) {
        $settings = Get-Content -LiteralPath 'settings.example.json' -Raw | ConvertFrom-Json
        $drives = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq [IO.DriveType]::Fixed -and $_.IsReady } | ForEach-Object { $_.Name.Substring(0,1).ToUpperInvariant() } | Sort-Object -Unique)
        $localDrives = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -in @([IO.DriveType]::Fixed,[IO.DriveType]::Removable) -and $_.IsReady } | ForEach-Object { $_.Name.Substring(0,1).ToUpperInvariant() } | Sort-Object -Unique)
        if (-not $Scope) {
            Write-Host "Recommended: ordinary file access on fixed local drives ($($drives -join ', '))."
            Write-Host 'This allows reading and changing ordinary personal files within Windows permissions. Credential stores, protected paths and security settings remain restricted.'
            Write-Host "Choose ALL to additionally authorize currently connected removable drives ($($localDrives -join ', ')), or WORKSPACE for workspace only. Drive authorization follows the letters even if removable devices change. Shell commands are not sandboxed."
            $choice = Read-Host 'Type ENABLE for fixed drives, ALL for fixed and removable drives, WORKSPACE for workspace only, or Enter to cancel'
            if ($choice -ceq 'ENABLE') { $Scope = 'FixedDrives' }
            elseif ($choice -ceq 'ALL') { $Scope = 'AllLocalDrives' }
            elseif ($choice -ceq 'WORKSPACE') { $Scope = 'Workspace' }
            else { Write-Host 'Setup cancelled; no settings created.'; return }
        }
        if ($Scope -eq 'FixedDrives') {
            if ($drives.Count -eq 0) { throw 'No ready fixed local drives found.' }
            $settings.ordinaryDrives = $drives
        } elseif ($Scope -eq 'AllLocalDrives') {
            if ($localDrives.Count -eq 0) { throw 'No ready local drives found.' }
            $settings.ordinaryDrives = $localDrives
        } else {
            $settings.ordinaryDrives = @()
        }
        New-Item -ItemType Directory -Path 'Workspace' -Force | Out-Null
        $stream = [IO.File]::Open((Join-Path $PSScriptRoot 'settings.json'), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            $writer = [IO.StreamWriter]::new($stream,[Text.UTF8Encoding]::new($false))
            try { $writer.WriteLine(($settings | ConvertTo-Json -Depth 10)) } finally { $writer.Dispose() }
        } finally { $stream.Dispose() }
        Write-Host "Created local settings: $Scope."
    } else {
        Write-Host 'Existing settings preserved. Edit settings.json locally to change authorized drives.'
    }
    if ($ConfigureOnly) { return }
    $node = Join-Path $env:ProgramFiles 'nodejs\node.exe'
    $npm = Join-Path $env:ProgramFiles 'nodejs\npm.cmd'
    $pwsh = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
    foreach ($path in @($node,$npm,$pwsh)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Required executable missing: $path" }
    }
    & $node -e "const [major,minor]=process.versions.node.split('.').map(Number); if(major<24||(major===24&&minor<12)||process.arch!=='x64')process.exit(1)"
    if ($LASTEXITCODE -ne 0) { throw 'Install x64 Node.js 24.12 or newer.' }
    $python = (Get-Command python.exe -ErrorAction Stop).Source
    & $python -c "import sys,struct; assert sys.version_info >= (3,11) and struct.calcsize('P') == 8"
    if ($LASTEXITCODE -ne 0) { throw 'Install x64 Python 3.11 or newer with venv support.' }
    $edge = Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe'
    $edgeX86 = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft\Edge\Application\msedge.exe'
    if (-not ((Test-Path -LiteralPath $edge) -or (Test-Path -LiteralPath $edgeX86))) { Write-Warning 'Microsoft Edge was not detected in standard install locations. Browser tools require Edge.' }
    & $npm ci --ignore-scripts --no-fund --no-audit
    if ($LASTEXITCODE -ne 0) { throw 'npm dependency installation failed.' }
    & (Join-Path $PSScriptRoot 'Install-TunnelClient.ps1')
    & (Join-Path $PSScriptRoot 'Install-Private-Desktop-Search.ps1')
    if (-not (Test-Path -LiteralPath '.runtime\formats-env\Scripts\python.exe')) {
        & $python -m venv .runtime\formats-env
        if ($LASTEXITCODE -ne 0) { throw 'Python virtual environment creation failed.' }
    }
    & '.\.runtime\formats-env\Scripts\python.exe' -m pip install -r formats-requirements.txt
    if ($LASTEXITCODE -ne 0) { throw 'Python dependency installation failed.' }
    & (Join-Path $PSScriptRoot 'Build-Private-PC-Helpers.ps1')
    & (Join-Path $PSScriptRoot 'Build-Private-Desktop-App.ps1') -CreateShortcuts
    & (Join-Path $PSScriptRoot 'Check-Private-Desktop.ps1') -FullTests:$FullTests
    Write-Host 'Setup complete. Open Private Desktop.exe or the Private Desktop desktop shortcut.'
} finally {
    Pop-Location
}
