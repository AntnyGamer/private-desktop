#Requires -Version 7.0
[CmdletBinding()]
param(
    [ValidateSet('FixedDrives','AllLocalDrives','Workspace')][string]$Scope,
    [switch]$ConfigureOnly,
    [switch]$Repair,
    [switch]$NoShortcuts,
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
$hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($PSScriptRoot.ToLowerInvariant())))
$mutex = [Threading.Mutex]::new($false,"Local\PrivatePC-$hash")
$held = $false
Push-Location -LiteralPath $PSScriptRoot
try {
    try { $held = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $held = $true }
    if (!$held) { throw 'Disconnect Private Desktop and stop any peer launcher for this installation before running setup.' }
    if (!$ConfigureOnly) {
        $manager = Join-Path $PSScriptRoot 'Private Desktop.exe'
        if (Get-Process -Name 'Private Desktop' -ErrorAction SilentlyContinue | Where-Object Path -EQ $manager) {
            throw 'Close the Private Desktop window and rerun setup.'
        }
        $node = Join-Path $env:ProgramFiles 'nodejs\node.exe'
        $npm = Join-Path $env:ProgramFiles 'nodejs\npm.cmd'
        $pwsh = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
        foreach ($path in @($node,$npm,$pwsh,(Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'))) {
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Required executable missing: $path" }
        }
        & $node -e "const [major,minor]=process.versions.node.split('.').map(Number); if(major<24||(major===24&&minor<12)||process.arch!=='x64')process.exit(1)"
        if ($LASTEXITCODE -ne 0) { throw 'Install x64 Node.js 24.12 or newer.' }
        $venv = Join-Path $PSScriptRoot '.runtime\formats-env\Scripts\python.exe'
        if (-not (Test-Path -LiteralPath $venv)) {
            $python = $null
            $pythonArgs = @()
            foreach ($name in @('py.exe','python.exe','python3.exe')) {
                $exe = (Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
                if (!$exe -or $exe -like '*\Microsoft\WindowsApps\python*.exe') { continue }
                if ($name -eq 'py.exe') { $pythonArgs = @('-3') } else { $pythonArgs = @() }
                & $exe @pythonArgs -I -c "import sys,struct,venv; sys.exit(0 if sys.version_info >= (3,11) and struct.calcsize('P') == 8 else 1)" 2>$null
                if ($LASTEXITCODE -eq 0) { $python = $exe; break }
            }
            if (!$python) { throw 'Install 64-bit Python 3.11 or newer with the Python launcher or add python.exe to PATH. Reopen setup.' }
        } else {
            & $venv -I -c "import sys; sys.exit(0 if sys.version_info >= (3,11) else 1)"
            if ($LASTEXITCODE) { throw 'The existing Python environment is unavailable. Restore Python or move .runtime\formats-env aside and run setup again.' }
        }
        $edge = Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe'
        $edgeX86 = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft\Edge\Application\msedge.exe'
        if (-not ((Test-Path -LiteralPath $edge) -or (Test-Path -LiteralPath $edgeX86))) { Write-Warning 'Microsoft Edge was not detected in standard install locations. Browser tools require Edge.' }
    }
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
    # Persist the lock fingerprint only after npm succeeds. Repair forces a clean reinstall.
    $marker = Join-Path $PSScriptRoot 'node_modules\.private-desktop-lock'
    $fingerprint = (Get-FileHash -LiteralPath 'package-lock.json').Hash
    $reuse = !$Repair -and [IO.File]::Exists($marker) -and [IO.File]::ReadAllText($marker) -ceq $fingerprint
    if ($reuse) {
        & $npm ls --depth=0 --offline --include=dev *> $null
        $reuse = $LASTEXITCODE -eq 0
    }
    if (!$reuse) {
        & $npm ci --include=dev --prefer-offline --ignore-scripts --no-fund --no-audit
        if ($LASTEXITCODE -ne 0) { throw 'Node dependency installation failed. Check network access and close running tools, then rerun setup.' }
        [IO.File]::WriteAllText($marker,$fingerprint)
    } else { Write-Host 'Reusing installed Node dependencies for this lockfile.' }
    & (Join-Path $PSScriptRoot 'Install-TunnelClient.ps1')
    & (Join-Path $PSScriptRoot 'Install-Private-Desktop-Search.ps1')
    if (-not (Test-Path -LiteralPath '.runtime\formats-env\Scripts\python.exe')) {
        & $python @pythonArgs -m venv .runtime\formats-env
        if ($LASTEXITCODE -ne 0) { throw 'Python virtual environment creation failed.' }
    }
    & '.\.runtime\formats-env\Scripts\python.exe' -m pip install --disable-pip-version-check -r formats-requirements.txt
    if ($LASTEXITCODE -ne 0) { throw 'Python dependency installation failed.' }
    & (Join-Path $PSScriptRoot 'Build-Private-PC-Helpers.ps1')
    & (Join-Path $PSScriptRoot 'Build-Private-Desktop-App.ps1') -CreateShortcuts:(!$NoShortcuts)
    & (Join-Path $PSScriptRoot 'Check-Private-Desktop.ps1') -FullTests:$FullTests
    Write-Host 'Setup complete. Open Private Desktop.exe or the Private Desktop desktop shortcut.'
} finally {
    Pop-Location
    if ($held) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
