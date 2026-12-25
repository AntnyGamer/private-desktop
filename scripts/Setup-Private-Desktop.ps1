#Requires -Version 7.0
[CmdletBinding()]
param(
    [ValidateSet('FixedDrives','AllLocalDrives','Workspace')][string]$Scope,
    [switch]$ConfigureOnly,
    [switch]$Repair,
    [switch]$NoShortcuts,
    [switch]$ForceNewInstall,
    [switch]$FullTests,
    [switch]$OfferPythonInstall
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
. (Join-Path $PSScriptRoot 'lib\Common.ps1')
$installRoot = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot)).TrimEnd('\')
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run setup as a standard, non-elevated Windows user.'
}
if (-not [Environment]::Is64BitProcess -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne [Runtime.InteropServices.Architecture]::X64) {
    throw 'Private Desktop currently requires x64 Windows and x64 PowerShell 7.'
}

function Test-IsInstallation([string]$path) {
    if (-not $path -or $path -notmatch '^[A-Za-z]:\\' -or -not [IO.Directory]::Exists($path)) { return $false }
    foreach ($file in @('Start-Probe.ps1','package.json')) {
        if (-not [IO.File]::Exists([IO.Path]::Combine($path,$file))) { return $false }
    }
    try { return (([IO.File]::ReadAllText([IO.Path]::Combine($path,'package.json')) | ConvertFrom-Json).name -eq 'private-desktop') } catch { return $false }
}
function Find-ExistingInstallations {
    $found = [Collections.Generic.List[pscustomobject]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $add = {
        param([string]$path, [string]$source, [bool]$exists)
        if (-not $path) { return }
        $norm = try { [IO.Path]::GetFullPath($path).TrimEnd('\') } catch { return }
        if ($norm -ieq $installRoot) { return }
        $key = "$source|$norm"
        if ($seen.Add($key)) {
            $found.Add([pscustomobject]@{ Path=$norm; Source=$source; Exists=$exists })
        }
    }
    foreach ($taskName in @('Private PC - reviewed connection','Private PC - reviewed peer')) {
        $task = Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
        if (-not $task -or $task.Actions.Count -ne 1) { continue }
        $args = [string]$task.Actions[0].Arguments
        if ($args -match '^-NoLogo -NoProfile -File "(.+\\Start-(?:Probe|Private-PC-Peer)\.ps1)"') {
            $candidate = [IO.Path]::GetDirectoryName($Matches[1])
            & $add $candidate "task:$taskName" (Test-IsInstallation $candidate)
        }
    }
    try {
        $shell = New-Object -ComObject WScript.Shell
        foreach ($folder in @([Environment]::GetFolderPath('DesktopDirectory'),[Environment]::GetFolderPath('Programs'))) {
            if (-not $folder -or -not [IO.Directory]::Exists($folder)) { continue }
            $link = Join-Path $folder 'Private Desktop.lnk'
            if (-not [IO.File]::Exists($link)) { continue }
            $target = [string]$shell.CreateShortcut($link).TargetPath
            if ($target -and [IO.Path]::GetFileName($target) -ieq 'Private Desktop.exe') {
                $candidate = [IO.Path]::GetDirectoryName($target)
                & $add $candidate "shortcut:$link" (Test-IsInstallation $candidate)
            }
        }
    } catch {}
    return $found
}
function Remove-StaleSetupArtifacts {
    Remove-StaleRuntimeFiles $installRoot @('.manager-*.exe') 30
    $runtime = Join-Path $installRoot '.runtime'
    Remove-StaleRuntimeDirs $runtime @('node-stage-*','node-broken-*','tunnel-install-*','tunnel-broken-*','search-install-*','search-broken-*','update-stage-*','legacy-xls-*') 30
    Remove-StaleRuntimeFiles $runtime @('settings-*.tmp','.manager-*.tmp','helper-build-*.exe') 30
}

$hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($installRoot.ToLowerInvariant())))
$mutex = [Threading.Mutex]::new($false,"Local\PrivatePC-$hash")
$peerMutex = [Threading.Mutex]::new($false,"Local\PrivatePC-peer-$hash")
$held = $false
$peerHeld = $false
Push-Location -LiteralPath $installRoot
try {
    try { $held = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $held = $true }
    if (-not $held) { throw 'Disconnect Private Desktop and stop any peer launcher for this installation before running setup.' }
    try { $peerHeld = $peerMutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $peerHeld = $true }
    if (-not $peerHeld) { throw 'Stop the Private Desktop peer launcher (or click Stop sharing in Devices) before running setup.' }
    if (-not $ConfigureOnly) {
        $manager = Join-Path $installRoot 'Private Desktop.exe'
        if (Get-Process -Name 'Private Desktop' -ErrorAction SilentlyContinue | Where-Object Path -EQ $manager) {
            throw 'Close the Private Desktop window and rerun setup.'
        }

        # Detect existing installations before creating duplicates or task conflicts.
        $existing = @(Find-ExistingInstallations)
        $liveOthers = @($existing | Where-Object { $_.Exists })
        $staleTasks = @($existing | Where-Object { -not $_.Exists -and $_.Source.StartsWith('task:') })
        if ($liveOthers.Count -gt 0 -and -not $ForceNewInstall -and -not $Repair) {
            $paths = ($liveOthers.Path | Sort-Object -Unique) -join '; '
            throw "An existing Private Desktop installation was detected at: $paths. Update that installation instead of creating a duplicate (open Private Desktop.exe -> Check updates, or run scripts/Update-Private-Desktop.ps1 there). Pass -ForceNewInstall only if you intentionally want a separate installation without overwriting existing tasks or shortcuts."
        }
        if ($staleTasks.Count -gt 0) {
            foreach ($st in $staleTasks) {
                $tName = $st.Source.Substring(5)
                $task = Get-ScheduledTask -TaskName $tName -TaskPath '\' -ErrorAction SilentlyContinue
                if (-not $task) { continue }
                $ownerSid = Get-TaskOwnerSid $task $identity
                $expectedExe = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
                $strictAction = $task.Actions.Count -eq 1 -and $task.Actions[0].Execute -ieq $expectedExe -and
                    $task.Principal.RunLevel -eq 'Limited' -and $task.Principal.LogonType -eq 'Interactive' -and
                    $ownerSid -eq $identity.User.Value -and
                    ($task.Actions[0].Arguments -cmatch '^-NoLogo -NoProfile -File "(.+\\Start-Probe\.ps1)" -Desktop -Unattended$' -or
                     $task.Actions[0].Arguments -cmatch '^-NoLogo -NoProfile -File "(.+\\Start-Private-PC-Peer\.ps1)" -Unattended$')
                if ($strictAction) {
                    Write-Warning "Detected stale scheduled task '$tName' belonging to your account for missing folder: $($st.Path)"
                    if ($Repair -or $ForceNewInstall) {
                        Stop-ScheduledTask -TaskName $tName -TaskPath '\' -ErrorAction SilentlyContinue
                        Unregister-ScheduledTask -TaskName $tName -TaskPath '\' -Confirm:$false
                        Write-Host "Removed stale scheduled task '$tName' pointing to missing folder."
                    } else {
                        Write-Host "Rerun setup with -Repair to clean up the stale task pointing to $($st.Path)."
                    }
                } else {
                    Write-Warning "Scheduled task '$tName' exists with different ownership or settings; leaving it untouched."
                }
            }
        }
        $mainTask = Get-ScheduledTask -TaskName 'Private PC - reviewed connection' -TaskPath '\' -ErrorAction SilentlyContinue
        $peerTask = Get-ScheduledTask -TaskName 'Private PC - reviewed peer' -TaskPath '\' -ErrorAction SilentlyContinue
        if ($mainTask -and $peerTask) {
            Write-Warning 'Both main connector and peer scheduled tasks exist on this PC. Typically a PC should enable only one.'
        }

        Remove-StaleSetupArtifacts
        & (Join-Path $installRoot 'scripts/Install-Private-Desktop-Node.ps1') -Repair:$Repair
        $node = Join-Path $installRoot '.runtime\node-v26.15.1\node.exe'
        $npm = Join-Path $installRoot '.runtime\node-v26.15.1\node_modules\npm\bin\npm-cli.js'
        $pwsh = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
        foreach ($path in @($node,$npm,$pwsh,(Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'))) {
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Required executable missing: $path" }
        }
        & $node -e "const [major,minor]=process.versions.node.split('.').map(Number); if(major<24||(major===24&&minor<12)||process.arch!=='x64')process.exit(1)"
        if ($LASTEXITCODE -ne 0) { throw 'Private Node.js runtime is invalid.' }
        $venvDir = Join-Path $installRoot '.runtime\formats-env'
        $venv = Join-Path $venvDir 'Scripts\python.exe'
        $venvOk = $false
        if (Test-Path -LiteralPath $venv -PathType Leaf) {
            & $venv -I -c "import sys; sys.exit(0 if sys.version_info >= (3,11) else 1)" 2>$null
            $venvOk = $LASTEXITCODE -eq 0
            if (-not $venvOk -and -not $Repair) {
                throw 'The existing Python environment is unavailable. Restore Python or rerun setup with -Repair to rebuild .runtime\formats-env.'
            }
        }
        if (-not $venvOk) {
            $python = $null
            $pythonArgs = @()
            $offeredPython = $false
            do {
                $candidates = [Collections.Generic.List[pscustomobject]]::new()
                $seenPy = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                $addPy = {
                    param([string]$path, [string[]]$extraArgs)
                    if (-not $path -or $path -like '*\Microsoft\WindowsApps\*') { return }
                    if ([IO.File]::Exists($path) -and $seenPy.Add($path)) {
                        $candidates.Add([pscustomobject]@{ Path=$path; Args=$extraArgs })
                    }
                }
                foreach ($name in @('py.exe','python.exe','python3.exe')) {
                    $extra = if ($name -eq 'py.exe') { @('-3') } else { @() }
                    foreach ($cmd in @(Get-Command $name -All -CommandType Application -ErrorAction SilentlyContinue)) {
                        & $addPy $cmd.Source $extra
                    }
                }
                if ($env:LOCALAPPDATA) {
                    $classicRoot = Join-Path $env:LOCALAPPDATA 'Programs\Python'
                    if ([IO.Directory]::Exists($classicRoot)) {
                        Get-ChildItem -LiteralPath $classicRoot -Directory -Filter 'Python3*' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object {
                            & $addPy (Join-Path $_.FullName 'python.exe') @()
                        }
                    }
                    & $addPy (Join-Path $env:LOCALAPPDATA 'Python\bin\python.exe') @()
                    $pyRoot = Join-Path $env:LOCALAPPDATA 'Python'
                    if ([IO.Directory]::Exists($pyRoot)) {
                        Get-ChildItem -LiteralPath $pyRoot -Directory -Filter 'pythoncore-*-64' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object {
                            & $addPy (Join-Path $_.FullName 'python.exe') @()
                        }
                    }
                }
                if ($env:ProgramFiles) {
                    Get-ChildItem -LiteralPath $env:ProgramFiles -Directory -Filter 'Python3*' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object {
                        & $addPy (Join-Path $_.FullName 'python.exe') @()
                    }
                }
                # Python's registered installations may live outside PATH and the default folders.
                foreach ($registryRoot in @('HKCU:\Software\Python\PythonCore','HKLM:\Software\Python\PythonCore')) {
                    if (Test-Path -LiteralPath $registryRoot) {
                        foreach ($versionKey in @(Get-ChildItem -LiteralPath $registryRoot -ErrorAction SilentlyContinue)) {
                            $installKey = Join-Path $versionKey.PSPath 'InstallPath'
                            $key = Get-Item -LiteralPath $installKey -ErrorAction SilentlyContinue
                            if ($key) {
                                $registeredExe = [string]$key.GetValue('ExecutablePath')
                                if (-not $registeredExe) {
                                    $registeredDir = [string]$key.GetValue('')
                                    if ($registeredDir -match '^[A-Za-z]:\\') { $registeredExe = [IO.Path]::Combine($registeredDir,'python.exe') }
                                }
                                if ($registeredExe -match '^[A-Za-z]:\\' -and [IO.Path]::GetFileName($registeredExe) -ieq 'python.exe') {
                                    & $addPy $registeredExe @()
                                }
                            }
                        }
                    }
                }
                foreach ($cand in $candidates) {
                    & $cand.Path @($cand.Args) -I -c "import sys,struct,venv; sys.exit(0 if sys.version_info >= (3,11) and struct.calcsize('P') == 8 else 1)" 2>$null
                    if ($LASTEXITCODE -eq 0) { $python = $cand.Path; $pythonArgs = $cand.Args; break }
                }
                if ($python) { break }
                $winget = Get-Command 'winget.exe' -CommandType Application -ErrorAction SilentlyContinue
                if (-not $OfferPythonInstall -or $offeredPython -or -not $winget) { break }
                $offeredPython = $true
                $choice = Read-Host 'Python 3.11+ x64 is required. Install Python 3.12 for this user using Windows Package Manager? [y/N]'
                if ($choice -notmatch '^(y|yes)$') { break }
                & $winget.Source install --id Python.Python.3.12 --exact --source winget --scope user --architecture x64
                if ($LASTEXITCODE -ne 0) { throw 'Python installation did not complete. Install Python manually and rerun setup.' }
                # Scan again, including standard install folders even if this shell has an old PATH.
            } while (-not $python)
            if (-not $python) {
                $hint = if (Get-Command 'winget.exe' -CommandType Application -ErrorAction SilentlyContinue) { ' You can install it with: winget install --id Python.Python.3.12 -e --source winget --scope user --architecture x64' } else { '' }
                throw "Install 64-bit Python 3.11 or newer with the Python launcher or add python.exe to PATH.$hint Then rerun setup."
            }
            if ((Test-Path -LiteralPath $venvDir) -and $Repair -and -not (Test-ReparsePath $venvDir)) {
                Write-Warning 'Rebuilding broken .runtime\formats-env virtual environment.'
                Remove-Item -LiteralPath $venvDir -Recurse -Force
            }
        }
        $edge = Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe'
        $edgeX86 = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft\Edge\Application\msedge.exe'
        $edgeUser = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\Application\msedge.exe' } else { '' }
        if (-not ((Test-Path -LiteralPath $edge) -or (Test-Path -LiteralPath $edgeX86))) {
            if ($edgeUser -and (Test-Path -LiteralPath $edgeUser)) {
                Write-Warning 'Microsoft Edge appears to be a per-user install. Browser tools look for standard machine-wide Edge installations under Program Files.'
            } else {
                Write-Warning 'Microsoft Edge was not detected in standard install locations. Browser tools require Edge.'
            }
        }
    }
    if (-not (Test-Path -LiteralPath 'settings.json')) {
        $settings = Get-Content -LiteralPath 'docs/examples/settings.example.json' -Raw | ConvertFrom-Json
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
        $stream = [IO.File]::Open((Join-Path $installRoot 'settings.json'), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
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
    $marker = Join-Path $installRoot 'node_modules\.private-desktop-lock'
    $fingerprint = (Get-FileHash -LiteralPath 'package-lock.json').Hash
    $reuse = -not $Repair -and [IO.File]::Exists($marker) -and ([IO.File]::ReadAllText($marker).Trim() -ceq $fingerprint)
    if ($reuse) {
        & $node $npm ls --depth=0 --offline --include=dev *> $null
        $reuse = $LASTEXITCODE -eq 0
    }
    if (-not $reuse) {
        & $node $npm ci --include=dev --prefer-offline --ignore-scripts --no-fund --no-audit
        if ($LASTEXITCODE -ne 0) { throw 'Node dependency installation failed. Check network access and close running tools, then rerun setup.' }
        Optimize-NodePtyPrebuilds $installRoot
        [IO.File]::WriteAllText($marker,$fingerprint)
    } else {
        Optimize-NodePtyPrebuilds $installRoot
        Write-Host 'Reusing installed Node dependencies for this lockfile.'
    }

    & (Join-Path $installRoot 'scripts/Install-TunnelClient.ps1') -Repair:$Repair
    & (Join-Path $installRoot 'scripts/Install-Private-Desktop-Search.ps1') -Repair:$Repair

    $pipVersion = '26.3.1'
    $reqsPath = Join-Path $installRoot 'src\formats-requirements.txt'
    $reqsMarker = Join-Path $installRoot '.runtime\formats-env\.private-desktop-reqs'
    if (-not (Test-Path -LiteralPath $venv -PathType Leaf)) {
        & $python @pythonArgs -m venv $venvDir
        if ($LASTEXITCODE -ne 0) { throw 'Python virtual environment creation failed.' }
    }
    $pyVersion = (& $venv -I -c "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}.{sys.version_info[2]}')" 2>$null | Out-String).Trim()
    $reqsHash = (Get-FileHash -LiteralPath $reqsPath -Algorithm SHA256).Hash
    $reqsFingerprint = "$reqsHash|pip=$pipVersion|py=$pyVersion"
    $reusePy = -not $Repair -and [IO.File]::Exists($reqsMarker) -and ([IO.File]::ReadAllText($reqsMarker).Trim() -ceq $reqsFingerprint)
    if ($reusePy) {
        & $venv -m pip check *> $null
        $reusePy = $LASTEXITCODE -eq 0
    }
    if (-not $reusePy) {
        & $venv -m pip install --disable-pip-version-check --no-cache-dir "pip==$pipVersion"
        if ($LASTEXITCODE -ne 0) { throw 'Python installer upgrade failed.' }
        & $venv -m pip install --disable-pip-version-check --no-cache-dir -r $reqsPath
        if ($LASTEXITCODE -ne 0) { throw 'Python dependency installation failed.' }
        Optimize-FormatsVenv $installRoot
        [IO.File]::WriteAllText($reqsMarker,$reqsFingerprint)
    } else { Write-Host 'Reusing installed Python dependencies for this requirements file.' }

    & (Join-Path $installRoot 'scripts/Build-Private-PC-Helpers.ps1') -Force:$Repair
    & (Join-Path $installRoot 'scripts/Build-Private-Desktop-App.ps1') -CreateShortcuts:(-not $NoShortcuts) -UpdateStaleShortcuts:(-not $NoShortcuts) -Force:$Repair
    & (Join-Path $installRoot 'scripts/Check-Private-Desktop.ps1') -FullTests:$FullTests
    Write-Host 'Setup complete. Open Private Desktop.exe or the Private Desktop desktop shortcut.'
} finally {
    Pop-Location
    if ($peerHeld) { $peerMutex.ReleaseMutex() }
    $peerMutex.Dispose()
    if ($held) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
