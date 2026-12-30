#Requires -Version 7.2
$script:PrivateBlockedByChatGptMessage = 'The private tunnel cannot start while the ChatGPT tunnel is running. Disconnect the ChatGPT tunnel first.'
$script:ChatGptBlockedByPrivateMessage = 'The ChatGPT tunnel cannot start while the private tunnel is running. Disconnect the private tunnel first.'

function Get-PrivateDesktopHash([string]$installRoot) {
    $norm = [IO.Path]::GetFullPath($installRoot).TrimEnd('\').ToLowerInvariant()
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($norm)))
}
function Test-NamedMutexHeld([string]$name) {
    $m = [Threading.Mutex]::new($false, $name)
    try {
        try { $free = $m.WaitOne(0) } catch [Threading.AbandonedMutexException] { $free = $true }
        if ($free) { try { $m.ReleaseMutex() } catch {}; return $false }
        return $true
    } finally { $m.Dispose() }
}
function Get-HelperProcessesByRole([string]$installRoot, [string]$role = 'host') {
    $hostPath = Join-Path ([IO.Path]::GetFullPath($installRoot).TrimEnd('\')) '.runtime\PrivatePC-v2.exe'
    $procs = @(Get-Process -Name 'PrivatePC-v2' -ErrorAction SilentlyContinue | Where-Object { $_.Path -ieq $hostPath })
    if (-not $procs.Count) { return @() }
    $cmdById = @{}
    try {
        foreach ($row in @(Get-CimInstance Win32_Process -Filter "Name = 'PrivatePC-v2.exe'" -ErrorAction Stop)) {
            $cmdById[[int]$row.ProcessId] = [string]$row.CommandLine
        }
    } catch {}
    $rolePattern = '(?i)^\s+' + [regex]::Escape($role) + '(?:\s|$)'
    $fallbackPattern = '(?i)^(?:"[^"]*"|\S+)\s+' + [regex]::Escape($role) + '(?:\s|$)'
    @($procs | Where-Object {
        if ($_.PSObject.Properties['HasExited'] -and $_.HasExited) { return $false }
        $procId = if ($_.PSObject.Properties['Id'] -and $null -ne $_.Id) { [int]$_.Id } else { $null }
        $rawCmd = if ($null -ne $procId -and $cmdById.ContainsKey($procId)) { $cmdById[$procId] } else { $null }
        if ($null -ne $rawCmd) {
            $cmd = $rawCmd.Trim()
            $exePrefix = if ($cmd.StartsWith('"' + $hostPath + '"', [StringComparison]::OrdinalIgnoreCase)) {
                $cmd.Substring($hostPath.Length + 2)
            } elseif ($cmd.StartsWith($hostPath, [StringComparison]::OrdinalIgnoreCase)) {
                $cmd.Substring($hostPath.Length)
            } else { $null }
            if ($null -ne $exePrefix) { $exePrefix -match $rolePattern }
            else { $cmd -match $fallbackPattern }
        } else {
            # Conservative match only for host helpers when command line cannot be inspected.
            $role -eq 'host'
        }
    })
}
function Test-ChatGptTunnelActive([string]$installRoot) {
    $hash = Get-PrivateDesktopHash $installRoot
    if (Test-NamedMutexHeld "Local\PrivatePC-public-$hash") { return $true }
    if (@(Get-HelperProcessesByRole $installRoot 'public').Count -gt 0) { return $true }
    $statePath = Join-Path ([IO.Path]::GetFullPath($installRoot).TrimEnd('\')) '.runtime\public-console.dpapi'
    if ([IO.File]::Exists($statePath) -and -not (Test-ReparsePath $statePath)) {
        try {
            $cipher = [IO.File]::ReadAllText($statePath).Trim()
            if ($cipher.Length -gt 0 -and $cipher.Length -le 16384) {
                $secure = $cipher | ConvertTo-SecureString
                try { $meta = ([Net.NetworkCredential]::new('', $secure).Password | ConvertFrom-Json -ErrorAction Stop) } finally { $secure.Dispose() }
                $nodePid = [int]$meta.pid
                if ($nodePid -gt 0) {
                    $proc = Get-Process -Id $nodePid -ErrorAction SilentlyContinue
                    if ($proc -and -not $proc.HasExited -and $proc.ProcessName -ieq 'node') {
                        $expectedNode = Resolve-RuntimeNodeExe $installRoot
                        if (-not $expectedNode -or -not $proc.Path -or $proc.Path -ieq $expectedNode) { return $true }
                    }
                }
            }
        } catch {}
    }
    return $false
}

function Get-DesktopUpdateAsset($assets, [bool]$publicBuild) {
    $assets | Where-Object {
        if ($publicBuild) { $_.name -eq 'private-desktop-windows.zip' }
        else { $_.name -match '\.zip$' -and $_.name -notin @('private-desktop-windows.zip','private-desktop-plugin.zip') }
    } | Select-Object -First 1
}

function Test-ReparsePath([string]$path) {
    try { return (([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) -ne 0) } catch { return $false }
}
function Get-ProcessesUsingDir([string]$dir, [int]$excludePid = 0) {
    $prefix = [IO.Path]::GetFullPath($dir).TrimEnd('\') + '\'
    return @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
        try { ($excludePid -eq 0 -or $_.Id -ne $excludePid) -and $_.Path -and $_.Path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) } catch { $false }
    })
}
function Remove-StaleRuntimeDirs([string]$runtimeDir, [string[]]$patterns, [int]$olderThanMinutes = 30) {
    if (-not (Test-Path -LiteralPath $runtimeDir -PathType Container)) { return }
    $cutoff = [DateTime]::UtcNow.AddMinutes(-$olderThanMinutes)
    foreach ($pattern in $patterns) {
        Get-ChildItem -LiteralPath $runtimeDir -Directory -Filter $pattern -ErrorAction SilentlyContinue | Where-Object {
            -not (Test-ReparsePath $_.FullName) -and $_.LastWriteTimeUtc -lt $cutoff
        } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    }
}
function Remove-StaleRuntimeFiles([string]$dir, [string[]]$patterns, [int]$olderThanMinutes = 30) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { return }
    $cutoff = [DateTime]::UtcNow.AddMinutes(-$olderThanMinutes)
    foreach ($pattern in $patterns) {
        Get-ChildItem -LiteralPath $dir -File -Filter $pattern -ErrorAction SilentlyContinue | Where-Object {
            -not (Test-ReparsePath $_.FullName) -and $_.LastWriteTimeUtc -lt $cutoff
        } | Remove-Item -Force -ErrorAction SilentlyContinue
    }
}
function Move-DirectoryAtomic([string]$runtimeDir, [string]$sourceDir, [string]$targetDir, [string]$brokenPrefix) {
    $broken = $null
    if (Test-Path -LiteralPath $targetDir) {
        $broken = Join-Path $runtimeDir ($brokenPrefix + '-' + [Guid]::NewGuid().ToString('N'))
        [IO.Directory]::Move($targetDir, $broken)
    }
    try {
        [IO.Directory]::Move($sourceDir, $targetDir)
    } catch {
        if ($broken -and (Test-Path -LiteralPath $broken) -and -not (Test-Path -LiteralPath $targetDir)) {
            [IO.Directory]::Move($broken, $targetDir)
            $broken = $null
        }
        throw
    }
    if ($broken -and (Test-Path -LiteralPath $broken)) {
        Remove-Item -LiteralPath $broken -Recurse -Force -ErrorAction SilentlyContinue
    }
}
function Get-TaskOwnerSid($task, [Security.Principal.WindowsIdentity]$identity) {
    $owner = [string]$task.Principal.UserId
    if ($owner -eq $identity.Name -or $owner -eq $identity.User.Value) { return $identity.User.Value }
    try { return ([Security.Principal.NTAccount]::new($owner)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { return $null }
}
function Test-OwnTaskStrict($task, [string]$installRoot, [Security.Principal.WindowsIdentity]$identity, [string]$pwshExe, [string]$scriptName = 'Start-Probe.ps1', [string]$extraArgs = ' -Desktop -Unattended') {
    if (-not $task) { return [pscustomobject]@{ Status='missing'; OtherDir='' } }
    $ownerSid = Get-TaskOwnerSid $task $identity
    if (-not $ownerSid) { return [pscustomobject]@{ Status='unknown_owner'; OtherDir='' } }
    if ($ownerSid -ne $identity.User.Value) { return [pscustomobject]@{ Status='other_user'; OtherDir='' } }
    if ($task.Actions.Count -ne 1 -or $task.Actions[0].Execute -ine $pwshExe -or $task.Principal.RunLevel -ne 'Limited' -or $task.Principal.LogonType -ne 'Interactive') {
        return [pscustomobject]@{ Status='invalid'; OtherDir='' }
    }
    $expected = '-NoLogo -NoProfile -File "' + [IO.Path]::Combine($installRoot, $scriptName) + '"' + $extraArgs
    if ($task.Actions[0].Arguments -ceq $expected) { return [pscustomobject]@{ Status='own'; OtherDir='' } }
    $regex = '^-NoLogo -NoProfile -File "(.+\\' + [regex]::Escape($scriptName) + ')"' + [regex]::Escape($extraArgs) + '$'
    if ($task.Actions[0].Arguments -cmatch $regex) {
        $otherDir = [IO.Path]::GetDirectoryName($Matches[1])
        $exists = [IO.Directory]::Exists($otherDir)
        return [pscustomobject]@{ Status=$(if ($exists) { 'other_live' } else { 'other_stale' }); OtherDir=$otherDir }
    }
    return [pscustomobject]@{ Status='invalid'; OtherDir='' }
}
function Remove-EmptyDirs([string]$rootDir) {
    if (-not (Test-Path -LiteralPath $rootDir -PathType Container) -or (Test-ReparsePath $rootDir)) { return }
    Get-ChildItem -LiteralPath $rootDir -Recurse -Directory -ErrorAction SilentlyContinue |
        Sort-Object { $_.FullName.Length } -Descending |
        ForEach-Object {
            if (-not (Test-ReparsePath $_.FullName) -and @(Get-ChildItem -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue).Count -eq 0) {
                Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
            }
        }
}
function Get-ProtectedStageDir([string]$runtimeDir, [int]$maxAgeHours = 24) {
    $manifestPath = Join-Path $runtimeDir 'update-staged.json'
    if (-not [IO.File]::Exists($manifestPath) -or (Test-ReparsePath $manifestPath)) { return '' }
    try {
        $manifest = [IO.File]::ReadAllText($manifestPath) | ConvertFrom-Json
        if (-not $manifest.stageDir -or -not $manifest.stagedUtc) { return '' }
        $stagedAt = [DateTime]::Parse([string]$manifest.stagedUtc).ToUniversalTime()
        if (([DateTime]::UtcNow - $stagedAt).TotalHours -gt $maxAgeHours) { return '' }
        $rtFull = [IO.Path]::GetFullPath($runtimeDir).TrimEnd('\') + '\'
        $stageFull = [IO.Path]::GetFullPath([string]$manifest.stageDir).TrimEnd('\')
        if ($stageFull.StartsWith($rtFull, [StringComparison]::OrdinalIgnoreCase)) { return $stageFull }
    } catch {}
    return ''
}
function Remove-StaleRuntimeArtifacts([string]$installRoot, [int]$olderThanMinutes = 30) {
    Remove-StaleRuntimeFiles $installRoot @('.manager-*.exe','.manager-*.tmp') $olderThanMinutes
    $runtime = Join-Path $installRoot '.runtime'
    if (-not (Test-Path -LiteralPath $runtime -PathType Container) -or (Test-ReparsePath $runtime)) { return }
    $cutoff = [DateTime]::UtcNow.AddMinutes(-$olderThanMinutes)
    Remove-StaleRuntimeDirs $runtime @('node-stage-*','node-broken-*','tunnel-install-*','tunnel-broken-*','search-install-*','search-broken-*','legacy-xls-*','manager-test-*') $olderThanMinutes
    $protectedStage = Get-ProtectedStageDir $runtime 24
    Get-ChildItem -LiteralPath $runtime -Directory -Filter 'update-stage-*' -ErrorAction SilentlyContinue | Where-Object {
        -not (Test-ReparsePath $_.FullName) -and $_.LastWriteTimeUtc -lt $cutoff -and
        (-not $protectedStage -or ([IO.Path]::GetFullPath($_.FullName).TrimEnd('\') -ine $protectedStage))
    } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    Remove-StaleRuntimeFiles $runtime @('settings-*.tmp','.manager-*.tmp','.update-*.tmp','.update-sha-*.tmp','.peer-start-*.err','helper-build-*.exe') $olderThanMinutes
    $backupRoot = Join-Path $runtime 'update-backup'
    if ((Test-Path -LiteralPath $backupRoot -PathType Container) -and -not (Test-ReparsePath $backupRoot)) {
        Get-ChildItem -LiteralPath $backupRoot -Directory -ErrorAction SilentlyContinue | Where-Object {
            -not (Test-ReparsePath $_.FullName) -and $_.Name -ine 'previous' -and
            $_.Name -match '^(?:staging|old)-' -and $_.LastWriteTimeUtc -lt $cutoff
        } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    }
}
function Get-PinnedScriptVersion([string]$scriptPath, [string]$fallback, [string]$variableName = 'version') {
    $escaped = [regex]::Escape($variableName)
    if ([IO.File]::Exists($scriptPath) -and ([IO.File]::ReadAllText($scriptPath) -match "\`$$escaped\s*=\s*'([0-9]+\.[0-9]+\.[0-9]+)'")) {
        return $Matches[1]
    }
    return $fallback
}
function Resolve-RuntimeNodeExe([string]$installRoot, [switch]$PinnedOnly) {
    $pinnedVer = Get-PinnedScriptVersion (Join-Path $installRoot 'scripts\Install-Private-Desktop-Node.ps1') ''
    $preferred = if ($pinnedVer) { Join-Path $installRoot ".runtime\node-v$pinnedVer\node.exe" } else { '' }
    if ($PinnedOnly) { return $preferred }
    if ($preferred -and (Test-Path -LiteralPath $preferred -PathType Leaf)) { return $preferred }
    $runtimeDir = Join-Path $installRoot '.runtime'
    return Get-ChildItem -LiteralPath $runtimeDir -Directory -Filter 'node-v*' -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^node-v\d+\.\d+\.\d+$' } |
        Sort-Object { [version]($_.Name.Substring(6)) } -Descending |
        ForEach-Object { Join-Path $_.FullName 'node.exe' } |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
        Select-Object -First 1
}
function Assert-StandardUser([string]$message = 'Run as a standard user.') {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ([Security.Principal.WindowsPrincipal]::new($id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw $message
    }
    return $id
}
function Assert-OwnTaskStrict([object]$check, [string]$repairHint = 'Rerun Setup-Private-Desktop.ps1 -Repair to recover the stale task.') {
    switch ($check.Status) {
        'unknown_owner' { throw 'Cannot confirm task ownership; no action taken.' }
        'other_user' { throw 'Task belongs to a different user; no action taken.' }
        'other_live' { throw "Task belongs to another live installation at: $($check.OtherDir). No action taken." }
        'other_stale' { throw "Task points to a missing installation folder: $($check.OtherDir). $repairHint" }
        'invalid' { throw 'Task does not match Private Desktop security requirements; no action taken.' }
    }
}
function Stop-TaskAndWait([string]$taskName, [int]$timeoutSeconds = 15, [string]$timeoutMessage = 'Task is still running; no second launch attempted.') {
    Stop-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
    $deadline = [DateTime]::UtcNow.AddSeconds($timeoutSeconds)
    do {
        Start-Sleep -Milliseconds 250
        $t = Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
    } while ($t -and $t.State -in @('Running','Queued') -and [DateTime]::UtcNow -lt $deadline)
    if ($t -and $t.State -in @('Running','Queued')) { throw $timeoutMessage }
    return $t
}
function Invoke-CscBuild {
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$Marker,
        [Parameter(Mandatory)][string[]]$HashPaths,
        [Parameter(Mandatory)][string]$TempDir,
        [Parameter(Mandatory)][string]$TempPrefix,
        [Parameter(Mandatory)][string[]]$CscArgs,
        [string]$Label = 'binary',
        [switch]$Force
    )
    $csc = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $cscInfo = [IO.FileInfo]::new($csc)
    $hashParts = foreach ($p in $HashPaths) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash }
    $hashParts += "$($cscInfo.Length):$($cscInfo.LastWriteTimeUtc.Ticks)"
    $fingerprint = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($hashParts -join '|'))))
    if (-not $Force -and (Test-Path -LiteralPath $Target -PathType Leaf) -and [IO.File]::Exists($Marker) -and ([IO.File]::ReadAllText($Marker).Trim() -ceq $fingerprint)) {
        Write-Host "$Label is already up to date."
        return $false
    }
    Get-ChildItem -LiteralPath $TempDir -File -Filter "$TempPrefix*.exe" -ErrorAction SilentlyContinue | Where-Object {
        $_.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddMinutes(-15)
    } | Remove-Item -Force -ErrorAction SilentlyContinue
    $temp = Join-Path $TempDir ($TempPrefix + [Guid]::NewGuid().ToString('N') + '.exe')
    try {
        & $csc ('/out:' + $temp) @CscArgs
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $temp -PathType Leaf)) {
            throw "Could not compile $Label."
        }
        $moved = $false
        for ($attempt = 1; $attempt -le 6 -and -not $moved; $attempt++) {
            try {
                if (Test-Path -LiteralPath $Target) { [IO.File]::Move($temp, $Target, $true) } else { [IO.File]::Move($temp, $Target) }
                $moved = $true
            } catch [IO.IOException] {
                if ($attempt -eq 6) { throw "Could not replace $Label because it is in use. Close the Private Desktop window and retry." }
                Start-Sleep -Milliseconds (250 * $attempt)
            }
        }
        [IO.File]::WriteAllText($Marker, $fingerprint)
        Write-Host "Built $Label."
        return $true
    } finally {
        if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
    }
}
function Remove-SupersededRuntimeDirs([string]$installRoot) {
    $runtime = Join-Path $installRoot '.runtime'
    if (-not (Test-Path -LiteralPath $runtime -PathType Container) -or (Test-ReparsePath $runtime)) { return }
    $scriptsDir = Join-Path $installRoot 'scripts'
    $pinnedNodeVer = Get-PinnedScriptVersion (Join-Path $scriptsDir 'Install-Private-Desktop-Node.ps1') ''
    $pinnedTunnelVer = Get-PinnedScriptVersion (Join-Path $scriptsDir 'Install-TunnelClient.ps1') ''
    $pinnedRipgrepVer = Get-PinnedScriptVersion (Join-Path $scriptsDir 'Install-Private-Desktop-Search.ps1') ''
    $pinnedNode = if ($pinnedNodeVer) { "node-v$pinnedNodeVer" } else { '' }
    $pinnedTunnel = if ($pinnedTunnelVer) { "tunnel-$pinnedTunnelVer" } else { '' }
    $pinnedRipgrep = if ($pinnedRipgrepVer) { "ripgrep-$pinnedRipgrepVer" } else { '' }
    $candidates = @(Get-ChildItem -LiteralPath $runtime -Directory -ErrorAction SilentlyContinue | Where-Object {
        -not (Test-ReparsePath $_.FullName) -and (
            ($pinnedNode -and $_.Name -match '^node-v\d+\.\d+\.\d+$' -and $_.Name -ine $pinnedNode) -or
            ($pinnedTunnel -and $_.Name -match '^tunnel-\d+\.\d+\.\d+$' -and $_.Name -ine $pinnedTunnel) -or
            ($pinnedRipgrep -and $_.Name -match '^ripgrep-\d+\.\d+\.\d+$' -and $_.Name -ine $pinnedRipgrep)
        )
    })
    foreach ($dir in $candidates) {
        if ((Get-ProcessesUsingDir $dir.FullName).Count -gt 0) { continue }
        Remove-Item -LiteralPath $dir.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
}
function Get-NodeDepsState([string]$markerPath, [string]$lockHash) {
    $raw = if ([IO.File]::Exists($markerPath) -and -not (Test-ReparsePath $markerPath)) { [IO.File]::ReadAllText($markerPath).Trim() } else { '' }
    $hashMatches = $false
    $recordedDev = $null
    if ($raw -ceq $lockHash) {
        $hashMatches = $true
        $recordedDev = 'legacy'
    } elseif ($raw -ceq "$lockHash|dev=0") {
        $hashMatches = $true
        $recordedDev = $false
    } elseif ($raw -ceq "$lockHash|dev=1") {
        $hashMatches = $true
        $recordedDev = $true
    }
    return [pscustomobject]@{ HashMatches = $hashMatches; RecordedDev = $recordedDev }
}
function Sync-NodeDependencies([string]$installRoot, [string]$nodeExe, [string]$npmCli, [bool]$includeDev, [switch]$Repair) {
    $lockPath = Join-Path $installRoot 'package-lock.json'
    $nodeModules = Join-Path $installRoot 'node_modules'
    $marker = Join-Path $nodeModules '.private-desktop-lock'
    $lockHash = (Get-FileHash -LiteralPath $lockPath -Algorithm SHA256).Hash
    $state = Get-NodeDepsState $marker $lockHash
    $modeFlag = if ($includeDev) { '--include=dev' } else { '--omit=dev' }
    $markerValue = "$lockHash|dev=$(if ($includeDev) { '1' } else { '0' })"
    $hasRuntimeTypes = [IO.File]::Exists((Join-Path $nodeModules 'playwright-core\types\types.d.ts')) -and
        [IO.File]::Exists((Join-Path $nodeModules 'zod\index.d.cts'))

    if (-not $Repair -and $state.HashMatches -and (
        (($state.RecordedDev -is [bool]) -and ($state.RecordedDev -eq $includeDev)) -or
        ($includeDev -and ('legacy' -ceq $state.RecordedDev))
    )) {
        & $nodeExe $npmCli ls --depth=0 --offline $modeFlag *> $null
        if ($LASTEXITCODE -eq 0 -and (-not $includeDev -or $hasRuntimeTypes)) {
            Optimize-NodeModules $installRoot -OmitTypes:(-not $includeDev)
            if ('legacy' -ceq $state.RecordedDev) { [IO.File]::WriteAllText($marker, $markerValue) }
            Write-Host 'Reusing installed Node dependencies for this lockfile.'
            return
        }
    }

    $synced = $false
    if (-not $Repair -and -not $includeDev -and $state.HashMatches -and ((($state.RecordedDev -is [bool]) -and $state.RecordedDev) -or ('legacy' -ceq $state.RecordedDev)) -and (Test-Path -LiteralPath $nodeModules -PathType Container)) {
        Write-Host 'Pruning TypeScript dev dependencies from runtime installation...'
        & $nodeExe $npmCli prune --omit=dev --offline --ignore-scripts --no-fund --no-audit
        if ($LASTEXITCODE -eq 0) {
            & $nodeExe $npmCli ls --depth=0 --offline --omit=dev *> $null
            $synced = $LASTEXITCODE -eq 0
        }
    } elseif (-not $Repair -and $includeDev -and $state.HashMatches -and $hasRuntimeTypes -and (Test-Path -LiteralPath $nodeModules -PathType Container)) {
        & $nodeExe $npmCli ls --depth=0 --offline --omit=dev *> $null
        if ($LASTEXITCODE -eq 0) {
            $rootPkg = Read-PackageJsonSafe $installRoot
            $lockJson = try { [IO.File]::ReadAllText($lockPath) | ConvertFrom-Json -AsHashtable } catch { $null }
            $specs = [Collections.Generic.List[string]]::new()
            if ($rootPkg -and $rootPkg.ContainsKey('devDependencies') -and $lockJson -and $lockJson.ContainsKey('packages')) {
                foreach ($depName in $rootPkg['devDependencies'].Keys) {
                    $lockEntry = $lockJson['packages']["node_modules/$depName"]
                    $pinned = if ($lockEntry) { [string]$lockEntry['version'] } else { '' }
                    if (-not $pinned) { $specs.Clear(); break }
                    $installedPkg = Read-PackageJsonSafe (Join-Path $nodeModules ($depName.Replace('/', '\')))
                    if (-not $installedPkg -or [string]$installedPkg['version'] -cne $pinned) {
                        $specs.Add("$depName@$pinned")
                    }
                }
            }
            if ($specs.Count -gt 0) {
                Write-Host "Installing missing/outdated dev dependencies ($($specs -join ', '))..."
                & $nodeExe $npmCli install --no-save --prefer-offline --ignore-scripts --no-fund --no-audit @specs
                if ($LASTEXITCODE -eq 0) {
                    & $nodeExe $npmCli ls --depth=0 --offline --include=dev *> $null
                    $synced = $LASTEXITCODE -eq 0
                }
            }
        }
    }

    if (-not $synced) {
        Write-Host "Installing Node dependencies ($modeFlag)..."
        & $nodeExe $npmCli ci $modeFlag --prefer-offline --ignore-scripts --no-fund --no-audit
        if ($LASTEXITCODE -ne 0) { throw 'Node dependency installation failed. Check network access and close running tools, then rerun setup.' }
    }
    Optimize-NodeModules $installRoot -OmitTypes:(-not $includeDev)
    [IO.File]::WriteAllText($marker, $markerValue)
}
function Test-PackageFieldTargetsPrefix($value, [string]$prefix) {
    if ($null -eq $value) { return $false }
    if ($value -is [string]) {
        $norm = $value.Replace('\', '/') -replace '^\./', ''
        return $norm.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
    }
    if ($value -is [System.Collections.IDictionary]) {
        foreach ($key in $value.Keys) {
            $k = [string]$key
            if ($k -notin @('types','import','require','default','node','module','browser')) { continue }
            if (Test-PackageFieldTargetsPrefix $value[$key] $prefix) { return $true }
        }
        return $false
    }
    if ($value -is [System.Collections.IEnumerable]) {
        foreach ($item in $value) {
            if (Test-PackageFieldTargetsPrefix $item $prefix) { return $true }
        }
    }
    return $false
}
function Collect-ExportConditionTargets($node, [string]$condition, [Collections.Generic.List[string]]$out) {
    if ($null -eq $node) { return }
    if ($node -is [string]) { $out.Add($node); return }
    if ($node -is [System.Collections.IDictionary]) {
        if ($node.ContainsKey($condition)) {
            Collect-ExportConditionTargets $node[$condition] $condition $out
        } elseif ($node.ContainsKey('default')) {
            Collect-ExportConditionTargets $node['default'] $condition $out
        }
        return
    }
    if ($node -is [System.Collections.IEnumerable]) {
        foreach ($item in $node) { Collect-ExportConditionTargets $item $condition $out }
    }
}
function Get-PackageImportTargets([hashtable]$pkg) {
    $targets = [Collections.Generic.List[string]]::new()
    if (-not $pkg.ContainsKey('exports')) { return $targets }
    $exp = $pkg['exports']
    if ($exp -is [System.Collections.IDictionary]) {
        $hasSubpaths = $false
        foreach ($k in $exp.Keys) {
            $ks = [string]$k
            if ($ks -eq '.' -or $ks.StartsWith('./')) { $hasSubpaths = $true; break }
        }
        if ($hasSubpaths) {
            foreach ($k in $exp.Keys) {
                if (([string]$k) -ceq './package.json') { continue }
                Collect-ExportConditionTargets $exp[$k] 'import' $targets
            }
        } else {
            Collect-ExportConditionTargets $exp 'import' $targets
        }
    } else {
        Collect-ExportConditionTargets $exp 'import' $targets
    }
    return $targets
}
function Test-PackageJsonReferencesPrefix([hashtable]$pkg, [string]$prefix) {
    foreach ($field in @('main','module','bin','browser')) {
        if ($pkg.ContainsKey($field) -and (Test-PackageFieldTargetsPrefix $pkg[$field] $prefix)) { return $true }
    }
    if ($pkg.ContainsKey('exports')) {
        $exp = $pkg['exports']
        if ($exp -is [System.Collections.IDictionary]) {
            foreach ($k in $exp.Keys) {
                $entry = $exp[$k]
                if ($entry -is [string]) {
                    if (Test-PackageFieldTargetsPrefix $entry $prefix) { return $true }
                } elseif ($entry -is [System.Collections.IDictionary]) {
                    foreach ($cond in $entry.Keys) {
                        $c = [string]$cond
                        # Ignore custom source-only conditions (e.g. @zod/source) that Node runtime never resolves.
                        if ($c -notin @('types','import','require','default','node','module','browser')) { continue }
                        if (Test-PackageFieldTargetsPrefix $entry[$cond] $prefix) { return $true }
                    }
                }
            }
        } elseif (Test-PackageFieldTargetsPrefix $exp $prefix) {
            return $true
        }
    }
    return $false
}
function Read-PackageJsonSafe([string]$pkgDir) {
    $pkgPath = Join-Path $pkgDir 'package.json'
    if (-not [IO.File]::Exists($pkgPath) -or (Test-ReparsePath $pkgPath)) { return $null }
    try { return ([IO.File]::ReadAllText($pkgPath) | ConvertFrom-Json -AsHashtable) } catch { return $null }
}
function Test-DirHasNoJsCode([string]$dir) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container) -or (Test-ReparsePath $dir)) { return $false }
    $jsHit = Get-ChildItem -LiteralPath $dir -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
        $_.Extension -in @('.js','.cjs','.mjs','.node','.dll','.exe','.wasm')
    } | Select-Object -First 1
    return $null -eq $jsHit
}
function Optimize-NodeModules([string]$installRoot, [switch]$OmitTypes) {
    $nodeModules = Join-Path $installRoot 'node_modules'
    if (-not (Test-Path -LiteralPath $nodeModules -PathType Container) -or (Test-ReparsePath $nodeModules)) { return }
    # Validate package metadata and structure before pruning; preserve uncertain files on unexpected updates.
    $rootPkg = Read-PackageJsonSafe $installRoot
    $rootIsEsm = $rootPkg -and ($rootPkg['type'] -ceq 'module')

    $ptyDir = Join-Path $nodeModules 'node-pty'
    if ((Test-Path -LiteralPath $ptyDir -PathType Container) -and -not (Test-ReparsePath $ptyDir)) {
        $prebuilds = Join-Path $ptyDir 'prebuilds'
        if ((Test-Path -LiteralPath $prebuilds -PathType Container) -and -not (Test-ReparsePath $prebuilds)) {
            Get-ChildItem -LiteralPath $prebuilds -Directory -ErrorAction SilentlyContinue | Where-Object {
                $_.Name -ine 'win32-x64' -and -not (Test-ReparsePath $_.FullName)
            } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
            $x64 = Join-Path $prebuilds 'win32-x64'
            if ((Test-Path -LiteralPath $x64 -PathType Container) -and -not (Test-ReparsePath $x64)) {
                Get-ChildItem -LiteralPath $x64 -Recurse -File -Filter '*.pdb' -ErrorAction SilentlyContinue | Where-Object {
                    -not (Test-ReparsePath $_.FullName)
                } | Remove-Item -Force -ErrorAction SilentlyContinue
            }
        }
        # Remove node-pty\build\Release\conpty only when prebuilds loader exists and SHA-256 twins match.
        $ptyUtils = Join-Path $ptyDir 'lib\utils.js'
        $buildConpty = Join-Path $ptyDir 'build\Release\conpty'
        $prebuildConpty = Join-Path $ptyDir 'prebuilds\win32-x64\conpty'
        if ([IO.File]::Exists($ptyUtils) -and (Select-String -LiteralPath $ptyUtils -Pattern 'prebuilds/' -Quiet) -and
            (Test-Path -LiteralPath $buildConpty -PathType Container) -and -not (Test-ReparsePath $buildConpty) -and
            (Test-Path -LiteralPath $prebuildConpty -PathType Container) -and -not (Test-ReparsePath $prebuildConpty)) {
            Get-ChildItem -LiteralPath $buildConpty -File -ErrorAction SilentlyContinue | ForEach-Object {
                if (Test-ReparsePath $_.FullName) { return }
                $twin = Join-Path $prebuildConpty $_.Name
                if ((Test-Path -LiteralPath $twin -PathType Leaf) -and -not (Test-ReparsePath $twin)) {
                    $h1 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
                    $h2 = (Get-FileHash -LiteralPath $twin -Algorithm SHA256).Hash
                    if ($h1 -ceq $h2) { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
                }
            }
            foreach ($dirToPrune in @($buildConpty, (Join-Path $ptyDir 'build\Release'), (Join-Path $ptyDir 'build'))) {
                if ((Test-Path -LiteralPath $dirToPrune -PathType Container) -and -not (Test-ReparsePath $dirToPrune) -and
                    @(Get-ChildItem -LiteralPath $dirToPrune -Force -ErrorAction SilentlyContinue).Count -eq 0) {
                    Remove-Item -LiteralPath $dirToPrune -Force -ErrorAction SilentlyContinue
                }
            }
        }
        $ptyIndex = Join-Path $ptyDir 'lib\index.js'
        if ([IO.File]::Exists($ptyIndex) -and -not (Select-String -LiteralPath $ptyIndex -Pattern 'src/|scripts/|\.test\.js' -Quiet)) {
            foreach ($unused in @('third_party','deps','src','scripts')) {
                $p = Join-Path $ptyDir $unused
                if ((Test-Path -LiteralPath $p -PathType Container) -and -not (Test-ReparsePath $p)) {
                    Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
            $gyp = Join-Path $ptyDir 'binding.gyp'
            if ((Test-Path -LiteralPath $gyp -PathType Leaf) -and -not (Test-ReparsePath $gyp)) {
                Remove-Item -LiteralPath $gyp -Force -ErrorAction SilentlyContinue
            }
            $ptyLib = Join-Path $ptyDir 'lib'
            if ((Test-Path -LiteralPath $ptyLib -PathType Container) -and -not (Test-ReparsePath $ptyLib)) {
                Get-ChildItem -LiteralPath $ptyLib -File -Filter '*.test.js' -ErrorAction SilentlyContinue | Where-Object {
                    -not (Test-ReparsePath $_.FullName)
                } | Remove-Item -Force -ErrorAction SilentlyContinue
            }
        }
        if ($OmitTypes) {
            $ptyTypings = Join-Path $ptyDir 'typings'
            if ((Test-Path -LiteralPath $ptyTypings -PathType Container) -and -not (Test-ReparsePath $ptyTypings)) {
                Remove-Item -LiteralPath $ptyTypings -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }

    $naaDir = Join-Path $nodeModules 'node-addon-api'
    if ((Test-Path -LiteralPath $naaDir -PathType Container) -and -not (Test-ReparsePath $naaDir) -and
        [IO.File]::Exists((Join-Path $naaDir 'package.json')) -and [IO.File]::Exists((Join-Path $naaDir 'index.js'))) {
        # Retain package.json, index.js, and LICENSE* so npm ls stays clean without build-time C++ headers.
        $naaTools = Join-Path $naaDir 'tools'
        if ((Test-Path -LiteralPath $naaTools -PathType Container) -and -not (Test-ReparsePath $naaTools)) {
            Remove-Item -LiteralPath $naaTools -Recurse -Force -ErrorAction SilentlyContinue
        }
        Get-ChildItem -LiteralPath $naaDir -File -ErrorAction SilentlyContinue | Where-Object {
            $_.Extension -in @('.h','.c','.gyp','.gypi') -and -not (Test-ReparsePath $_.FullName)
        } | Remove-Item -Force -ErrorAction SilentlyContinue
    }

    $pwDir = Join-Path $nodeModules 'playwright-core'
    if ((Test-Path -LiteralPath $pwDir -PathType Container) -and -not (Test-ReparsePath $pwDir) -and
        [IO.File]::Exists((Join-Path $pwDir 'lib\coreBundle.js'))) {
        $pwVite = Join-Path $pwDir 'lib\vite'
        if ((Test-Path -LiteralPath $pwVite -PathType Container) -and -not (Test-ReparsePath $pwVite)) {
            Remove-Item -LiteralPath $pwVite -Recurse -Force -ErrorAction SilentlyContinue
        }
        $pwSkills = Join-Path $pwDir 'lib\tools\skills'
        if (Test-DirHasNoJsCode $pwSkills) {
            Remove-Item -LiteralPath $pwSkills -Recurse -Force -ErrorAction SilentlyContinue
        }
        if ($IsWindows) {
            $xdgOpen = Join-Path $pwDir 'lib\xdg-open'
            if ((Test-Path -LiteralPath $xdgOpen -PathType Leaf) -and -not (Test-ReparsePath $xdgOpen)) {
                Remove-Item -LiteralPath $xdgOpen -Force -ErrorAction SilentlyContinue
            }
        }
        if ($OmitTypes) {
            $pwTypes = Join-Path $pwDir 'types'
            if ((Test-Path -LiteralPath $pwTypes -PathType Container) -and -not (Test-ReparsePath $pwTypes)) {
                Remove-Item -LiteralPath $pwTypes -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }

    # Metadata-driven pruning across all installed packages (reassessed automatically on updates).
    $pkgDirs = [Collections.Generic.List[string]]::new()
    Get-ChildItem -LiteralPath $nodeModules -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        if (Test-ReparsePath $_.FullName) { return }
        if ($_.Name.StartsWith('@')) {
            Get-ChildItem -LiteralPath $_.FullName -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                if (-not (Test-ReparsePath $_.FullName)) { $pkgDirs.Add($_.FullName) }
            }
        } else {
            $pkgDirs.Add($_.FullName)
        }
    }
    foreach ($dir in $pkgDirs) {
        $pkg = Read-PackageJsonSafe $dir
        $gh = Join-Path $dir '.github'
        if ((Test-Path -LiteralPath $gh -PathType Container) -and -not (Test-ReparsePath $gh)) {
            Remove-Item -LiteralPath $gh -Recurse -Force -ErrorAction SilentlyContinue
        }
        if (-not $pkg) { continue }
        # Remove unexported test directories when package.json does not point runtime fields into test/.
        $testDir = Join-Path $dir 'test'
        if ((Test-Path -LiteralPath $testDir -PathType Container) -and -not (Test-ReparsePath $testDir) -and
            -not (Test-PackageJsonReferencesPrefix $pkg 'test/')) {
            Remove-Item -LiteralPath $testDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        # Remove TypeScript-only src/ directories (e.g. zod's @zod/source) only when unreferenced by runtime fields
        # and containing no JS runtime code.
        $srcDir = Join-Path $dir 'src'
        if ((Test-Path -LiteralPath $srcDir -PathType Container) -and -not (Test-ReparsePath $srcDir) -and
            $pkg.ContainsKey('exports') -and -not (Test-PackageJsonReferencesPrefix $pkg 'src/') -and
            (Test-DirHasNoJsCode $srcDir)) {
            Remove-Item -LiteralPath $srcDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        # Remove unexported examples directories under dist/esm and dist/cjs.
        foreach ($exRel in @('dist\esm\examples','dist\cjs\examples')) {
            $exDir = Join-Path $dir $exRel
            $exPrefix = $exRel.Replace('\', '/') + '/'
            if ((Test-Path -LiteralPath $exDir -PathType Container) -and -not (Test-ReparsePath $exDir) -and
                -not (Test-PackageJsonReferencesPrefix $pkg $exPrefix)) {
                Remove-Item -LiteralPath $exDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        # On ESM runtime-only installs, remove redundant dist/cjs when exports resolve ESM imports outside dist/cjs
        # and at least one concrete ESM target exists on disk.
        if ($OmitTypes -and $rootIsEsm -and $pkg.ContainsKey('exports')) {
            $cjsDir = Join-Path $dir 'dist\cjs'
            if ((Test-Path -LiteralPath $cjsDir -PathType Container) -and -not (Test-ReparsePath $cjsDir)) {
                $importTargets = @(Get-PackageImportTargets $pkg | ForEach-Object { $_.Replace('\', '/') -replace '^\./', '' })
                $noneInCjs = $importTargets.Count -gt 0 -and -not ($importTargets | Where-Object { $_.StartsWith('dist/cjs/', [StringComparison]::OrdinalIgnoreCase) })
                $hasConcreteTarget = $false
                foreach ($t in $importTargets) {
                    if ($t.Contains('*')) { continue }
                    if ([IO.File]::Exists((Join-Path $dir ($t.Replace('/', '\'))))) { $hasConcreteTarget = $true; break }
                }
                if ($noneInCjs -and $hasConcreteTarget) {
                    Remove-Item -LiteralPath $cjsDir -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
            $typesDir = Join-Path $dir 'dist\types'
            if ((Test-Path -LiteralPath $typesDir -PathType Container) -and -not (Test-ReparsePath $typesDir)) {
                Remove-Item -LiteralPath $typesDir -Recurse -Force -ErrorAction SilentlyContinue
            }
            # Remove redundant sibling .cjs files inside pure-ESM packages when exports resolve import targets
            # exclusively outside .cjs and no .mjs/.js file in the package references .cjs.
            if ($pkg['type'] -ceq 'module') {
                $impTargets = @(Get-PackageImportTargets $pkg | ForEach-Object { $_.Replace('\', '/') -replace '^\./', '' })
                $hasNonCjsTarget = $false
                $impUsesCjs = $false
                foreach ($t in $impTargets) {
                    if ($t -match '\.cjs$') { $impUsesCjs = $true; break }
                    if (-not $t.Contains('*') -and [IO.File]::Exists((Join-Path $dir ($t.Replace('/', '\'))))) { $hasNonCjsTarget = $true }
                }
                if ($hasNonCjsTarget -and -not $impUsesCjs) {
                    $esmFiles = @(Get-ChildItem -LiteralPath $dir -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in @('.mjs','.js') -and -not (Test-ReparsePath $_.FullName) })
                    $refsCjs = $esmFiles.Count -gt 0 -and [bool](Select-String -LiteralPath $esmFiles.FullName -Pattern '\.cjs\b' -Quiet -ErrorAction SilentlyContinue)
                    if (-not $refsCjs) {
                        Get-ChildItem -LiteralPath $dir -Recurse -File -Filter '*.cjs' -ErrorAction SilentlyContinue | Where-Object {
                            -not (Test-ReparsePath $_.FullName)
                        } | Remove-Item -Force -ErrorAction SilentlyContinue
                    }
                }
            }
        }
    }
    # Prune zod/v3 legacy compat directory on runtime-only installs when nothing in src/ or sibling packages imports it.
    if ($OmitTypes) {
        $zodV3 = Join-Path $nodeModules 'zod\v3'
        if ((Test-Path -LiteralPath $zodV3 -PathType Container) -and -not (Test-ReparsePath $zodV3)) {
            $srcTs = @(Get-ChildItem -LiteralPath (Join-Path $installRoot 'src') -File -Filter '*.ts' -ErrorAction SilentlyContinue)
            $sibJs = @(Get-ChildItem -LiteralPath $nodeModules -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
                $_.Extension -in @('.js','.mjs','.cjs') -and -not $_.FullName.StartsWith((Join-Path $nodeModules 'zod') + '\', [StringComparison]::OrdinalIgnoreCase) -and -not (Test-ReparsePath $_.FullName)
            })
            $scanList = @($srcTs.FullName) + @($sibJs.FullName)
            $v3Used = $scanList.Count -gt 0 -and [bool](Select-String -LiteralPath $scanList -Pattern 'zod/v3' -Quiet -ErrorAction SilentlyContinue)
            if (-not $v3Used) {
                Remove-Item -LiteralPath $zodV3 -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }

    $docPattern = '^(?:README|CHANGELOG|HISTORY|CONTRIBUTING|SECURITY|MIGRATION|UPGRADE|AUTHORS|CODE_OF_CONDUCT)(?:[._-].*)?\.md$'
    Get-ChildItem -LiteralPath $nodeModules -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
        if (Test-ReparsePath $_.FullName) { return $false }
        if ($_.Extension -ieq '.map') { return $true }
        if ($OmitTypes -and $_.Name -match '\.d\.[cm]?ts$') { return $true }
        if ($_.Name -match $docPattern) { return $true }
        return $false
    } | Remove-Item -Force -ErrorAction SilentlyContinue
    if ($OmitTypes) {
        foreach ($dir in $pkgDirs) {
            $distDir = Join-Path $dir 'dist'
            if (Test-Path -LiteralPath $distDir -PathType Container) { Remove-EmptyDirs $distDir }
        }
    }
}
function Optimize-NodeRuntime([string]$nodeDir) {
    if (-not (Test-Path -LiteralPath $nodeDir -PathType Container) -or (Test-ReparsePath $nodeDir)) { return }
    foreach ($unused in @(
        (Join-Path $nodeDir 'node_modules\npm\docs'),
        (Join-Path $nodeDir 'node_modules\npm\man'),
        (Join-Path $nodeDir 'node_modules\corepack')
    )) {
        if ((Test-Path -LiteralPath $unused -PathType Container) -and -not (Test-ReparsePath $unused)) {
            Remove-Item -LiteralPath $unused -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    foreach ($unusedFile in @(
        (Join-Path $nodeDir 'CHANGELOG.md'),
        (Join-Path $nodeDir 'README.md')
    )) {
        if ((Test-Path -LiteralPath $unusedFile -PathType Leaf) -and -not (Test-ReparsePath $unusedFile)) {
            Remove-Item -LiteralPath $unusedFile -Force -ErrorAction SilentlyContinue
        }
    }
}
function Optimize-RipgrepDir([string]$ripgrepRoot) {
    if (-not (Test-Path -LiteralPath $ripgrepRoot -PathType Container) -or (Test-ReparsePath $ripgrepRoot)) { return }
    Get-ChildItem -LiteralPath $ripgrepRoot -Directory -Filter 'ripgrep-*-x86_64-pc-windows-msvc' -ErrorAction SilentlyContinue | ForEach-Object {
        if (Test-ReparsePath $_.FullName) { return }
        foreach ($unused in @((Join-Path $_.FullName 'complete'), (Join-Path $_.FullName 'doc'))) {
            if ((Test-Path -LiteralPath $unused -PathType Container) -and -not (Test-ReparsePath $unused)) {
                Remove-Item -LiteralPath $unused -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        $readme = Join-Path $_.FullName 'README.md'
        if ((Test-Path -LiteralPath $readme -PathType Leaf) -and -not (Test-ReparsePath $readme)) {
            Remove-Item -LiteralPath $readme -Force -ErrorAction SilentlyContinue
        }
    }
}
function Test-FormatsVenvPackages([string]$venvExe, [string]$reqsPath) {
    if (-not [IO.File]::Exists($venvExe) -or -not [IO.File]::Exists($reqsPath)) { return $false }
    $checker = @'
import importlib.metadata as meta, pathlib, re, sys
def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()
reqs_file = pathlib.Path(sys.argv[1])
installed = {norm(d.metadata["Name"]): d for d in meta.distributions() if d.metadata.get("Name")}
errors = []
for raw in reqs_file.read_text(encoding="utf-8-sig").splitlines():
    line = raw.split("#", 1)[0].strip()
    if not line:
        continue
    m = re.fullmatch(r"([A-Za-z0-9_.-]+)==([^\s;]+)", line)
    if not m:
        errors.append(f"Unsupported requirement line: {line}")
        continue
    name, ver = norm(m.group(1)), m.group(2)
    dist = installed.get(name)
    if not dist:
        errors.append(f"Missing package: {name}=={ver}")
    elif dist.version != ver:
        errors.append(f"Version mismatch for {name}: found {dist.version}, expected {ver}")
for name, dist in installed.items():
    for req in (dist.requires or []):
        if ";" in req:
            spec, marker = req.split(";", 1)
            if re.search(r"\bextra\s*==", marker):
                continue
            if re.search(r"python_version\s*<\s*['\"]3\.11['\"]", marker) and sys.version_info >= (3, 11):
                continue
            if re.search(r"sys_platform\s*!=\s*['\"]win32['\"]", marker) and sys.platform == "win32":
                continue
            if re.search(r"sys_platform\s*==\s*['\"](?:linux|darwin)['\"]", marker) and sys.platform == "win32":
                continue
            if re.search(r"platform_system\s*==\s*['\"](?:Linux|Darwin)['\"]", marker) and sys.platform == "win32":
                continue
        else:
            spec = req
        m = re.match(r"\s*([A-Za-z0-9_.-]+)", spec)
        if m and norm(m.group(1)) not in installed:
            errors.append(f"Missing dependency {m.group(1)} required by {name}")
if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)
'@
    & $venvExe -I -c $checker $reqsPath *> $null
    return $LASTEXITCODE -eq 0
}
function Sync-FormatsDependencies([string]$installRoot, [string]$venvExe, [string]$pipVersion, [switch]$Repair) {
    $reqsPath = Join-Path $installRoot 'src\formats-requirements.txt'
    $reqsMarker = Join-Path $installRoot '.runtime\formats-env\.private-desktop-reqs'
    $pyVersion = (& $venvExe -I -c "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}.{sys.version_info[2]}')" 2>$null | Out-String).Trim()
    $reqsHash = (Get-FileHash -LiteralPath $reqsPath -Algorithm SHA256).Hash
    $reqsFingerprint = "$reqsHash|pip=$pipVersion|py=$pyVersion"
    $reusePy = -not $Repair -and [IO.File]::Exists($reqsMarker) -and ([IO.File]::ReadAllText($reqsMarker).Trim() -ceq $reqsFingerprint)
    if ($reusePy) {
        $reusePy = Test-FormatsVenvPackages $venvExe $reqsPath
    }
    if (-not $reusePy) {
        Write-Host 'Installing Python document dependencies...'
        & $venvExe -I -c "import pip" 2>$null
        if ($LASTEXITCODE -ne 0) {
            & $venvExe -m ensurepip --default-pip
            if ($LASTEXITCODE -ne 0) { throw 'Python pip bootstrap failed.' }
        }
        $curPip = (& $venvExe -I -c "import importlib.metadata as m; print(m.version('pip'))" 2>$null | Out-String).Trim()
        if ($curPip -cne $pipVersion) {
            & $venvExe -m pip install --disable-pip-version-check --no-cache-dir "pip==$pipVersion"
            if ($LASTEXITCODE -ne 0) { throw 'Python installer upgrade failed.' }
        }
        & $venvExe -m pip install --disable-pip-version-check --no-cache-dir -r $reqsPath
        if ($LASTEXITCODE -ne 0) { throw 'Python dependency installation failed.' }
        & $venvExe -m pip check
        if ($LASTEXITCODE -ne 0) { throw 'Python dependency consistency check failed.' }
        Optimize-FormatsVenv $installRoot -SkipPackageCheck
        [IO.File]::WriteAllText($reqsMarker, $reqsFingerprint)
    } else {
        Optimize-FormatsVenv $installRoot -SkipPackageCheck
        Write-Host 'Reusing installed Python dependencies for this requirements file.'
    }
}
function Optimize-FormatsVenv([string]$installRoot, [switch]$KeepPip, [switch]$SkipPackageCheck) {
    $venvDir = Join-Path $installRoot '.runtime\formats-env'
    $venvExe = Join-Path $venvDir 'Scripts\python.exe'
    $sitePackages = Join-Path $venvDir 'Lib\site-packages'
    $reqsPath = Join-Path $installRoot 'src\formats-requirements.txt'
    if (-not (Test-Path -LiteralPath $sitePackages -PathType Container) -or (Test-ReparsePath $sitePackages)) { return }
    # Validate package structure and actual imports before pruning; preserve uncertain components on future updates.
    $docxApi = Join-Path $sitePackages 'docx\api.py'
    $docxDefault = Join-Path $sitePackages 'docx\templates\default.docx'
    $docxUnzipped = Join-Path $sitePackages 'docx\templates\default-docx-template'
    if ((Test-Path -LiteralPath $docxUnzipped -PathType Container) -and -not (Test-ReparsePath $docxUnzipped) -and
        [IO.File]::Exists($docxDefault) -and [IO.File]::Exists($docxApi) -and
        (Select-String -LiteralPath $docxApi -Pattern 'default\.docx' -Quiet) -and
        -not (Select-String -LiteralPath $docxApi -Pattern 'default-docx-template' -Quiet)) {
        Remove-Item -LiteralPath $docxUnzipped -Recurse -Force -ErrorAction SilentlyContinue
    }
    $darkGardenPfb = Join-Path $sitePackages 'reportlab\fonts\DarkGardenMK.pfb'
    $sfd = Join-Path $sitePackages 'reportlab\fonts\DarkGarden.sfd'
    if ((Test-Path -LiteralPath $sfd -PathType Leaf) -and -not (Test-ReparsePath $sfd) -and [IO.File]::Exists($darkGardenPfb)) {
        Remove-Item -LiteralPath $sfd -Force -ErrorAction SilentlyContinue
    }
    foreach ($unused in @(
        (Join-Path $sitePackages 'lxml\includes'),
        (Join-Path $sitePackages 'reportlab\graphics\samples'),
        (Join-Path $sitePackages 'olefile\doc'),
        (Join-Path $sitePackages 'pip\_vendor\certifi\tests')
    )) {
        if ((Test-Path -LiteralPath $unused -PathType Container) -and -not (Test-ReparsePath $unused)) {
            Remove-Item -LiteralPath $unused -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    # Prune optional lxml subpackages only when etree exists, at least one target exists, and nothing outside lxml imports them.
    $lxmlDir = Join-Path $sitePackages 'lxml'
    $lxmlEtree = @(Get-ChildItem -LiteralPath $lxmlDir -File -Filter 'etree*.pyd' -ErrorAction SilentlyContinue)
    $hasLxmlTargets = (Test-Path -LiteralPath (Join-Path $lxmlDir 'html') -PathType Container) -or
        (Test-Path -LiteralPath (Join-Path $lxmlDir 'isoschematron') -PathType Container) -or
        @(Get-ChildItem -LiteralPath $lxmlDir -File -Filter 'objectify*.pyd' -ErrorAction SilentlyContinue).Count -gt 0
    if ($lxmlEtree.Count -gt 0 -and $hasLxmlTargets -and -not (Test-ReparsePath $lxmlDir)) {
        $srcDir = Join-Path $installRoot 'src'
        $scanFiles = @(Get-ChildItem -LiteralPath $srcDir -File -Filter '*.py' -ErrorAction SilentlyContinue) +
            @(Get-ChildItem -LiteralPath $sitePackages -Recurse -File -Filter '*.py' -ErrorAction SilentlyContinue |
                Where-Object { -not $_.FullName.StartsWith($lxmlDir + '\', [StringComparison]::OrdinalIgnoreCase) })
        $lxmlRefs = if ($scanFiles.Count -gt 0) {
            Select-String -LiteralPath $scanFiles.FullName -Pattern 'lxml\.(html|objectify|isoschematron)|from\s+lxml\s+import\s+.*\b(html|objectify|isoschematron)\b' -ErrorAction SilentlyContinue
        } else { @() }
        $usedSubpkgs = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($hit in $lxmlRefs) {
            foreach ($name in @('html','objectify','isoschematron')) {
                if ($hit.Line -match "\b$name\b") { [void]$usedSubpkgs.Add($name) }
            }
        }
        foreach ($sub in @('html','isoschematron')) {
            $subDir = Join-Path $lxmlDir $sub
            if (-not $usedSubpkgs.Contains($sub) -and (Test-Path -LiteralPath $subDir -PathType Container) -and -not (Test-ReparsePath $subDir)) {
                Remove-Item -LiteralPath $subDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        if (-not $usedSubpkgs.Contains('objectify')) {
            Get-ChildItem -LiteralPath $lxmlDir -File -Filter 'objectify*.pyd' -ErrorAction SilentlyContinue | Where-Object {
                -not (Test-ReparsePath $_.FullName)
            } | Remove-Item -Force -ErrorAction SilentlyContinue
        }
    }
    Get-ChildItem -LiteralPath $sitePackages -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
        $_.Extension -in @('.h', '.pxi', '.pyx') -and -not (Test-ReparsePath $_.FullName)
    } | Remove-Item -Force -ErrorAction SilentlyContinue
    # Prune unused reportlab.graphics, reportlab.fonts, and optional PIL codec/font extensions when unreferenced.
    $srcPyFiles = @(Get-ChildItem -LiteralPath (Join-Path $installRoot 'src') -File -Filter '*.py' -ErrorAction SilentlyContinue)
    $rlDir = Join-Path $sitePackages 'reportlab'
    if ((Test-Path -LiteralPath (Join-Path $rlDir 'platypus') -PathType Container) -and -not (Test-ReparsePath $rlDir)) {
        $rlGraphics = Join-Path $rlDir 'graphics'
        if ((Test-Path -LiteralPath $rlGraphics -PathType Container) -and -not (Test-ReparsePath $rlGraphics)) {
            $rlCheck = @($srcPyFiles.FullName)
            foreach ($sub in @('platypus','pdfgen','pdfbase')) {
                $sp = Join-Path $rlDir $sub
                if (Test-Path -LiteralPath $sp -PathType Container) {
                    $rlCheck += @(Get-ChildItem -LiteralPath $sp -Recurse -File -Filter '*.py' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
                }
            }
            $gfxUsed = $rlCheck.Count -gt 0 -and [bool](Select-String -LiteralPath $rlCheck -Pattern 'reportlab\.graphics|from\s+reportlab\s+import\s+.*\bgraphics\b' -Quiet -ErrorAction SilentlyContinue)
            if (-not $gfxUsed) { Remove-Item -LiteralPath $rlGraphics -Recurse -Force -ErrorAction SilentlyContinue }
        }
        $rlFonts = Join-Path $rlDir 'fonts'
        if ((Test-Path -LiteralPath $rlFonts -PathType Container) -and -not (Test-ReparsePath $rlFonts) -and
            [IO.File]::Exists((Join-Path $rlDir 'pdfbase\_fontdata.py'))) {
            $fontsUsed = $srcPyFiles.Count -gt 0 -and [bool](Select-String -LiteralPath $srcPyFiles.FullName -Pattern 'TTFont|DarkGarden|Vera|reportlab\.fonts|from\s+reportlab\s+import\s+.*\bfonts\b' -Quiet -ErrorAction SilentlyContinue)
            if (-not $fontsUsed) { Remove-Item -LiteralPath $rlFonts -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }
    $pilDir = Join-Path $sitePackages 'PIL'
    if ((Test-Path -LiteralPath $pilDir -PathType Container) -and -not (Test-ReparsePath $pilDir) -and
        @(Get-ChildItem -LiteralPath $pilDir -File -Filter '_imaging.*.pyd' -ErrorAction SilentlyContinue).Count -gt 0) {
        if (-not ($srcPyFiles.Count -gt 0 -and [bool](Select-String -LiteralPath $srcPyFiles.FullName -Pattern '\b(ImageFont|ImageDraw|truetype)\b' -Quiet -ErrorAction SilentlyContinue))) {
            Get-ChildItem -LiteralPath $pilDir -File -Filter '_imagingft*.pyd' -ErrorAction SilentlyContinue | Where-Object { -not (Test-ReparsePath $_.FullName) } | Remove-Item -Force -ErrorAction SilentlyContinue
        }
        if (-not ($srcPyFiles.Count -gt 0 -and [bool](Select-String -LiteralPath $srcPyFiles.FullName -Pattern '\bImageCms\b' -Quiet -ErrorAction SilentlyContinue))) {
            Get-ChildItem -LiteralPath $pilDir -File -Filter '_imagingcms*.pyd' -ErrorAction SilentlyContinue | Where-Object { -not (Test-ReparsePath $_.FullName) } | Remove-Item -Force -ErrorAction SilentlyContinue
        }
    }
    $pipDir = Join-Path $sitePackages 'pip'
    if (Test-Path -LiteralPath $pipDir -PathType Container) {
        $canUninstallPip = $false
        if (-not $KeepPip -and [IO.File]::Exists($venvExe) -and ($SkipPackageCheck -or (Test-FormatsVenvPackages $venvExe $reqsPath))) {
            & $venvExe -I -c "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('ensurepip') is not None else 1)" 2>$null
            $canUninstallPip = $LASTEXITCODE -eq 0
        }
        if ($canUninstallPip) {
            try {
                & $venvExe -m pip uninstall -y pip --disable-pip-version-check *> $null
            } catch {}
        }
        if (Test-Path -LiteralPath $pipDir -PathType Container) {
            Get-ChildItem -LiteralPath $pipDir -Recurse -Directory -Filter '__pycache__' -ErrorAction SilentlyContinue | Where-Object {
                -not (Test-ReparsePath $_.FullName)
            } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
