#Requires -Version 7.0
# Shared helper functions for Private Desktop setup, runtime installers, updater, and startup scripts.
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
function Optimize-NodeModules([string]$installRoot) {
    $nodeModules = Join-Path $installRoot 'node_modules'
    if (-not (Test-Path -LiteralPath $nodeModules -PathType Container)) { return }
    # Private Desktop targets win32-x64 only; prune unused prebuilds, PDBs, build-time C++ sources,
    # unused Playwright UI bundles (trace viewer/HTML report/recorder), and JS/CSS source maps (~66 MB).
    $ptyDir = Join-Path $nodeModules 'node-pty'
    $prebuilds = Join-Path $ptyDir 'prebuilds'
    if (Test-Path -LiteralPath $prebuilds -PathType Container) {
        Get-ChildItem -LiteralPath $prebuilds -Directory -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -ine 'win32-x64' -and -not (Test-ReparsePath $_.FullName)
        } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        $x64 = Join-Path $prebuilds 'win32-x64'
        if (Test-Path -LiteralPath $x64 -PathType Container) {
            Get-ChildItem -LiteralPath $x64 -Recurse -File -Filter '*.pdb' -ErrorAction SilentlyContinue | Where-Object {
                -not (Test-ReparsePath $_.FullName)
            } | Remove-Item -Force -ErrorAction SilentlyContinue
        }
    }
    foreach ($unused in @(
        (Join-Path $ptyDir 'third_party'),
        (Join-Path $ptyDir 'deps'),
        (Join-Path $nodeModules 'playwright-core\lib\vite')
    )) {
        if ((Test-Path -LiteralPath $unused -PathType Container) -and -not (Test-ReparsePath $unused)) {
            Remove-Item -LiteralPath $unused -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    Get-ChildItem -LiteralPath $nodeModules -Recurse -File -Filter '*.map' -ErrorAction SilentlyContinue | Where-Object {
        -not (Test-ReparsePath $_.FullName)
    } | Remove-Item -Force -ErrorAction SilentlyContinue
}
function Optimize-FormatsVenv([string]$installRoot) {
    $sitePackages = Join-Path $installRoot '.runtime\formats-env\Lib\site-packages'
    if (-not (Test-Path -LiteralPath $sitePackages -PathType Container)) { return }
    # Prune pip bytecode (~6.1 MB) and build-time C/Cython headers (~1.5 MB) while keeping runtime packages compiled.
    $pipDir = Join-Path $sitePackages 'pip'
    if (Test-Path -LiteralPath $pipDir -PathType Container) {
        Get-ChildItem -LiteralPath $pipDir -Recurse -Directory -Filter '__pycache__' -ErrorAction SilentlyContinue | Where-Object {
            -not (Test-ReparsePath $_.FullName)
        } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    }
    $lxmlIncludes = Join-Path $sitePackages 'lxml\includes'
    if ((Test-Path -LiteralPath $lxmlIncludes -PathType Container) -and -not (Test-ReparsePath $lxmlIncludes)) {
        Remove-Item -LiteralPath $lxmlIncludes -Recurse -Force -ErrorAction SilentlyContinue
    }
    Get-ChildItem -LiteralPath $sitePackages -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
        $_.Extension -in @('.h', '.pxi', '.pyx') -and -not (Test-ReparsePath $_.FullName)
    } | Remove-Item -Force -ErrorAction SilentlyContinue
}
