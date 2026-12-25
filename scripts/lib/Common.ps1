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
function Optimize-NodePtyPrebuilds([string]$installRoot) {
    $prebuilds = Join-Path $installRoot 'node_modules\node-pty\prebuilds'
    if (-not (Test-Path -LiteralPath $prebuilds -PathType Container)) { return }
    # Private Desktop targets win32-x64 only; prune unused architectures and PDB symbols (~55 MB).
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
function Optimize-FormatsVenv([string]$installRoot) {
    $pipDir = Join-Path $installRoot '.runtime\formats-env\Lib\site-packages\pip'
    if (-not (Test-Path -LiteralPath $pipDir -PathType Container)) { return }
    # pip is rarely invoked after setup; prune its bytecode cache (~6 MB) while keeping runtime packages compiled.
    Get-ChildItem -LiteralPath $pipDir -Recurse -Directory -Filter '__pycache__' -ErrorAction SilentlyContinue | Where-Object {
        -not (Test-ReparsePath $_.FullName)
    } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
}
