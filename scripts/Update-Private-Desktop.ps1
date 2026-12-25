#Requires -Version 7.0
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$StageOnly,
    [switch]$ApplyStaged,
    [switch]$Apply,
    [switch]$Rollback,
    [switch]$Force,
    [switch]$IncludeSameVersion,
    [switch]$Reconnect,
    [switch]$RelaunchManager,
    [switch]$Json,
    [string]$SourceArchive,
    [int]$WaitPid = 0,
    [long]$WaitTicks = 0
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
. (Join-Path $PSScriptRoot 'lib\Common.ps1')
$repo = 'AntnyGamer/private-desktop'
$taskName = 'Private PC - reviewed connection'
$installRoot = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot)).TrimEnd('\')
$runtime = Join-Path $installRoot '.runtime'
$checkCachePath = Join-Path $runtime 'update-check.json'
$stagedManifestPath = Join-Path $runtime 'update-staged.json'
$statePath = Join-Path $runtime 'update-state.json'
$backupRoot = Join-Path $runtime 'update-backup'
$backupDir = Join-Path $backupRoot 'previous'
$backupMetaPath = Join-Path $backupDir 'backup-meta.json'
$lastErrorPath = Join-Path $runtime 'update-last-error.txt'
$managedDirs = @('src','scripts','windows','docs','test')
$managedFiles = @(
    'package.json','package-lock.json','tsconfig.json',
    'Start-Probe.ps1','Start-Private-PC-Peer.ps1','Start-Private-PC.cmd',
    'Setup-Private-Desktop.cmd','README.md','.gitattributes','.gitignore'
)
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$pwshExe = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'

function Write-Result($obj) {
    if ($Json) { [Console]::WriteLine(($obj | ConvertTo-Json -Depth 10 -Compress)) }
    else { $obj }
}
function Write-AtomicFile([string]$path, [string]$content) {
    $dir = [IO.Path]::GetDirectoryName($path)
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $temp = Join-Path $dir ('.update-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::WriteAllText($temp, $content, [Text.UTF8Encoding]::new($false))
        if ([IO.File]::Exists($path)) {
            if (Test-ReparsePath $path) { throw "Refusing to overwrite linked file: $path" }
            [IO.File]::Move($temp, $path, $true)
        } else { [IO.File]::Move($temp, $path) }
    } finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
}
function Write-Journal([string]$phase, [string]$targetVersion, [string]$detail = '') {
    $entry = @{ phase=$phase; version=$targetVersion; detail=$detail; updatedUtc=[DateTime]::UtcNow.ToString('o') }
    Write-AtomicFile $statePath ($entry | ConvertTo-Json -Compress)
}
function Get-CurrentVersion {
    $pkgPath = Join-Path $installRoot 'package.json'
    return ([IO.File]::ReadAllText($pkgPath) | ConvertFrom-Json).version
}
function Parse-SemVer([string]$raw) {
    $clean = $raw.Trim().TrimStart('v','V')
    if ($clean -notmatch '^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$') { return $null }
    return [pscustomobject]@{ Major=[int]$Matches[1]; Minor=[int]$Matches[2]; Patch=[int]$Matches[3]; Pre=[string]$Matches[4]; Raw=$clean }
}
function Compare-SemVer([string]$a, [string]$b) {
    $va = Parse-SemVer $a; $vb = Parse-SemVer $b
    if (-not $va -or -not $vb) { return [string]::Compare($a, $b, [StringComparison]::OrdinalIgnoreCase) }
    foreach ($k in @('Major','Minor','Patch')) {
        if ($va.$k -ne $vb.$k) { return $va.$k.CompareTo($vb.$k) }
    }
    if (-not $va.Pre -and $vb.Pre) { return 1 }
    if ($va.Pre -and -not $vb.Pre) { return -1 }
    return [string]::Compare($va.Pre, $vb.Pre, [StringComparison]::OrdinalIgnoreCase)
}
$allowedHosts = @('github.com','api.github.com','codeload.github.com','objects.githubusercontent.com','release-assets.githubusercontent.com')
function Assert-AllowedUrl([string]$url) {
    $uri = [Uri]$url
    if ($uri.Scheme -ne 'https' -or $uri.UserInfo -or ($uri.Port -ne 443 -and -not $uri.IsDefaultPort)) {
        throw "Update URL refused (HTTPS on GitHub required): $url"
    }
    if ($uri.Host -notin $allowedHosts) {
        throw "Update URL host is not permitted: $($uri.Host)"
    }
}
function Invoke-GitHubDownload([string]$url, [string]$outFile, [int]$timeoutSec = 120) {
    Assert-AllowedUrl $url
    $resp = Invoke-WebRequest -Uri $url -OutFile $outFile -TimeoutSec $timeoutSec -MaximumRedirection 3 -PassThru -Headers @{'User-Agent'="Private-Desktop-Updater/$(Get-CurrentVersion)"}
    $finalUri = $resp.BaseResponse.RequestMessage.RequestUri
    if ($finalUri) { Assert-AllowedUrl $finalUri.AbsoluteUri }
}
function Invoke-GitHubJson([string]$url, [int]$timeoutSec = 15, [switch]$Raw) {
    Assert-AllowedUrl $url
    $accept = if ($Raw) { 'application/vnd.github.raw+json' } else { 'application/vnd.github+json' }
    $headers = @{
        'Accept' = $accept
        'User-Agent' = "Private-Desktop-Updater/$(Get-CurrentVersion)"
        'X-GitHub-Api-Version' = '2022-11-28'
    }
    try {
        return Invoke-RestMethod -Uri $url -Headers $headers -TimeoutSec $timeoutSec -MaximumRedirection 3
    } catch {
        $resp = $_.Exception.Response
        if ($resp) {
            $code = [int]$resp.StatusCode
            if ($code -eq 404) { return $null }
            if ($code -eq 403 -or $code -eq 429) { throw "GitHub API rate limit reached (HTTP $code). Wait a few minutes and retry." }
            throw "GitHub update check failed with HTTP $code."
        }
        throw "Could not reach GitHub to check for updates. Check your internet connection and retry."
    }
}
function Get-UpdateInfo([bool]$useCache) {
    $current = Get-CurrentVersion
    if ($useCache -and [IO.File]::Exists($checkCachePath) -and -not (Test-ReparsePath $checkCachePath)) {
        try {
            $cached = [IO.File]::ReadAllText($checkCachePath) | ConvertFrom-Json
            $checked = [DateTime]::Parse([string]$cached.checkedUtc).ToUniversalTime()
            if (([DateTime]::UtcNow - $checked).TotalHours -lt 6 -and $cached.currentVersion -eq $current) {
                return $cached
            }
        } catch {}
    }
    $source = 'none'; $latest = $current; $downloadUrl = ''; $expectedSha256 = ''; $commitSha = ''; $releaseUrl = ''
    $release = Invoke-GitHubJson "https://api.github.com/repos/$repo/releases/latest"
    if ($release -and $release.tag_name) {
        $source = 'release'
        $latest = ([string]$release.tag_name).TrimStart('v','V')
        $releaseUrl = [string]$release.html_url
        $zipAsset = @($release.assets | Where-Object { $_.name -match '\.zip$' }) | Select-Object -First 1
        if ($zipAsset -and $zipAsset.browser_download_url) {
            $downloadUrl = [string]$zipAsset.browser_download_url
            if ($zipAsset.digest -match '^sha256:([0-9a-fA-F]{64})$') {
                $expectedSha256 = $Matches[1].ToLowerInvariant()
            } else {
                $shaAsset = @($release.assets | Where-Object { $_.name -eq "$($zipAsset.name).sha256" }) | Select-Object -First 1
                if ($shaAsset -and $shaAsset.browser_download_url) {
                    $tmpSha = Join-Path $runtime ('.update-sha-' + [Guid]::NewGuid().ToString('N') + '.tmp')
                    try {
                        Invoke-GitHubDownload ([string]$shaAsset.browser_download_url) $tmpSha 15
                        $shaText = [IO.File]::ReadAllText($tmpSha)
                        if ($shaText -match '([0-9a-fA-F]{64})') { $expectedSha256 = $Matches[1].ToLowerInvariant() }
                    } finally { if ([IO.File]::Exists($tmpSha)) { [IO.File]::Delete($tmpSha) } }
                }
            }
        } elseif ($release.zipball_url) {
            $downloadUrl = [string]$release.zipball_url
        }
    } else {
        $pkgRaw = Invoke-GitHubJson "https://api.github.com/repos/$repo/contents/package.json?ref=main" -Raw
        if ($pkgRaw) {
            $remotePkg = if ($pkgRaw -is [string]) { $pkgRaw | ConvertFrom-Json } else { $pkgRaw }
            if ($remotePkg.name -eq 'private-desktop' -and $remotePkg.version) {
                $source = 'main'
                $latest = [string]$remotePkg.version
                $commit = Invoke-GitHubJson "https://api.github.com/repos/$repo/commits/main"
                if ($commit -and $commit.sha -match '^[0-9a-f]{40}$') {
                    $commitSha = [string]$commit.sha
                    $downloadUrl = "https://codeload.github.com/$repo/zip/$commitSha"
                    $releaseUrl = "https://github.com/$repo/commit/$commitSha"
                } else {
                    $downloadUrl = "https://codeload.github.com/$repo/zip/refs/heads/main"
                    $releaseUrl = "https://github.com/$repo"
                }
            }
        }
    }
    $cmp = Compare-SemVer $latest $current
    $available = ($cmp -gt 0) -or ($IncludeSameVersion -and $cmp -eq 0 -and $downloadUrl)
    $info = [ordered]@{
        currentVersion = $current
        latestVersion = $latest
        updateAvailable = [bool]$available
        source = $source
        downloadUrl = $downloadUrl
        expectedSha256 = $expectedSha256
        commitSha = $commitSha
        releaseUrl = $releaseUrl
        rollbackAvailable = [IO.File]::Exists($backupMetaPath)
        rollbackVersion = if ([IO.File]::Exists($backupMetaPath)) { try { (Get-Content -LiteralPath $backupMetaPath -Raw | ConvertFrom-Json).version } catch { '' } } else { '' }
        checkedUtc = [DateTime]::UtcNow.ToString('o')
    }
    Write-AtomicFile $checkCachePath ($info | ConvertTo-Json -Depth 6)
    return [pscustomobject]$info
}
function Test-SafeArchiveEntry([string]$entryName) {
    $norm = $entryName.Replace('\','/')
    if (-not $norm -or $norm.StartsWith('/') -or $norm.Contains(':') -or $norm -match '[\x00-\x1f]') { return $false }
    $parts = $norm.Split('/', [StringSplitOptions]::RemoveEmptyEntries)
    $reserved = '^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)'
    foreach ($part in $parts) {
        if ($part -eq '.' -or $part -eq '..' -or $part -match '[. ]$' -or $part -match $reserved) { return $false }
    }
    return $true
}
function Expand-VerifiedZip([string]$zipPath, [string]$destDir) {
    $destFull = [IO.Path]::GetFullPath($destDir).TrimEnd('\') + '\'
    $zip = [IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        foreach ($entry in $zip.Entries) {
            if (-not (Test-SafeArchiveEntry $entry.FullName)) {
                throw "Update archive contains an unsafe entry path: $($entry.FullName)"
            }
            $unixType = (($entry.ExternalAttributes -shr 16) -band 0xF000)
            if ($unixType -eq 0xA000) {
                throw "Update archive contains a symbolic link entry: $($entry.FullName)"
            }
            $targetPath = [IO.Path]::GetFullPath((Join-Path $destDir $entry.FullName))
            if (-not $targetPath.StartsWith($destFull, [StringComparison]::OrdinalIgnoreCase)) {
                throw "Update archive entry escapes staging folder: $($entry.FullName)"
            }
            if ($entry.FullName.EndsWith('/') -or $entry.FullName.EndsWith('\')) {
                [IO.Directory]::CreateDirectory($targetPath) | Out-Null
                continue
            }
            $parent = [IO.Path]::GetDirectoryName($targetPath)
            if ($parent) { [IO.Directory]::CreateDirectory($parent) | Out-Null }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $targetPath, $false)
        }
    } finally { $zip.Dispose() }
}
function Find-PackageRoot([string]$extractDir) {
    $direct = Join-Path $extractDir 'package.json'
    if ([IO.File]::Exists($direct)) { return $extractDir }
    $sub = @(Get-ChildItem -LiteralPath $extractDir -Directory)
    if ($sub.Count -eq 1 -and [IO.File]::Exists((Join-Path $sub[0].FullName 'package.json'))) {
        return $sub[0].FullName
    }
    throw 'Update archive does not contain a valid Private Desktop package.json.'
}
function Invoke-StageUpdate([string]$archiveOverride, $info) {
    New-Item -ItemType Directory -Path $runtime -Force | Out-Null
    $stage = Join-Path $runtime ('update-stage-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    try {
        $zipPath = Join-Path $stage 'update.zip'
        if ($archiveOverride) {
            if (-not [IO.File]::Exists($archiveOverride)) { throw "Update archive not found: $archiveOverride" }
            [IO.File]::Copy((Resolve-Path -LiteralPath $archiveOverride).Path, $zipPath, $true)
        } else {
            if (-not $info -or -not $info.downloadUrl) { throw 'No downloadable update package is available.' }
            Assert-AllowedUrl ([string]$info.downloadUrl)
            try {
                Invoke-GitHubDownload ([string]$info.downloadUrl) $zipPath 120
            } catch {
                if ($_.Exception.Message -match 'Update URL (refused|host is not permitted)') { throw }
                throw 'Failed to download the update archive. Check your network connection and retry.'
            }
        }
        $actualHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($info -and $info.expectedSha256 -and ($actualHash -ine $info.expectedSha256)) {
            throw 'Downloaded update archive failed SHA-256 verification. Update aborted.'
        }
        $extractDir = Join-Path $stage 'extract'
        New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
        Expand-VerifiedZip $zipPath $extractDir
        $pkgRoot = Find-PackageRoot $extractDir
        $pkg = Get-Content -LiteralPath (Join-Path $pkgRoot 'package.json') -Raw | ConvertFrom-Json
        if ($pkg.name -ne 'private-desktop' -or -not (Parse-SemVer ([string]$pkg.version))) {
            throw 'Update archive does not identify a valid private-desktop release.'
        }
        foreach ($required in @('Start-Probe.ps1','package-lock.json','src\start.ts','scripts\Setup-Private-Desktop.ps1','windows\Manager.cs')) {
            if (-not [IO.File]::Exists((Join-Path $pkgRoot $required))) {
                throw "Update archive is missing required file: $required"
            }
        }
        $cur = Get-CurrentVersion
        if (-not $Force -and -not $IncludeSameVersion -and (Compare-SemVer ([string]$pkg.version) $cur) -le 0) {
            Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
            return [pscustomobject]@{ staged=$false; reason='up_to_date'; currentVersion=$cur; latestVersion=[string]$pkg.version }
        }
        $manifest = [ordered]@{
            stageDir = $stage
            packageRoot = $pkgRoot
            targetVersion = [string]$pkg.version
            currentVersion = $cur
            archiveSha256 = $actualHash
            verifiedChecksum = [bool]($info -and $info.expectedSha256)
            stagedUtc = [DateTime]::UtcNow.ToString('o')
        }
        Write-AtomicFile $stagedManifestPath ($manifest | ConvertTo-Json -Depth 6)
        # Clean older abandoned update stages after writing the new manifest.
        Get-ChildItem -LiteralPath $runtime -Directory -Filter 'update-stage-*' -ErrorAction SilentlyContinue | Where-Object {
            $_.FullName -ine $stage -and -not (Test-ReparsePath $_.FullName)
        } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        return [pscustomobject]$manifest
    } catch {
        if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
        throw
    }
}
function Get-OwnScheduledTask {
    $task = Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
    if ((Test-OwnTaskStrict $task $installRoot $identity $pwshExe).Status -eq 'own') { return $task }
    return $null
}
function Wait-ForProcessExit([int]$pidToWait, [long]$ticksToWait) {
    if ($pidToWait -le 0) { return }
    try {
        $p = [Diagnostics.Process]::GetProcessById($pidToWait)
        try {
            if ($ticksToWait -gt 0 -and $p.StartTime.ToUniversalTime().Ticks -ne $ticksToWait) { return }
            [void]$p.WaitForExit(15000)
        } finally { $p.Dispose() }
    } catch [ArgumentException] {}
}
function Stop-InstallationProcesses {
    $task = Get-OwnScheduledTask
    $wasRunning = [bool]($task -and $task.State -in @('Running','Queued'))
    if ($wasRunning) {
        Write-Host 'Stopping active Private Desktop connection for update...'
        Stop-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
        $until = [DateTime]::UtcNow.AddSeconds(15)
        do {
            Start-Sleep -Milliseconds 250
            $task = Get-OwnScheduledTask
        } while ($task -and $task.State -in @('Running','Queued') -and [DateTime]::UtcNow -lt $until)
        if ($task -and $task.State -in @('Running','Queued')) {
            throw 'The active Private Desktop connection did not stop in time.'
        }
    }
    $until = [DateTime]::UtcNow.AddSeconds(12)
    do {
        $holders = @(Get-ProcessesUsingDir $installRoot $PID)
        if ($holders.Count -gt 0) { Start-Sleep -Milliseconds 300 }
    } while ($holders.Count -gt 0 -and [DateTime]::UtcNow -lt $until)
    if ($holders.Count -gt 0) {
        $desc = ($holders | ForEach-Object { "$($_.ProcessName) (PID $($_.Id))" }) -join ', '
        throw "Files are locked by running processes inside this installation: $desc. Close them and retry."
    }
    return $wasRunning
}
function Copy-WithRetry([string]$src, [string]$dst) {
    $parent = [IO.Path]::GetDirectoryName($dst)
    if ($parent) { [IO.Directory]::CreateDirectory($parent) | Out-Null }
    for ($attempt = 1; $attempt -le 6; $attempt++) {
        try {
            if ([IO.File]::Exists($dst) -and (Test-ReparsePath $dst)) { throw "Refusing to overwrite linked file: $dst" }
            [IO.File]::Copy($src, $dst, $true)
            return
        } catch [IO.IOException] {
            if ($attempt -eq 6) { throw "File is locked and could not be updated: $dst" }
            Start-Sleep -Milliseconds (250 * $attempt)
        }
    }
}
function Sync-ManagedTree([string]$fromRoot, [string]$toRoot) {
    foreach ($file in $managedFiles) {
        $src = Join-Path $fromRoot $file
        if ([IO.File]::Exists($src)) { Copy-WithRetry $src (Join-Path $toRoot $file) }
    }
    foreach ($dir in $managedDirs) {
        $srcDir = Join-Path $fromRoot $dir
        if (-not [IO.Directory]::Exists($srcDir)) { continue }
        $dstDir = Join-Path $toRoot $dir
        if ([IO.Directory]::Exists($dstDir) -and (Test-ReparsePath $dstDir)) {
            throw "Refusing to modify linked directory: $dstDir"
        }
        [IO.Directory]::CreateDirectory($dstDir) | Out-Null
        $expectedRel = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        Get-ChildItem -LiteralPath $srcDir -Recurse -File | ForEach-Object {
            if (Test-ReparsePath $_.FullName) { return }
            $rel = $_.FullName.Substring($srcDir.Length).TrimStart('\')
            [void]$expectedRel.Add($rel)
            Copy-WithRetry $_.FullName (Join-Path $dstDir $rel)
        }
        # Remove obsolete managed files no longer present in the target tree.
        Get-ChildItem -LiteralPath $dstDir -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
            if (Test-ReparsePath $_.FullName) { return }
            $rel = $_.FullName.Substring($dstDir.Length).TrimStart('\')
            if (-not $expectedRel.Contains($rel)) {
                for ($attempt = 1; $attempt -le 4; $attempt++) {
                    try { [IO.File]::Delete($_.FullName); break }
                    catch [IO.IOException] { if ($attempt -eq 4) { break }; Start-Sleep -Milliseconds (150 * $attempt) }
                }
            }
        }
    }
}
function Save-RollbackBackup([string]$currentVer) {
    New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null
    $tempBackup = Join-Path $backupRoot ('staging-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempBackup -Force | Out-Null
    try {
        Sync-ManagedTree $installRoot $tempBackup
        foreach ($extra in @('Private Desktop.exe','.runtime\PrivatePC-v2.exe','.runtime\.manager-build-hash','.runtime\.helper-build-hash')) {
            $src = Join-Path $installRoot $extra
            if ([IO.File]::Exists($src)) { Copy-WithRetry $src (Join-Path $tempBackup $extra) }
        }
        $meta = [ordered]@{
            version = $currentVer
            createdUtc = [DateTime]::UtcNow.ToString('o')
        }
        Write-AtomicFile (Join-Path $tempBackup 'backup-meta.json') ($meta | ConvertTo-Json -Compress)
        $oldBackup = Join-Path $backupRoot ('old-' + [Guid]::NewGuid().ToString('N'))
        if ([IO.Directory]::Exists($backupDir)) { [IO.Directory]::Move($backupDir, $oldBackup) }
        [IO.Directory]::Move($tempBackup, $backupDir)
        if ([IO.Directory]::Exists($oldBackup)) { Remove-Item -LiteralPath $oldBackup -Recurse -Force -ErrorAction SilentlyContinue }
    } finally {
        if ([IO.Directory]::Exists($tempBackup)) { Remove-Item -LiteralPath $tempBackup -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
function Invoke-ConditionalBuildAndDeps {
    # Only reinstall unchanged runtimes/deps when their pinned version or lockfile changed.
    $nodeInstaller = Join-Path $installRoot 'scripts\Install-Private-Desktop-Node.ps1'
    & $nodeInstaller
    $nodeVer = '26.15.1'
    if ([IO.File]::Exists($nodeInstaller) -and ([IO.File]::ReadAllText($nodeInstaller) -match "\`$version\s*=\s*'([0-9]+\.[0-9]+\.[0-9]+)'")) {
        $nodeVer = $Matches[1]
    }
    $node = Join-Path $installRoot ".runtime\node-v$nodeVer\node.exe"
    $npm = Join-Path $installRoot ".runtime\node-v$nodeVer\node_modules\npm\bin\npm-cli.js"
    Push-Location -LiteralPath $installRoot
    try {
        $marker = Join-Path $installRoot 'node_modules\.private-desktop-lock'
        $lockHash = (Get-FileHash -LiteralPath (Join-Path $installRoot 'package-lock.json') -Algorithm SHA256).Hash
        $reuseNode = [IO.File]::Exists($marker) -and ([IO.File]::ReadAllText($marker).Trim() -ceq $lockHash)
        if ($reuseNode) {
            & $node $npm ls --depth=0 --offline --include=dev *> $null
            $reuseNode = $LASTEXITCODE -eq 0
        }
        if (-not $reuseNode) {
            Write-Host 'Updating Node dependencies (package-lock.json changed)...'
            & $node $npm ci --include=dev --prefer-offline --ignore-scripts --no-fund --no-audit
            if ($LASTEXITCODE -ne 0) { throw 'Node dependency update failed.' }
            Optimize-NodePtyPrebuilds $installRoot
            [IO.File]::WriteAllText($marker, $lockHash)
        } else {
            Optimize-NodePtyPrebuilds $installRoot
            Write-Host 'Node dependencies unchanged; skipping reinstall.'
        }

        & (Join-Path $installRoot 'scripts\Install-TunnelClient.ps1')
        & (Join-Path $installRoot 'scripts\Install-Private-Desktop-Search.ps1')

        $venv = Join-Path $installRoot '.runtime\formats-env\Scripts\python.exe'
        if ([IO.File]::Exists($venv)) {
            $setupScript = Join-Path $installRoot 'scripts\Setup-Private-Desktop.ps1'
            $pipVersion = '26.3.1'
            if ([IO.File]::Exists($setupScript) -and ([IO.File]::ReadAllText($setupScript) -match "\`$pipVersion\s*=\s*'([0-9]+\.[0-9]+\.[0-9]+)'")) {
                $pipVersion = $Matches[1]
            }
            $reqsPath = Join-Path $installRoot 'src\formats-requirements.txt'
            $reqsMarker = Join-Path $installRoot '.runtime\formats-env\.private-desktop-reqs'
            $pyVersion = (& $venv -I -c "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}.{sys.version_info[2]}')" 2>$null | Out-String).Trim()
            $reqsHash = (Get-FileHash -LiteralPath $reqsPath -Algorithm SHA256).Hash
            $reqsFingerprint = "$reqsHash|pip=$pipVersion|py=$pyVersion"
            $reusePy = [IO.File]::Exists($reqsMarker) -and ([IO.File]::ReadAllText($reqsMarker).Trim() -ceq $reqsFingerprint)
            if (-not $reusePy) {
                Write-Host 'Updating Python dependencies (requirements changed)...'
                & $venv -m pip install --disable-pip-version-check --no-cache-dir "pip==$pipVersion"
                if ($LASTEXITCODE -ne 0) { throw 'Python pip upgrade failed.' }
                & $venv -m pip install --disable-pip-version-check --no-cache-dir -r $reqsPath
                if ($LASTEXITCODE -ne 0) { throw 'Python dependency update failed.' }
                Optimize-FormatsVenv $installRoot
                [IO.File]::WriteAllText($reqsMarker, $reqsFingerprint)
            } else { Write-Host 'Python dependencies unchanged; skipping reinstall.' }
        }
        & (Join-Path $installRoot 'scripts\Build-Private-PC-Helpers.ps1')
        & (Join-Path $installRoot 'scripts\Build-Private-Desktop-App.ps1') -UpdateStaleShortcuts
        & (Join-Path $installRoot 'scripts\Check-Private-Desktop.ps1')
    } finally { Pop-Location }
}
function Restore-RollbackBackup {
    if (-not [IO.File]::Exists($backupMetaPath) -or (Test-ReparsePath $backupMetaPath)) { throw 'No rollback backup is available.' }
    $meta = Get-Content -LiteralPath $backupMetaPath -Raw | ConvertFrom-Json
    Write-Host "Rolling back to version $($meta.version)..."
    Sync-ManagedTree $backupDir $installRoot
    foreach ($extra in @('Private Desktop.exe','.runtime\PrivatePC-v2.exe','.runtime\.manager-build-hash','.runtime\.helper-build-hash')) {
        $src = Join-Path $backupDir $extra
        if ([IO.File]::Exists($src)) { Copy-WithRetry $src (Join-Path $installRoot $extra) }
    }
    return [string]$meta.version
}
function Start-ManagerIfRequested {
    if (-not $RelaunchManager) { return }
    $managerExe = Join-Path $installRoot 'Private Desktop.exe'
    if ([IO.File]::Exists($managerExe)) {
        Start-Process -FilePath $managerExe -WorkingDirectory $installRoot | Out-Null
    }
}

if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run updates as a standard, non-elevated Windows user.'
}

if ($CheckOnly) {
    $info = Get-UpdateInfo (-not $Force)
    Write-Result $info
    return
}

if ($StageOnly) {
    $info = if ($SourceArchive) { $null } else { Get-UpdateInfo $false }
    if (-not $SourceArchive -and -not $info.updateAvailable -and -not $Force) {
        Write-Result ([pscustomobject]@{ staged=$false; reason='up_to_date'; currentVersion=$info.currentVersion; latestVersion=$info.latestVersion })
        return
    }
    $staged = Invoke-StageUpdate $SourceArchive $info
    Write-Result $staged
    return
}

$hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($installRoot.ToLowerInvariant())))
$mutex = [Threading.Mutex]::new($false, "Local\PrivatePC-update-$hash")
$updateLock = $false
try {
    try { $updateLock = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $updateLock = $true }
    if (-not $updateLock) { throw 'Another Private Desktop update is already in progress.' }

    Wait-ForProcessExit $WaitPid $WaitTicks

    if ($Rollback) {
        $wasRunning = Stop-InstallationProcesses
        $restoredVer = Restore-RollbackBackup
        Invoke-ConditionalBuildAndDeps
        Write-Journal 'rolled_back' $restoredVer 'Manual rollback completed.'
        if (Test-Path -LiteralPath $lastErrorPath) { Remove-Item -LiteralPath $lastErrorPath -Force -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $checkCachePath) { Remove-Item -LiteralPath $checkCachePath -Force -ErrorAction SilentlyContinue }
        if ($wasRunning -or $Reconnect) {
            $t = Get-OwnScheduledTask
            if ($t -and $t.State -ne 'Disabled') { Start-ScheduledTask -TaskName $taskName -TaskPath '\' }
        }
        Write-Result ([pscustomobject]@{ ok=$true; action='rollback'; version=$restoredVer; reconnected=($wasRunning -or $Reconnect) })
        Start-ManagerIfRequested
        return
    }

    if ($ApplyStaged -or $Apply) {
        $manifest = $null
        if ($ApplyStaged) {
            if (-not [IO.File]::Exists($stagedManifestPath)) { throw 'No staged update found. Check for updates again.' }
            $manifest = [IO.File]::ReadAllText($stagedManifestPath) | ConvertFrom-Json
            if (-not $manifest.packageRoot -or -not [IO.Directory]::Exists($manifest.packageRoot)) {
                throw 'Staged update files are missing. Check for updates and retry.'
            }
        } else {
            $info = if ($SourceArchive) { $null } else { Get-UpdateInfo (-not $Force) }
            if (-not $SourceArchive -and -not $info.updateAvailable -and -not $Force) {
                Write-Result ([pscustomobject]@{ ok=$true; action='none'; reason='up_to_date'; version=$info.currentVersion })
                return
            }
            $manifest = Invoke-StageUpdate $SourceArchive $info
            if ($manifest.staged -eq $false) {
                Write-Result ([pscustomobject]@{ ok=$true; action='none'; reason=$manifest.reason; version=$manifest.currentVersion })
                return
            }
        }
        $wasRunning = $false
        $backupReady = $false
        $targetVer = [string]$manifest.targetVersion
        $prevVer = Get-CurrentVersion
        try {
            $wasRunning = Stop-InstallationProcesses
            Write-Journal 'backing_up' $targetVer
            Save-RollbackBackup $prevVer
            $backupReady = $true
            Write-Journal 'applying' $targetVer
            Sync-ManagedTree ([string]$manifest.packageRoot) $installRoot
            Write-Journal 'building' $targetVer
            Invoke-ConditionalBuildAndDeps
            Write-Journal 'complete' $targetVer "Updated from $prevVer to $targetVer."
            if (Test-Path -LiteralPath $lastErrorPath) { Remove-Item -LiteralPath $lastErrorPath -Force -ErrorAction SilentlyContinue }
            if (Test-Path -LiteralPath $stagedManifestPath) { Remove-Item -LiteralPath $stagedManifestPath -Force -ErrorAction SilentlyContinue }
            if ((Test-Path -LiteralPath $manifest.stageDir) -and -not (Test-ReparsePath $manifest.stageDir)) {
                Remove-Item -LiteralPath $manifest.stageDir -Recurse -Force -ErrorAction SilentlyContinue
            }
            if (Test-Path -LiteralPath $checkCachePath) { Remove-Item -LiteralPath $checkCachePath -Force -ErrorAction SilentlyContinue }
            if ($wasRunning -or $Reconnect) {
                $t = Get-OwnScheduledTask
                if ($t -and $t.State -ne 'Disabled') { Start-ScheduledTask -TaskName $taskName -TaskPath '\' }
            }
            Write-Result ([pscustomobject]@{ ok=$true; action='update'; previousVersion=$prevVer; version=$targetVer; reconnected=($wasRunning -or $Reconnect) })
            Start-ManagerIfRequested
            return
        } catch {
            $errMsg = $_.Exception.Message
            if ($backupReady) {
                try {
                    Restore-RollbackBackup | Out-Null
                    Invoke-ConditionalBuildAndDeps
                    Write-Journal 'rolled_back' $prevVer "Update to $targetVer failed and was rolled back: $errMsg"
                    Write-AtomicFile $lastErrorPath "Update to v$targetVer failed and was rolled back to v$prevVer. Reason: $errMsg"
                } catch {
                    $rbErr = $_.Exception.Message
                    Write-Journal 'failed' $targetVer "Update and rollback failed: $errMsg | Rollback error: $rbErr"
                    Write-AtomicFile $lastErrorPath "Update to v$targetVer failed and rollback encountered an error. Run Setup-Private-Desktop.cmd to repair. Reason: $errMsg"
                }
            } else {
                Write-Journal 'failed' $targetVer "Update failed before modifying files: $errMsg"
                Write-AtomicFile $lastErrorPath "Update to v$targetVer failed before modifying files: $errMsg"
            }
            if ($wasRunning -or $Reconnect) {
                $t = Get-OwnScheduledTask
                if ($t -and $t.State -ne 'Disabled') { Start-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue }
            }
            Start-ManagerIfRequested
            throw
        }
    }

    throw 'Specify -CheckOnly, -StageOnly, -ApplyStaged, -Apply, or -Rollback.'
} finally {
    if ($updateLock) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
