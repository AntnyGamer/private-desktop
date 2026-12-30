#Requires -Version 7.2
# Exercise the WinForms app and its real embedded controller with a disposable
# profile and local health server. Never call the machine's scheduled tasks.
$ErrorActionPreference = 'Stop'
$base = Split-Path $PSScriptRoot
$dir = Join-Path $base ('.runtime\manager-test-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -Type Directory -Path "$dir\.runtime\session-test" -Force
$sessionCreated = [DateTime]::UtcNow.AddMinutes(-1)
[IO.Directory]::SetCreationTimeUtc("$dir\.runtime\session-test",$sessionCreated)
$null = New-Item -Type Directory -Path "$dir\.runtime\session-test-new" -Force
[IO.Directory]::SetCreationTimeUtc("$dir\.runtime\session-test-new",$sessionCreated.AddSeconds(2))
try {
    foreach ($name in @('Start-Probe.ps1','.runtime\PrivatePC-v2.exe')) {
        [IO.File]::WriteAllText((Join-Path $dir $name),'')
    }
    $null = New-Item -Type Directory -Path "$dir\Workspace" -Force
    Copy-Item "$base\docs\examples\settings.example.json" "$dir\settings.json"
    Copy-Item "$base\package.json" "$dir\package.json"
    . (Join-Path $base 'scripts\lib\Common.ps1')
    $assets = @('private-desktop-plugin.zip','private-desktop-windows.zip','legacy.zip') | ForEach-Object { @{name=$_} }
    if ((Get-DesktopUpdateAsset $assets $true).name -ne 'private-desktop-windows.zip' -or
        (Get-DesktopUpdateAsset $assets $false).name -ne 'legacy.zip' -or
        (Get-DesktopUpdateAsset @($assets[0],$assets[2]) $true)) { throw 'Incorrect Windows update package selection.' }
    $nodeVer = Get-PinnedScriptVersion (Join-Path $base 'scripts\Install-Private-Desktop-Node.ps1') ''
    if (-not $nodeVer) { throw 'Could not determine pinned Node.js version.' }
    $null = New-Item -ItemType Directory -Path "$dir\.runtime\node-v$nodeVer" -Force
    $nodeSrc = Join-Path $base ".runtime\node-v$nodeVer\node.exe"
    if (-not (Test-Path -LiteralPath $nodeSrc -PathType Leaf)) {
        $sysNode = Get-Command node -ErrorAction SilentlyContinue
        if (-not $sysNode) { throw 'Node.js runtime unavailable for manager tests.' }
        $nodeSrc = $sysNode.Source
    }
    $nodeDst = "$dir\.runtime\node-v$nodeVer\node.exe"
    try {
        $null = New-Item -ItemType HardLink -Path $nodeDst -Target $nodeSrc -ErrorAction Stop
    } catch {
        Copy-Item $nodeSrc $nodeDst
    }
    $fixture = @'
function Read-Task([string]$name) {
    if ($root -cne $env:PRIVATE_MANAGER_FIXTURE) { throw 'Not the test installation.' }
    if (Test-Path "$root\unavailable") { throw 'Simulated status failure.' }
    $state = if (Test-Path "$root\started") { 'Running' } else { 'Ready' }
    return [pscustomobject]@{
        State=$state; Triggers=@()
        Actions=@(@{Execute=$exe; Arguments=('-NoLogo -NoProfile -File "' + $root + '\Start-Probe.ps1" -Desktop -Unattended')})
        Principal=[pscustomobject]@{UserId=$identity.Name;RunLevel='Limited';LogonType='Interactive'}
    }
}
function Get-Process {
    if (Test-Path "$root\started") {
        [pscustomobject]@{Path="$root\.runtime\PrivatePC-v2.exe";StartTime=[IO.Directory]::GetCreationTime("$root\.runtime\session-test").AddSeconds(-1)}
        [pscustomobject]@{Path="$root\.runtime\PrivatePC-v2.exe";StartTime=[IO.Directory]::GetCreationTime("$root\.runtime\session-test-new").AddSeconds(-1)}
    }
}
function Start-ScheduledTask { [IO.File]::AppendAllText("$root\started",'x') }
function Stop-ScheduledTask {
    if ($env:PRIVATE_MANAGER_ALLOW_STOP -ne '1') { throw 'Unexpected disconnect.' }
    if (Test-Path "$root\started") { Remove-Item -LiteralPath "$root\started" -Force }
}
function Register-ScheduledTask { throw 'Unexpected registration.' }
function Set-ScheduledTask { throw 'Unexpected registration change.' }
function Unregister-ScheduledTask { throw 'Unexpected removal.' }
'@
    $controller = [IO.File]::ReadAllText("$base\windows\Manager.ps1")
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($controller, [ref]$null, [ref]$parseErrors)
    if ($parseErrors.Count -gt 0) { throw "Manager.ps1 parse errors: $($parseErrors | Out-String)" }
    $readTaskFn = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Read-Task' }, $true)
    if (-not $readTaskFn) { throw 'Read-Task function not found in Manager.ps1.' }
    $controller = $controller.Remove($readTaskFn.Extent.StartOffset, $readTaskFn.Extent.EndOffset - $readTaskFn.Extent.StartOffset)
    [IO.File]::WriteAllText("$dir\Fixture.ps1",$fixture + [Environment]::NewLine + $controller)
    # Save while a different process holds the same lifetime mutex as a live host.
    $prior=[IO.File]::ReadAllText("$dir\settings.json")
    $cfg=$prior | ConvertFrom-Json -AsHashtable
    $cfg.root="Workspace"
    $cfg.autoDeleteVerifiedFiles=$true
    $digest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($dir.ToLowerInvariant())))
    $oldFixture=$env:PRIVATE_MANAGER_FIXTURE
    $env:PRIVATE_MANAGER_FIXTURE=$dir
    $lease=[Threading.Mutex]::new($true,"Local\PrivatePC-$digest")
    try {
        $validator=[Convert]::ToBase64String([IO.File]::ReadAllBytes("$base\src\settings-policy.ts"))
        $request=@{action="saveSettings";root=$dir;original=$prior;settings=$cfg;validator=$validator} | ConvertTo-Json -Depth 12 -Compress
        $saved=$request | & "$PSHOME\pwsh.exe" -NoProfile -NonInteractive -Command "& '$dir\Fixture.ps1'" | ConvertFrom-Json
        $isAdmin=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if($isAdmin){
            if($saved.ok -or $saved.error -notmatch 'normal, non-elevated Windows user'){throw "Elevated execution was not rejected. $($saved.error)"}
            Write-Host 'Passed elevated-execution refusal check.'
        }else{
            if(!$saved.ok -or !($saved.settings | ConvertFrom-Json).autoDeleteVerifiedFiles){throw "Connected settings save failed. $($saved.error)"}
            $stale=$request | & "$PSHOME\pwsh.exe" -NoProfile -NonInteractive -Command "& '$dir\Fixture.ps1'" | ConvertFrom-Json
            if($stale.ok -or $stale.error -notlike 'Settings changed*'){throw "Stale settings accepted."}
            Write-Host 'Passed connected settings save, persistence and stale-save checks.'
        }
    } finally { $lease.ReleaseMutex(); $lease.Dispose(); $env:PRIVATE_MANAGER_FIXTURE=$oldFixture }
    & {
        $ErrorActionPreference = 'Stop'
        $root = 'C:\Program Files\Private Desktop'
        $hostPath = Join-Path $root '.runtime\PrivatePC-v2.exe'
        $src = [IO.File]::ReadAllText("$base\windows\Manager.ps1")
        $parseErrors = $null
        $srcAst = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$parseErrors)
        if ($parseErrors.Count -gt 0) { throw "Manager.ps1 parse errors: $($parseErrors | Out-String)" }
        $remFn = $srcAst.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Remaining-Helpers' }, $true)
        if (-not $remFn) { throw 'Remaining-Helpers function not found.' }
        Invoke-Expression $remFn.Extent.Text
        function Get-Process {
            param($Name, $ErrorAction)
            [pscustomobject]@{ Id = 1; Path = $hostPath; HasExited = $false }
            [pscustomobject]@{ Id = 2; Path = $hostPath; HasExited = $false }
            [pscustomobject]@{ Id = 3; Path = $hostPath; HasExited = $false }
            [pscustomobject]@{ Id = 4; Path = $hostPath; HasExited = $false }
            [pscustomobject]@{ Id = 5; Path = $hostPath; HasExited = $false }
            [pscustomobject]@{ Id = 6; Path = $hostPath; HasExited = $false }
            [pscustomobject]@{ Id = 7; Path = $hostPath; HasExited = $false }
            [pscustomobject]@{ Id = 8; Path = $hostPath; HasExited = $true }
            [pscustomobject]@{ Id = 9; Path = $hostPath; HasExited = $false }
            [pscustomobject]@{ Path = $hostPath }
        }
        function Get-CimInstance {
            param($ClassName, $Filter, $ErrorAction)
            [pscustomobject]@{ ProcessId = 1; CommandLine = "`"$hostPath`" host" }
            [pscustomobject]@{ ProcessId = 2; CommandLine = "$hostPath host --flag" }
            [pscustomobject]@{ ProcessId = 3; CommandLine = "`"$hostPath`" public" }
            [pscustomobject]@{ ProcessId = 4; CommandLine = "`"$hostPath`" public host" }
            [pscustomobject]@{ ProcessId = 5; CommandLine = "`"$hostPath`" peer" }
            [pscustomobject]@{ ProcessId = 6; CommandLine = "`"$hostPath`" guard-stream" }
            [pscustomobject]@{ ProcessId = 7; CommandLine = "`"$hostPath`" hoster" }
            [pscustomobject]@{ ProcessId = 8; CommandLine = "`"$hostPath`" host" }
            [pscustomobject]@{ ProcessId = 9; CommandLine = "$hostPath.bak host" }
        }
        $got = @(Remaining-Helpers 'host')
        $ids = @($got | ForEach-Object { if ($_.PSObject.Properties['Id']) { [string]$_.Id } else { 'noid' } }) -join ','
        if ($ids -ne '1,2,noid') { throw "Unexpected Remaining-Helpers(host) match set: $ids" }
        $gotPub = @(Remaining-Helpers 'public')
        $pubIds = @($gotPub | ForEach-Object { if ($_.PSObject.Properties['Id']) { [string]$_.Id } else { 'noid' } }) -join ','
        if ($pubIds -ne '3,4') { throw "Unexpected Remaining-Helpers(public) match set: $pubIds" }
        Write-Host 'Passed Remaining-Helpers role filtering checks (AST-extracted).'
    }
    # Backend mutual-exclusion checks in Fixture.ps1 (Manager.ps1) and compiled Helper.cs.
    $isAdminNow = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdminNow) {
        $oldFix = $env:PRIVATE_MANAGER_FIXTURE
        $env:PRIVATE_MANAGER_FIXTURE = $dir
        try {
            $idFile = Join-Path $dir '.runtime\tunnel.id'
            $tid = 'tunnel_0123456789abcdef0123456789abcdef'
            [IO.File]::WriteAllText($idFile, $tid)
            $profileObj = @{ version=1; mode='review'; tunnel=$tid; key='disposable-local-test-value' }
            $sec = ConvertTo-SecureString -String ($profileObj | ConvertTo-Json -Compress) -AsPlainText -Force
            try { [IO.File]::WriteAllText((Join-Path $dir '.runtime\connection-profile.dpapi'), ($sec | ConvertFrom-SecureString)) } finally { $sec.Dispose() }
            $pubMutex = [Threading.Mutex]::new($true, "Local\PrivatePC-public-$digest")
            try {
                # Starting private tunnel while ChatGPT mutex is held must fail with clear message.
                $startBlocked = (@{action='start'; root=$dir} | ConvertTo-Json -Compress) | & "$PSHOME\pwsh.exe" -NoProfile -NonInteractive -Command "& '$dir\Fixture.ps1'" | ConvertFrom-Json
                if ($startBlocked.ok -or $startBlocked.error -ne $script:PrivateBlockedByChatGptMessage) {
                    throw "Expected private tunnel refusal while ChatGPT running. Got: $($startBlocked | ConvertTo-Json -Compress)"
                }
                # Save & connect (reconnect=true) must fail cleanly without overwriting saved profile or tunnel.id.
                $beforeProf = [IO.File]::ReadAllText((Join-Path $dir '.runtime\connection-profile.dpapi'))
                $badReconnect = (@{action='saveProfile'; root=$dir; tunnel='tunnel_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'; mode='routine'; key='disposable-other-test-value'; reconnect=$true; replaceRunning=$false} | ConvertTo-Json -Compress) | & "$PSHOME\pwsh.exe" -NoProfile -NonInteractive -Command "& '$dir\Fixture.ps1'" | ConvertFrom-Json
                if ($badReconnect.ok -or $badReconnect.error -ne $script:PrivateBlockedByChatGptMessage) {
                    throw "Expected saveProfile(reconnect=true) refusal while ChatGPT running. Got: $($badReconnect | ConvertTo-Json -Compress)"
                }
                if ([IO.File]::ReadAllText($idFile) -cne $tid -or [IO.File]::ReadAllText((Join-Path $dir '.runtime\connection-profile.dpapi')) -cne $beforeProf) {
                    throw 'Refused saveProfile(reconnect=true) modified saved profile or tunnel.id!'
                }
                # Saving profile WITHOUT reconnect must still succeed while ChatGPT is running.
                $saveOnly = (@{action='saveProfile'; root=$dir; tunnel=$tid; mode='routine'; key=''; reconnect=$false; replaceRunning=$false} | ConvertTo-Json -Compress) | & "$PSHOME\pwsh.exe" -NoProfile -NonInteractive -Command "& '$dir\Fixture.ps1'" | ConvertFrom-Json
                if (-not $saveOnly.ok -or -not $saveOnly.publicRunning) {
                    throw "Expected saveProfile(reconnect=false) to succeed with publicRunning=true. Got: $($saveOnly | ConvertTo-Json -Compress)"
                }
                Write-Host 'Passed Manager.ps1 private-blocked-by-ChatGPT checks.'
            } finally { $pubMutex.ReleaseMutex(); $pubMutex.Dispose() }

            # Starting ChatGPT tunnel while private tunnel mutex is held must fail with clear message.
            $privMutex = [Threading.Mutex]::new($true, "Local\PrivatePC-$digest")
            try {
                $pubBlocked = (@{action='checkStartPublic'; root=$dir} | ConvertTo-Json -Compress) | & "$PSHOME\pwsh.exe" -NoProfile -NonInteractive -Command "& '$dir\Fixture.ps1'" | ConvertFrom-Json
                if ($pubBlocked.ok -or $pubBlocked.error -ne $script:ChatGptBlockedByPrivateMessage) {
                    throw "Expected ChatGPT refusal while private tunnel running. Got: $($pubBlocked | ConvertTo-Json -Compress)"
                }
                Write-Host 'Passed Manager.ps1 ChatGPT-blocked-by-private checks.'
            } finally { $privMutex.ReleaseMutex(); $privMutex.Dispose() }

            # Compiled Helper.cs must enforce mutexes directly (exit codes 10 and 11).
            $cscHelper = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
            $helperExe = Join-Path $dir '.runtime\PrivatePC-v2.exe'
            & $cscHelper /nologo /target:exe /platform:x64 /optimize+ /r:System.Security.dll "/out:$helperExe" "$base\windows\Helper.cs" "$base\windows\Shared.cs"
            if ($LASTEXITCODE) { throw 'Helper.cs compilation failed during test.' }
            $pubMutex2 = [Threading.Mutex]::new($true, "Local\PrivatePC-public-$digest")
            try {
                $psi = [Diagnostics.ProcessStartInfo]::new($helperExe, 'host')
                $psi.UseShellExecute = $false; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
                $p = [Diagnostics.Process]::Start($psi)
                try {
                    $stderr = $p.StandardError.ReadToEnd()
                    $p.WaitForExit(5000) | Out-Null
                    if ($p.ExitCode -ne 11 -or $stderr.Trim() -ne $script:PrivateBlockedByChatGptMessage) {
                        throw "Helper.cs host did not refuse cleanly (code=$($p.ExitCode), stderr=$stderr)"
                    }
                } finally { $p.Dispose() }
            } finally { $pubMutex2.ReleaseMutex(); $pubMutex2.Dispose() }
            $privMutex2 = [Threading.Mutex]::new($true, "Local\PrivatePC-$digest")
            try {
                $psi = [Diagnostics.ProcessStartInfo]::new($helperExe, 'public')
                $psi.UseShellExecute = $false; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
                $p = [Diagnostics.Process]::Start($psi)
                try {
                    $stderr = $p.StandardError.ReadToEnd()
                    $p.WaitForExit(5000) | Out-Null
                    if ($p.ExitCode -ne 10 -or $stderr.Trim() -ne $script:ChatGptBlockedByPrivateMessage) {
                        throw "Helper.cs public did not refuse cleanly (code=$($p.ExitCode), stderr=$stderr)"
                    }
                } finally { $p.Dispose() }
            } finally { $privMutex2.ReleaseMutex(); $privMutex2.Dispose() }
            Write-Host 'Passed Helper.cs direct mutual-exclusion exit-code checks.'
            # Reset disposable profile and tunnel.id before running ManagerTests.cs UI suite.
            Remove-Item -LiteralPath $idFile -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath (Join-Path $dir '.runtime\connection-profile.dpapi') -Force -ErrorAction SilentlyContinue
        } finally { $env:PRIVATE_MANAGER_FIXTURE = $oldFix }
    }
    $csc = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    & $csc /nologo /target:exe /platform:x64 /main:ManagerTests /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Web.Extensions.dll /r:System.Security.dll "/out:$dir\test.exe" "/resource:$dir\Fixture.ps1,Manager.ps1" "/resource:$base\src\peer-policy.ts,peer-policy.ts" "$base\windows\Manager.cs" "$base\windows\Shared.cs" "$PSScriptRoot\ManagerTests.cs"
    if ($LASTEXITCODE) { throw 'Manager test compilation failed.' }
    if($isAdmin){
        Write-Host 'Skipped WinForms UI checks: Private Desktop intentionally refuses elevated sessions.'
        return
    }
    & "$dir\test.exe"
    if ($LASTEXITCODE) { throw 'Manager tests failed.' }
} finally {
    if ([IO.Path]::GetDirectoryName($dir) -eq (Join-Path $base '.runtime') -and (Split-Path $dir -Leaf) -match '^manager-test-[0-9a-f]{32}$') {
        Remove-Item -LiteralPath $dir -Recurse -Force
    }
}
