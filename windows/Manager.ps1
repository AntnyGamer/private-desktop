if ($PSVersionTable.PSVersion -lt [version]'7.2') { throw 'PowerShell 7.2 or newer is required. Please upgrade PowerShell and try again.' }
# Embedded local-only controller. Requests are supplied via stdin, not arguments.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$taskName = 'Private PC - reviewed connection'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$exe = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
$script:msg = 'The operation could not be completed. Check the installation and try again.'
$script:msgPrivateBlocked = 'The private tunnel cannot start while the ChatGPT tunnel is running. Disconnect the ChatGPT tunnel first.'
$script:msgChatGptBlocked = 'The ChatGPT tunnel cannot start while the private tunnel is running. Disconnect the private tunnel first.'
function Fail([string]$message) { $script:msg = $message; throw [InvalidOperationException]::new('Manager operation refused.') }
function IsInstallation([string]$path) {
    if (-not $path -or $path -notmatch '^[A-Za-z]:\\' -or -not [IO.Directory]::Exists($path)) { return $false }
    foreach($file in @('Start-Probe.ps1','settings.json','package.json','.runtime\PrivatePC-v2.exe')) {
        if (-not [IO.File]::Exists([IO.Path]::Combine($path,$file))) { return $false }
    }
    try { return (([IO.File]::ReadAllText([IO.Path]::Combine($path,'package.json')) | ConvertFrom-Json).name -eq 'private-desktop') } catch { return $false }
}
$script:scheduleService = $null
function Read-Task([string]$name) {
    if ($null -eq $script:scheduleService) {
        $svc = New-Object -ComObject Schedule.Service
        $svc.Connect()
        $script:scheduleService = $svc
    }
    try { $task = $script:scheduleService.GetFolder('\').GetTask($name) }
    catch [Runtime.InteropServices.COMException] {
        if ($_.Exception.HResult -in @(-2147024894, -2147024893)) { return $null } # FILE/PATH_NOT_FOUND
        $script:scheduleService = $null
        $svc = New-Object -ComObject Schedule.Service
        $svc.Connect()
        $script:scheduleService = $svc
        try { $task = $script:scheduleService.GetFolder('\').GetTask($name) }
        catch [Runtime.InteropServices.COMException] {
            if ($_.Exception.HResult -in @(-2147024894, -2147024893)) { return $null }
            throw
        }
    }
    $state = switch ([int]$task.State) { 1 {'Disabled'} 2 {'Queued'} 3 {'Ready'} 4 {'Running'} default {'Unknown'} }
    $def = $task.Definition
    $actions = @()
    for ($i = 1; $i -le $def.Actions.Count; $i++) {
        $a = $def.Actions.Item($i)
        if ([int]$a.Type -eq 0) { $actions += @{Execute=[string]$a.Path; Arguments=[string]$a.Arguments} }
        else { $actions += @{Execute=''; Arguments=''} }
    }
    $triggers = @()
    for ($i = 1; $i -le $def.Triggers.Count; $i++) {
        $tr = $def.Triggers.Item($i)
        $kind = if ([int]$tr.Type -eq 9) { 'MSFT_TaskLogonTrigger' } else { 'Other' }
        $triggers += [pscustomobject]@{CimClass=[pscustomobject]@{CimClassName=$kind}}
    }
    $runLevel = switch ([int]$def.Principal.RunLevel) { 0 {'Limited'} 1 {'Highest'} default {'Unknown'} }
    $logonType = switch ([int]$def.Principal.LogonType) { 3 {'Interactive'} default {'Other'} }
    return [pscustomobject]@{
        State=$state; Triggers=$triggers; Actions=$actions
        Principal=[pscustomobject]@{UserId=[string]$def.Principal.UserId; RunLevel=$runLevel; LogonType=$logonType}
    }
}
function Get-OwnTask($preloaded = $null, [bool]$hasPreloaded = $false) {
    $t = if ($hasPreloaded) { $preloaded } else { Read-Task $taskName }
    if (-not $t) { return }
    $owner = $t.Principal.UserId
    if ($owner -ne $identity.Name -and $owner -ne $identity.User.Value) {
        try { $ownerSid = ([Security.Principal.NTAccount]::new($owner)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { Fail 'Cannot confirm the task owner.' }
        if ($ownerSid -ne $identity.User.Value) { Fail 'The startup task belongs to another user.' }
    }
    if ($t.Actions.Count -ne 1 -or $t.Actions[0].Execute -ine $exe -or
        $t.Principal.RunLevel -ne 'Limited' -or $t.Principal.LogonType -ne 'Interactive') {
        Fail 'The scheduled task does not match Private Desktop security requirements. No changes were made.'
    }
    $expected = '-NoLogo -NoProfile -File "' + [IO.Path]::Combine($root,'Start-Probe.ps1') + '" -Desktop -Unattended'
    if ($t.Actions[0].Arguments -cne $expected) {
        if ($t.Actions[0].Arguments -cmatch '^-NoLogo -NoProfile -File "(.+\\Start-Probe\.ps1)" -Desktop -Unattended$') {
            $otherDir = [IO.Path]::GetDirectoryName($Matches[1])
            if ([IO.Directory]::Exists($otherDir)) {
                Fail "The scheduled task belongs to another live installation at: $otherDir. No changes were made."
            }
            Fail "The scheduled task points to a missing folder: $otherDir. Run Setup-Private-Desktop.ps1 -Repair to recover it."
        }
        Fail 'The scheduled task does not belong to this installation. No changes were made.'
    }
    if (@($t.Triggers | Where-Object { $null -ne $_ }).Count -gt 1 -or (@($t.Triggers | Where-Object { $null -ne $_ }).Count -eq 1 -and $t.Triggers[0].CimClass.CimClassName -ne 'MSFT_TaskLogonTrigger')) { Fail 'The task has unexpected triggers.' }
    return $t
}
function Register-Connection([bool]$startup) {
    if ([IO.File]::Exists((Join-Path ([Environment]::GetFolderPath('Startup')) 'Private PC.lnk'))) { Fail 'Remove the legacy interactive startup shortcut first.' }
    $arguments = '-NoLogo -NoProfile -File "' + (Join-Path $root 'Start-Probe.ps1') + '" -Desktop -Unattended'
    $action = New-ScheduledTaskAction -Execute $exe -Argument $arguments -WorkingDirectory $root
    $principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
    $taskSettings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 5) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $options = @{TaskName=$taskName;TaskPath='\';Action=$action;Principal=$principal;Settings=$taskSettings;Description='Private Desktop: current-user saved reviewed connection'}
    if ($startup) { $options.Trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name }
    Register-ScheduledTask @options | Out-Null
}
function Test-NamedMutexHeld([string]$name) {
    $m = [Threading.Mutex]::new($false, $name)
    try {
        try { $free = $m.WaitOne(0) } catch [Threading.AbandonedMutexException] { $free = $true }
        if ($free) { try { $m.ReleaseMutex() } catch {}; return $false }
        return $true
    } finally { $m.Dispose() }
}
function Invoke-WithTunnelGate([scriptblock]$body) {
    $gate = [Threading.Mutex]::new($false, "Local\PrivatePC-tunnel-gate-$hash")
    $held = $false
    try {
        try { $held = $gate.WaitOne(8000) } catch [Threading.AbandonedMutexException] { $held = $true }
        if (-not $held) { Fail 'Another tunnel startup is already in progress. Try again in a moment.' }
        & $body
    } finally {
        if ($held) { try { $gate.ReleaseMutex() } catch {} }
        $gate.Dispose()
    }
}
function Remaining-Helpers([string]$role = 'host') {
    $hostPath = Join-Path $root '.runtime\PrivatePC-v2.exe'
    $procs = @(Get-Process -Name 'PrivatePC-v2' -ErrorAction SilentlyContinue | Where-Object { $_.Path -ieq $hostPath })
    if (-not $procs.Count) { return @() }
    # Ignore unrelated helper invocations (e.g., "peer" or "guard-stream") and filter by role.
    # Cache immutable command lines by PID + StartTimeUtc.Ticks to avoid polling WMI every cycle.
    if ($null -eq $script:helperCmdCache) { $script:helperCmdCache = @{} }
    $liveKeys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $needWmi = $false
    foreach ($p in $procs) {
        if ($p.PSObject.Properties['HasExited'] -and $p.HasExited) { continue }
        $hasId = $p.PSObject.Properties['Id'] -and $null -ne $p.Id
        $hasStart = $p.PSObject.Properties['StartTime'] -and $null -ne $p.StartTime
        if ($hasId -and $hasStart) {
            try {
                $key = "$($p.Id)|$($p.StartTime.ToUniversalTime().Ticks)"
                [void]$liveKeys.Add($key)
                if (-not $script:helperCmdCache.ContainsKey($key)) { $needWmi = $true }
            } catch { $needWmi = $true }
        } else {
            $needWmi = $true
        }
    }
    foreach ($oldKey in @($script:helperCmdCache.Keys)) {
        if (-not $liveKeys.Contains($oldKey)) { $script:helperCmdCache.Remove($oldKey) }
    }
    $cmdById = @{}
    if ($needWmi) {
        try {
            foreach ($row in @(Get-CimInstance Win32_Process -Filter "Name = 'PrivatePC-v2.exe'" -ErrorAction Stop)) {
                $cmdById[[int]$row.ProcessId] = [string]$row.CommandLine
            }
        } catch {}
    }
    $rolePattern = '(?i)^\s+' + [regex]::Escape($role) + '(?:\s|$)'
    $fallbackPattern = '(?i)^(?:"[^"]*"|\S+)\s+' + [regex]::Escape($role) + '(?:\s|$)'
    @($procs | Where-Object {
        if ($_.PSObject.Properties['HasExited'] -and $_.HasExited) { return $false }
        $procId = $null
        if ($_.PSObject.Properties['Id'] -and $null -ne $_.Id) { $procId = [int]$_.Id }
        $cacheKey = $null
        if ($null -ne $procId -and $_.PSObject.Properties['StartTime'] -and $null -ne $_.StartTime) {
            try { $cacheKey = "$procId|$($_.StartTime.ToUniversalTime().Ticks)" } catch {}
        }
        $rawCmd = $null
        if ($null -ne $cacheKey -and $script:helperCmdCache.ContainsKey($cacheKey)) {
            $rawCmd = $script:helperCmdCache[$cacheKey]
        } elseif ($null -ne $procId -and $cmdById.ContainsKey($procId)) {
            $rawCmd = $cmdById[$procId]
            if ($null -ne $cacheKey) { $script:helperCmdCache[$cacheKey] = $rawCmd }
        }
        if ($null -ne $rawCmd) {
            $cmd = $rawCmd.Trim()
            $exePrefix = if ($cmd.StartsWith('"' + $hostPath + '"', [StringComparison]::OrdinalIgnoreCase)) {
                $cmd.Substring($hostPath.Length + 2)
            } elseif ($cmd.StartsWith($hostPath, [StringComparison]::OrdinalIgnoreCase)) {
                $cmd.Substring($hostPath.Length)
            } else {
                $null
            }
            if ($null -ne $exePrefix) {
                $exePrefix -match $rolePattern
            } else {
                $cmd -match $fallbackPattern
            }
        } else {
            # Preserve test mocks and uninspectable processes as conservative matches for host only.
            $role -eq 'host'
        }
    })
}
function Test-PublicRunning {
    if (Test-NamedMutexHeld "Local\PrivatePC-public-$hash") { return $true }
    if (@(Remaining-Helpers 'public').Count -gt 0) { return $true }
    $statePath = Join-Path $runtime 'public-console.dpapi'
    if ([IO.File]::Exists($statePath) -and -not (([IO.File]::GetAttributes($statePath) -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
        try {
            $cipher = [IO.File]::ReadAllText($statePath).Trim()
            if ($cipher.Length -gt 0 -and $cipher.Length -le 16384) {
                $secure = $cipher | ConvertTo-SecureString
                try { $meta = ([Net.NetworkCredential]::new('', $secure).Password | ConvertFrom-Json -ErrorAction Stop) } finally { $secure.Dispose() }
                $nodePid = [int]$meta.pid
                if ($nodePid -gt 0) {
                    $proc = Get-Process -Id $nodePid -ErrorAction SilentlyContinue
                    if ($proc -and -not $proc.HasExited -and $proc.ProcessName -ieq 'node') {
                        $expectedNode = Get-RuntimeNodeExe
                        if (-not $expectedNode -or -not $proc.Path -or $proc.Path -ieq $expectedNode) { return $true }
                    }
                }
            }
        } catch {}
    }
    return $false
}
function Test-PrivateRunning($task) {
    if (Active-Task $task) { return $true }
    if (Test-NamedMutexHeld "Local\PrivatePC-$hash") { return $true }
    if (Test-NamedMutexHeld "Local\PrivatePC-host-$hash") { return $true }
    return (@(Remaining-Helpers 'host').Count -gt 0)
}
$script:publicLinksCache = @{}
function Get-HasPublicLinks {
    $storePath = Join-Path $runtime 'chatgpt.dpapi'
    $info = [IO.FileInfo]::new($storePath)
    if (-not $info.Exists -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $info.Length -eq 0 -or $info.Length -gt 16384) {
        $script:publicLinksCache.Remove($storePath)
        return $false
    }
    $stamp = "$($info.Length):$($info.LastWriteTimeUtc.Ticks)"
    $hit = $script:publicLinksCache[$storePath]
    if ($hit -and $hit.stamp -ceq $stamp) { return [bool]$hit.has }
    $has = $false
    try {
        $secure = [IO.File]::ReadAllText($storePath).Trim() | ConvertTo-SecureString
        try {
            $arr = @(([Net.NetworkCredential]::new('', $secure).Password | ConvertFrom-Json -ErrorAction Stop))
            $has = $arr.Count -gt 0
        } finally { $secure.Dispose() }
    } catch { $has = $false }
    $script:publicLinksCache[$storePath] = @{stamp=$stamp; has=$has}
    return $has
}
function Wait-Helpers {
    $until = [DateTime]::UtcNow.AddSeconds(5)
    do {
        $remaining = @(Remaining-Helpers)
        if ($remaining.Count) { Start-Sleep -Milliseconds 200 }
    } while ($remaining.Count -and [DateTime]::UtcNow -lt $until)
    if ($remaining.Count) { Fail 'A previous Private Desktop host is still running. Close its launcher before reconnecting.' }
}
function Acquire-Launcher {
    if ($script:locked) { return }
    try { $script:locked = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $script:locked = $true }
    if (-not $script:locked) { Fail 'A connection is running. Disconnect it before changing local configuration.' }
    Wait-Helpers
}
function Release-Launcher {
    if ($script:locked) { $mutex.ReleaseMutex(); $script:locked = $false }
}
function Active-Task($task) {
    return [bool]($task -and $task.State -in @('Running','Queued'))
}
function Stop-Connection {
    $t = Get-OwnTask
    if (Active-Task $t) {
        Stop-ScheduledTask -TaskName $taskName -TaskPath '\'
        $until = [DateTime]::UtcNow.AddSeconds(15)
        do { Start-Sleep -Milliseconds 250; $t = Get-OwnTask } while ((Active-Task $t) -and [DateTime]::UtcNow -lt $until)
        if (Active-Task $t) { Fail 'The connection task is still running.' }
    }
    $until = [DateTime]::UtcNow.AddSeconds(5)
    do {
        try { $script:locked = $mutex.WaitOne(250) } catch [Threading.AbandonedMutexException] { $script:locked = $true }
    } while (-not $script:locked -and [DateTime]::UtcNow -lt $until)
    if (-not $script:locked) { Fail 'A manual connection is still active. Close its own launcher window first.' }
    Wait-Helpers
}
function Start-Connection($preloaded = $null, [bool]$hasPreloaded = $false) {
    $t = $null
    # Fail immediately on conflict under the gate; only drain exiting host helpers outside the gate when unlocked.
    Invoke-WithTunnelGate {
        if (Test-PublicRunning) { Fail $script:msgPrivateBlocked }
    }
    if (-not (Test-NamedMutexHeld "Local\PrivatePC-$hash")) {
        Wait-Helpers
    }
    Invoke-WithTunnelGate {
        if (Test-PublicRunning) { Fail $script:msgPrivateBlocked }
        Acquire-Launcher
        $t = if ($hasPreloaded) { $preloaded } else { Get-OwnTask }
        if (Active-Task $t) { Release-Launcher; return }
        $p = Read-Profile
        if (-not $p) { Fail 'Save a connection profile before connecting.' }
        $p.key = $null
        if (-not [IO.File]::Exists($idPath) -or [IO.File]::ReadAllText($idPath).Trim() -cne $p.tunnel) {
            Fail 'The tunnel ID changed. Save the correct profile before connecting.'
        }
        if (-not $t) { Register-Connection $false; $t = Get-OwnTask }
        if (-not $t) { Fail 'Windows could not register the connection task.' }
        if ($t.State -eq 'Disabled') { Fail 'The Windows task is disabled. Enable it in Task Scheduler.' }
        Release-Launcher
        Start-ScheduledTask -TaskName $taskName -TaskPath '\'
        $script:started = $true
    }
}
function Read-Profile {
    if (-not [IO.File]::Exists($profilePath)) { return $null }
    try {
        $secure = [IO.File]::ReadAllText($profilePath).Trim() | ConvertTo-SecureString
        try { $p = ([Net.NetworkCredential]::new('', $secure).Password | ConvertFrom-Json -ErrorAction Stop) } finally { $secure.Dispose() }
        if ($p.version -ne 1 -or $p.mode -cnotin @('review','routine','unrestricted') -or $p.tunnel -cnotmatch '^tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}$' -or [string]::IsNullOrWhiteSpace($p.key)) { throw 'Invalid profile.' }
        if ($p.key -match '\s|^sk-admin-') { throw 'Invalid runtime key.' }
        return $p
    } catch { Fail 'The saved profile could not be opened. Enter a new runtime key to replace it.' }
}
function Write-Atomic([string]$path, [string]$value) {
    $temp = Join-Path ([IO.Path]::GetDirectoryName($path)) ('.manager-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    try {
        $stream = [IO.File]::Open($temp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $writer = [IO.StreamWriter]::new($stream,[Text.UTF8Encoding]::new($false)); try { $writer.Write($value) } finally { $writer.Dispose() } } finally { $stream.Dispose() }
        if ([IO.File]::Exists($path)) {
            if (([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { Fail 'A configuration file is linked.' }
            for ($attempt = 1; $attempt -le 4; $attempt++) {
                try { [IO.File]::Move($temp,$path,$true); break }
                catch [IO.IOException] { if ($attempt -eq 4) { throw }; Start-Sleep -Milliseconds (75 * $attempt) }
            }
        } else { [IO.File]::Move($temp,$path) }
    } finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
}
$script:healthClient = $null
function Test-LocalReady([string]$session) {
    # Each restart uses a new endpoint. Never fall back to an older attempt.
    try {
        $file = Get-ChildItem -LiteralPath $session -File -Filter 'health-*.url' |
            Where-Object Name -CMatch '^health-[1-9][0-9]{0,8}\.url$' |
            Sort-Object { [int]$_.BaseName.Substring(7) } -Descending | Select-Object -First 1
        if (-not $file -or $file.Length -gt 128 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $false }
        $address = [IO.File]::ReadAllText($file.FullName).Trim()
        if ($address -cnotmatch '^http://127\.0\.0\.1:([1-9][0-9]{0,4})$' -or [int]$Matches[1] -gt 65535) { return $false }
        if ($null -eq $script:healthClient) {
            $handler = [Net.Http.HttpClientHandler]::new()
            $handler.AllowAutoRedirect = $false
            $handler.UseProxy = $false
            $script:healthClient = [Net.Http.HttpClient]::new($handler)
            $script:healthClient.Timeout = [TimeSpan]::FromMilliseconds(1500)
        }
        $reply = $script:healthClient.GetAsync("$address/readyz",[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        try { return $reply.IsSuccessStatusCode } finally { $reply.Dispose() }
    } catch { return $false }
}
$script:profileMetaCache = @{}
$script:versionCache = @{}
$script:settingsCache = @{}
$script:latestLogCache = @{stamp=''; path=''; at=[DateTime]::MinValue}
function Get-CachedSettings([string]$path) {
    $info = [IO.FileInfo]::new($path)
    $stamp = "$($info.Length):$($info.LastWriteTimeUtc.Ticks)"
    $hit = $script:settingsCache[$path]
    if ($hit -and $hit.stamp -ceq $stamp) { return $hit.text }
    $text = [IO.File]::ReadAllText($path)
    $script:settingsCache[$path] = @{stamp=$stamp; text=$text}
    return $text
}
function Get-CachedFileValue([string]$path, [scriptblock]$parse) {
    if ($null -eq $script:updateMetaCache) { $script:updateMetaCache = @{} }
    $info = [IO.FileInfo]::new($path)
    if (-not $info.Exists -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        $script:updateMetaCache.Remove($path)
        return $null
    }
    $stamp = "$($info.Length):$($info.LastWriteTimeUtc.Ticks)"
    $hit = $script:updateMetaCache[$path]
    if ($hit -and $hit.stamp -ceq $stamp) { return $hit.value }
    $value = & $parse ([IO.File]::ReadAllText($path))
    $script:updateMetaCache[$path] = @{stamp=$stamp; value=$value}
    return $value
}
function Get-UpdateMeta([string]$runtimeDir, [string]$currentVer) {
    $meta = @{updateAvailable=$false; latestVersion=''; rollbackAvailable=$false; rollbackVersion=''; lastUpdateError=''; interruptedUpdate=$false}
    try {
        $bm = Get-CachedFileValue (Join-Path $runtimeDir 'update-backup\previous\backup-meta.json') { param($raw) $raw | ConvertFrom-Json }
        if ($null -ne $bm) {
            $meta.rollbackAvailable = $true
            $meta.rollbackVersion = [string]$bm.version
        }
    } catch {}
    try {
        $cached = Get-CachedFileValue (Join-Path $runtimeDir 'update-check.json') { param($raw) $raw | ConvertFrom-Json }
        if ($null -ne $cached -and $cached.currentVersion -eq $currentVer) {
            $meta.updateAvailable = [bool]$cached.updateAvailable
            $meta.latestVersion = [string]$cached.latestVersion
        }
    } catch {}
    try {
        $le = Get-CachedFileValue (Join-Path $runtimeDir 'update-last-error.txt') { param($raw) $raw.Trim() }
        if ($null -ne $le) { $meta.lastUpdateError = $le }
    } catch {}
    try {
        $stateObj = Get-CachedFileValue (Join-Path $runtimeDir 'update-state.json') { param($raw) $raw | ConvertFrom-Json }
        if ($null -ne $stateObj -and $stateObj.phase -and $stateObj.phase -notin @('complete','rolled_back')) { $meta.interruptedUpdate = $true }
    } catch {}
    return $meta
}
function Get-ProfileMeta {
    $info = [IO.FileInfo]::new($profilePath)
    if (-not $info.Exists) { $script:profileMetaCache.Remove($profilePath); return $null }
    $stamp = "$($info.Length):$($info.LastWriteTimeUtc.Ticks)"
    $hit = $script:profileMetaCache[$profilePath]
    if ($hit -and $hit.stamp -ceq $stamp) { return $hit }
    try {
        $p = Read-Profile
        $entry = @{stamp=$stamp; mode=[string]$p.mode; tunnel=[string]$p.tunnel; ok=$true}
        $p.key = $null
    } catch {
        $entry = @{stamp=$stamp; mode='unavailable'; tunnel=''; ok=$false}
    }
    $script:profileMetaCache[$profilePath] = $entry
    return $entry
}
function Get-AppVersion([string]$pkgPath) {
    $info = [IO.FileInfo]::new($pkgPath)
    $stamp = "$($info.Length):$($info.LastWriteTimeUtc.Ticks)"
    $hit = $script:versionCache[$pkgPath]
    if ($hit -and $hit.stamp -ceq $stamp) { return $hit.version }
    $ver = ([IO.File]::ReadAllText($pkgPath) | ConvertFrom-Json).version
    $script:versionCache[$pkgPath] = @{stamp=$stamp; version=$ver}
    return $ver
}
function Read-PreferenceFile([string]$path, [string]$expected) {
    try {
        $file = [IO.FileInfo]::new($path)
        return $file.Exists -and $file.Length -eq $expected.Length -and -not ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -and [IO.File]::ReadAllText($path) -ceq $expected
    } catch { return $false }
}
function Set-PreferenceFile([string]$path, $enabled, [string]$onValue, [string]$offValue, [string]$errorMessage) {
    if ($enabled -isnot [bool]) { Fail $errorMessage }
    if ([IO.File]::GetAttributes($runtime) -band [IO.FileAttributes]::ReparsePoint) { Fail 'The runtime folder is linked.' }
    Write-Atomic $path $(if ($enabled) { $onValue } else { $offValue })
}
function Get-AutoConnect { return Read-PreferenceFile $preferencePath 'on' }
function Get-AutoCloseChatGpt { return Read-PreferenceFile $autoCloseChatGptPath 'on' }
# A local display preference, separate from access policy and compatible with rollback.
function Get-DetailedActivity { return -not (Read-PreferenceFile $activityPath 'compact') }
function Status($preloadedTask = $null, [bool]$hasPreloaded = $false, [bool]$includeSettings = $true) {
    $t = if ($hasPreloaded) { $preloadedTask } else { Get-OwnTask }
    $meta = Get-ProfileMeta
    $saved = $null -ne $meta
    $mode = if ($saved) { $meta.mode } else { '' }
    $profileId = if ($saved) { $meta.tunnel } else { '' }
    $id = if ([IO.File]::Exists($idPath)) { [IO.File]::ReadAllText($idPath).Trim() } else { '' }
    if ($id -cnotmatch '^tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}$') { $id = '' }
    try { $available = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $available = $true }
    if ($available) { $mutex.ReleaseMutex() }
    $running = -not $available
    $taskRunning = Active-Task $t
    $helpers = @(Remaining-Helpers)
    $remaining = $helpers.Count -gt 0
    $ready = $failed = $false
    $latestLog = ''
    $sessionDirs = $null
    try {
        $rtStamp = [IO.DirectoryInfo]::new($runtime).LastWriteTimeUtc.Ticks.ToString()
        $now = [DateTime]::UtcNow
        if (-not $taskRunning -and $script:latestLogCache.stamp -ceq $rtStamp -and ($now - $script:latestLogCache.at).TotalSeconds -lt 15 -and (-not $script:latestLogCache.path -or [IO.File]::Exists($script:latestLogCache.path))) {
            $latestLog = $script:latestLogCache.path
        } else {
            $sessionDirs = @(Get-ChildItem -LiteralPath $runtime -Directory -Filter 'session-*' -ErrorAction SilentlyContinue |
                Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) })
            $newestSession = $sessionDirs | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
            if ($newestSession) {
                $candidateLog = Join-Path $newestSession.FullName 'events.log'
                if ([IO.File]::Exists($candidateLog)) {
                    $logInfo = [IO.FileInfo]::new($candidateLog)
                    if (-not ($logInfo.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $latestLog = $candidateLog }
                }
            }
            $script:latestLogCache = @{stamp=$rtStamp; path=$latestLog; at=$now}
        }
    } catch {}
    $valid = $saved -and $id -and $profileId -ceq $id
    $state = if ($taskRunning) { 'Connecting…' } elseif ($running) { 'Manual connection running' } elseif ($remaining) { 'Previous host still running' } else { 'Disconnected' }
    $detail = if ($taskRunning) { 'Waiting for the local tunnel.' }
        elseif ($running -or $remaining) { 'Close the original launcher to disconnect.' }
        elseif (-not $saved) { 'Save a profile below to connect.' }
        elseif ($mode -eq 'unavailable') { 'The saved profile could not be opened. Enter a new runtime key.' }
        elseif (-not $valid) { 'The tunnel ID changed. Save the correct profile before connecting.' }
        else { 'Connect with your saved profile. This window closes when the tunnel is ready.' }
    if (($running -or $taskRunning) -and $helpers.Count -gt 0) {
        # More than one host process can exist. Match each process to the session it created;
        # never skip health checks just because an unrelated/starting host is also present.
        $sessions = @()
        $usedSessions = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        if ($null -eq $sessionDirs) {
            $sessionDirs = @(Get-ChildItem -LiteralPath $runtime -Directory -Filter 'session-*' -ErrorAction SilentlyContinue |
                Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) })
        }
        foreach ($helper in ($helpers | Sort-Object StartTime)) {
            $since = $helper.StartTime.ToUniversalTime()
            $candidate = $sessionDirs | Where-Object {
                -not $usedSessions.Contains($_.FullName) -and
                $_.CreationTimeUtc -ge $since.AddSeconds(-5) -and
                $_.CreationTimeUtc -le $since.AddSeconds(30)
            } | Sort-Object @{Expression={ [Math]::Abs(($_.CreationTimeUtc - $since).TotalSeconds) }}, CreationTimeUtc |
                Select-Object -First 1
            if ($candidate) {
                $sessions += $candidate
                $null = $usedSessions.Add($candidate.FullName)
            }
        }
        $sessions = @($sessions | Sort-Object CreationTimeUtc -Descending)
        $session = $null
        foreach ($candidate in $sessions) {
            if (Test-LocalReady $candidate.FullName) {
                $session = $candidate
                $ready = $true
                break
            }
        }
        if (-not $session -and $sessions.Count -gt 0) {
            $session = $sessions | Where-Object {
                $candidateLog = Join-Path $_.FullName 'events.log'
                if ([IO.File]::Exists($candidateLog)) {
                    $candidateEvents = @(Get-Content -LiteralPath $candidateLog -Tail 20 -ErrorAction SilentlyContinue)
                    [bool]($candidateEvents -match '^[^ ]+ (tunnel\.(restart_limit|integrity_failed|stop_timeout)|doctor\.failed|bridge\.stopped)(\s|$)')
                } else { $false }
            } | Select-Object -First 1
            if (-not $session) { $session = $sessions[0] }
        }
        if ($session) {
            $log = Join-Path $session.FullName 'events.log'
            if ($ready) {
                $state = 'Tunnel ready'; $detail = 'You can close this window and stay connected.'
            } else {
                $age = ([DateTime]::UtcNow - $session.CreationTimeUtc).TotalSeconds
                if ($age -ge 30) {
                    $state = 'Tunnel unavailable'
                    $detail = 'The local tunnel health check is failing. Check the connection and runtime log.'
                }
            }
            if (-not $ready -and [IO.File]::Exists($log)) {
                $events = @(Get-Content -LiteralPath $log -Tail 20 -ErrorAction SilentlyContinue)
                $failed = [bool]($events -match '^[^ ]+ (tunnel\.(restart_limit|integrity_failed|stop_timeout)|doctor\.failed|bridge\.stopped)(\s|$)')
                if ($failed) {
                    $state = 'Connection interrupted'; $detail = 'Check the key, tunnel association and installation.'
                } else {
                    $upstream = $events | Where-Object { $_ -match '^[^ ]+ tunnel\.upstream_status \| status=([45][0-9]{2})\b' } | Select-Object -Last 1
                    if ($upstream -and $upstream -match 'status=([45][0-9]{2})(?: \| category=[a-z_]+ \| area=(poll|response|mcp|health|connect|session_termination|oauth_discovery|other))?') {
                        $code = $Matches[1]
                        $area = if ($Matches[2]) { " ($($Matches[2]))" } else { '' }
                        if ($code -eq '429') { $detail = "OpenAI tunnel returned HTTP 429$area (rate limited); retrying automatically." }
                        elseif ($code -in @('401','403')) { $detail = "OpenAI tunnel returned HTTP $code$area (authentication rejected); check your runtime key and tunnel association." }
                        else { $detail = "OpenAI tunnel returned HTTP $code$area; retrying automatically." }
                    } elseif ($events -match '^[^ ]+ tunnel\.(poll|connect|mcp)_error\b') {
                        $detail = 'Tunnel client reported a temporary connection error; retrying. Choose View log for details.'
                    } else {
                        $detail = 'Waiting for the tunnel. If this continues, check your network and runtime key.'
                    }
                }
            }
        }
    }
    $appVer = Get-AppVersion (Join-Path $root 'package.json')
    $updateMeta = Get-UpdateMeta $runtime $appVer
    $payload = @{
        saved=$saved; valid=$valid; mode=$mode; tunnel=$id; latestLog=$latestLog
        running=($running -or $taskRunning -or $remaining); managed=$taskRunning
        ready=$ready; failed=$failed; started=$script:started; autoConnect=(Get-AutoConnect); autoCloseChatGpt=(Get-AutoCloseChatGpt); detailedActivity=(Get-DetailedActivity)
        publicRunning=(Test-PublicRunning); hasPublicLinks=(Get-HasPublicLinks)
        startup=($t -and @($t.Triggers | Where-Object { $null -ne $_ }).Count -eq 1)
        state=$state; detail=$detail
        version=$appVer
        updateAvailable=$updateMeta.updateAvailable; latestVersion=$updateMeta.latestVersion
        rollbackAvailable=$updateMeta.rollbackAvailable; rollbackVersion=$updateMeta.rollbackVersion
        lastUpdateError=$updateMeta.lastUpdateError; interruptedUpdate=$updateMeta.interruptedUpdate
    }
    if ($includeSettings) {
        $payload.settings = Get-CachedSettings $settingsPath
        if ([IO.File]::Exists((Join-Path $root 'src\public-release.json'))) { $payload.publicNode = Get-RuntimeNodeExe }
    }
    return $payload
}
function Get-SshAliases {
    $aliases = [Collections.Generic.List[string]]::new()
    try {
        if (-not $env:USERPROFILE) { return @() }
        $cfg = Join-Path $env:USERPROFILE '.ssh\config'
        if (-not [IO.File]::Exists($cfg)) { return @() }
        $info = [IO.FileInfo]::new($cfg)
        if ($info.Length -gt 65536 -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return @() }
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($line in [IO.File]::ReadAllLines($cfg)) {
            if ($line -match '^\s*Host\s+(.+?)\s*$') {
                foreach ($token in ($Matches[1] -split '\s+')) {
                    if (-not $token -or $token -match '[*?!]' -or $token.StartsWith('#')) { continue }
                    if ($token -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$' -and $seen.Add($token)) {
                        $aliases.Add($token)
                        if ($aliases.Count -ge 32) { return $aliases.ToArray() }
                    }
                }
            }
        }
    } catch {}
    return $aliases.ToArray()
}
function Get-RuntimeNodeExe {
    $preferred = Join-Path $root '.runtime\node-v26.15.1\node.exe'
    if ([IO.File]::Exists($preferred)) { return $preferred }
    $rt = Join-Path $root '.runtime'
    if ([IO.Directory]::Exists($rt)) {
        $cand = Get-ChildItem -LiteralPath $rt -Directory -Filter 'node-v*' -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^node-v\d+\.\d+\.\d+$' } |
            Sort-Object { [version]($_.Name.Substring(6)) } -Descending |
            ForEach-Object { Join-Path $_.FullName 'node.exe' } |
            Where-Object { [IO.File]::Exists($_) } |
            Select-Object -First 1
        if ($cand) { return $cand }
    }
    return $preferred
}
function Invoke-PeerCli([hashtable]$payload) {
    $node = Get-RuntimeNodeExe
    $cli = Join-Path $root 'src\peer-cli.ts'
    if (-not [IO.File]::Exists($node) -or -not [IO.File]::Exists($cli)) {
        Fail 'Peer tools are unavailable in this installation. Run Setup-Private-Desktop.cmd to repair.'
    }
    $jsonIn = $payload | ConvertTo-Json -Depth 10 -Compress
    Push-Location -LiteralPath $root
    try {
        $out = $jsonIn | & $node $cli 2>$null
        $text = ($out | Out-String).Trim()
        if (-not $text) { Fail 'Peer helper returned no response.' }
        $parsed = $text | ConvertFrom-Json -AsHashtable
        if (-not $parsed) { Fail 'Peer helper returned an invalid response.' }
        return $parsed
    } finally { Pop-Location }
}
function Start-PeerSharing {
    $controlFile = Join-Path $runtime 'peer-control.dpapi'
    $cli = Join-Path $root 'src\peer-cli.ts'
    if ([IO.File]::Exists($controlFile) -and [IO.File]::Exists($cli)) {
        $existing = Invoke-PeerCli @{op='sharing_status'}
        if ($existing.ok -and $existing.sharing.running) { return $existing.sharing }
    }
    $node = Get-RuntimeNodeExe
    $hostScript = Join-Path $root 'src\peer-host.ts'
    if (-not [IO.File]::Exists($node) -or -not [IO.File]::Exists($hostScript)) {
        Fail 'Peer launcher is missing. Run Setup-Private-Desktop.cmd to repair.'
    }
    $errFile = Join-Path $runtime ('.peer-start-' + [Guid]::NewGuid().ToString('N') + '.err')
    try {
        $proc = Start-Process -FilePath $node -ArgumentList @('src/peer-host.ts','--pair','--share','--new-code') -WorkingDirectory $root -WindowStyle Hidden -RedirectStandardError $errFile -PassThru
        $until = [DateTime]::UtcNow.AddSeconds(8)
        do {
            Start-Sleep -Milliseconds 150
            if ($proc.HasExited) {
                $errText = if ([IO.File]::Exists($errFile)) { [IO.File]::ReadAllText($errFile).Trim() } else { '' }
                if ($errText) { Fail $errText }
                Fail 'Could not start sharing on this PC. Check if another peer launcher is already running.'
            }
            if ([IO.File]::Exists($controlFile)) {
                $st = Invoke-PeerCli @{op='sharing_status'}
                if ($st.ok -and $st.sharing.running) { return $st.sharing }
            }
        } while ([DateTime]::UtcNow -lt $until)
        Fail 'Sharing took too long to start. Check the installation and try again.'
    } finally {
        if ([IO.File]::Exists($errFile)) { [IO.File]::Delete($errFile) }
    }
}
function Read-PeersRaw([string]$path) {
    if (-not [IO.File]::Exists($path)) { return '[]' }
    $file = [IO.FileInfo]::new($path)
    if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -gt 131072) {
        Fail 'Use a regular peers.json file under 128 KiB.'
    }
    return [IO.File]::ReadAllText($path)
}
$isAdmin = [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
while ($true) {
$line = [Console]::In.ReadLine()
if ($null -eq $line) { break }
$line = $line.TrimStart([char]0xFEFF)
if (-not $line) { continue }
$mutex = $null
$request = $null
$script:locked = $false
$script:started = $false
$script:msg = 'The operation could not be completed. Check the installation and try again.'
$result = $null
try {
    if ($isAdmin) { Fail 'Open Private Desktop as your normal, non-elevated Windows user.' }
    if ($line.Length -gt 524288) { Fail 'Request exceeded the local configuration limit.' }
    $request = $line | ConvertFrom-Json -AsHashtable
    $line = $null
    $action = [string]$request.action
    $found = ''
    $discoveredTask = $null
    $hasDiscovered = $false
    if ($action -eq 'discover') {
        if (IsInstallation $request.root) { $found = $request.root }
        else {
            $t = Read-Task $taskName
            $discoveredTask = $t
            $hasDiscovered = $true
            if ($t -and $t.Actions.Count -eq 1 -and $t.Actions[0].Arguments -match '^-NoLogo -NoProfile -File "(.+\\Start-Probe\.ps1)" -Desktop -Unattended$') {
                $candidate = [IO.Path]::GetDirectoryName($Matches[1])
                if (IsInstallation $candidate) { $found = $candidate }
            }
            if (-not $found) {
                try {
                    $shell = New-Object -ComObject WScript.Shell
                    foreach ($folder in @([Environment]::GetFolderPath('DesktopDirectory'),[Environment]::GetFolderPath('Programs'))) {
                        if (-not $folder -or -not [IO.Directory]::Exists($folder)) { continue }
                        $lnk = Join-Path $folder 'Private Desktop.lnk'
                        if (-not [IO.File]::Exists($lnk)) { continue }
                        $targetPath = [string]$shell.CreateShortcut($lnk).TargetPath
                        if ($targetPath -and [IO.Path]::GetFileName($targetPath) -ieq 'Private Desktop.exe') {
                            $candidate = [IO.Path]::GetDirectoryName($targetPath)
                            if (IsInstallation $candidate) { $found = $candidate; break }
                        }
                    }
                } catch {}
            }
        }
    }
    if ($action -eq 'discover' -and -not $found) {
        $result = @{root=''}
    } else {
        $root = [IO.Path]::GetFullPath($(if ($action -eq 'discover') { [string]$found } else { [string]$request.root })).TrimEnd('\')
        if (-not (IsInstallation $root)) { Fail 'Select the existing Private Desktop installation folder.' }
        $runtime = Join-Path $root '.runtime'
        $preferencePath = Join-Path $runtime ('connect-on-open-' + $identity.User.Value + '.txt')
        $autoCloseChatGptPath = Join-Path $runtime ('auto-close-chatgpt-' + $identity.User.Value + '.txt')
        $activityPath = Join-Path $runtime 'activity-display.txt'
        $profilePath = Join-Path $runtime 'connection-profile.dpapi'
        $idPath = Join-Path $runtime 'tunnel.id'
        $settingsPath = Join-Path $root 'settings.json'
        $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($root.ToLowerInvariant())))
        $mutex = [Threading.Mutex]::new($false,"Local\PrivatePC-$hash")
        $t = $null
        $preloadedTask = $null
        $hasPreloaded = $false
        if ($action -notin @('status','checkStartPublic','readDevices','saveDevices','pairDevice','addSsh','checkDevices','removeDevice','startSharing','sharingStatus','sharingNewCode','sharingRevoke','sharingStop','dismissUpdateNotice','activityDisplay','autoConnect','autoCloseChatGpt','exportReport')) { $t = Get-OwnTask $discoveredTask $hasDiscovered; if ($action -eq 'discover') { $preloadedTask = $t; $hasPreloaded = $true } }
        switch ($action) {
            'discover' {}
            'status' {}
            'checkStartPublic' {
                $ownTask = try { Get-OwnTask } catch { $null }
                Invoke-WithTunnelGate {
                    if (Test-PrivateRunning $ownTask) { Fail $script:msgChatGptBlocked }
                }
                $result = @{canStart=$true}
            }
            'exportReport' {
                $node = Get-RuntimeNodeExe
                if (-not [IO.File]::Exists($node)) {
                    $sysNode = Get-Command node -ErrorAction SilentlyContinue
                    if ($sysNode) { $node = $sysNode.Source }
                }
                if (-not $node -or -not [IO.File]::Exists($node)) { Fail 'Node.js runtime unavailable for diagnostic export.' }
                $startTs = Join-Path $root 'src\start.ts'
                Push-Location -LiteralPath $root
                try {
                    $out = & $node $startTs '--report' 2>$null
                    if ($LASTEXITCODE -ne 0) { Fail 'Could not generate diagnostic report.' }
                    $text = ($out | Out-String).Trim()
                    if ($text -match '([A-Za-z]:\\[^\r\n]+private-desktop-report-[^\r\n]+\.zip)') {
                        $result = @{reportPath=$Matches[1]}
                    } else {
                        Fail 'Diagnostic report did not return an archive path.'
                    }
                } finally { Pop-Location }
            }
            'dismissUpdateNotice' {
                $le = Join-Path $runtime 'update-last-error.txt'
                if ([IO.File]::Exists($le) -and -not (([IO.File]::GetAttributes($le) -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
                    [IO.File]::Delete($le)
                }
                $result = @{}
            }
            'start' { if (-not (Active-Task $t)) { Start-Connection $t $true; if ($script:started) { $preloadedTask = $null; $hasPreloaded = $false } } }
            'autoConnect' { Set-PreferenceFile $preferencePath $request.enabled 'on' 'off' 'Choose whether to connect on open.' }
            'autoCloseChatGpt' { Set-PreferenceFile $autoCloseChatGptPath $request.enabled 'on' 'off' 'Choose whether to auto-close when the ChatGPT console starts.' }
            'activityDisplay' { Set-PreferenceFile $activityPath $request.enabled 'detailed' 'compact' 'Choose detailed or compact activity.' }
            'stop' { Stop-Connection; Release-Launcher }
            'startup' {
                if ($request.enabled -isnot [bool]) { Fail 'Choose whether to start at Windows sign-in.' }
                if ($request.enabled) {
                    if (-not [IO.File]::Exists($profilePath)) { Fail 'Save your connection profile first.' }
                    if (-not $t) { Register-Connection $true }
                    elseif (@($t.Triggers | Where-Object { $null -ne $_ }).Count -eq 0) { Set-ScheduledTask -TaskName $taskName -TaskPath '\' -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $identity.Name) | Out-Null }
                } elseif ($t -and @($t.Triggers | Where-Object { $null -ne $_ }).Count -eq 1) {
                    # Removing the live task would also terminate the active connection.
                    # Clear its logon trigger instead; keep the task available for manual starts.
                    $taskXml = [xml](Export-ScheduledTask -TaskName $taskName -TaskPath '\')
                    $ns = [Xml.XmlNamespaceManager]::new($taskXml.NameTable)
                    $ns.AddNamespace('t', 'http://schemas.microsoft.com/windows/2004/02/mit/task')
                    $triggers = $taskXml.SelectSingleNode('/t:Task/t:Triggers', $ns)
                    if (-not $triggers) { Fail 'Could not locate the Windows startup trigger.' }
                    $triggers.RemoveAll()
                    Register-ScheduledTask -TaskName $taskName -TaskPath '\' -Xml $taskXml.OuterXml -Force | Out-Null
                }
            }
            'saveProfile' {
                $id = [string]$request.tunnel
                $mode = [string]$request.mode
                if ($id -cnotmatch '^tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}$' -or $mode -cnotin @('routine','review','unrestricted')) { Fail 'Enter a valid tunnel ID and choose an approval mode.' }
                $key = [string]$request.key
                $request.key = $null
                if (-not $key) {
                    $old = Read-Profile
                    if (-not $old -or $old.tunnel -cne $id) { Fail 'Enter the runtime key for this tunnel.' }
                    $key = [string]$old.key
                    $old.key = $null
                }
                if ($key.Length -lt 20 -or $key.Length -gt 3000 -or $key -match '\s|^sk-admin-') { Fail 'Enter a restricted runtime key without spaces or line breaks.' }
                $profile = @{version=1;mode=$mode;tunnel=$id;key=$key}
                try {
                    $secure = ConvertTo-SecureString -String ($profile | ConvertTo-Json -Compress) -AsPlainText -Force
                    try { $cipher = $secure | ConvertFrom-SecureString } finally { $secure.Dispose() }
                } finally { $profile.key = $null; $key = $null }
                if ($request.reconnect -eq $true -and $request.replaceRunning -eq $true) {
                    Invoke-WithTunnelGate {
                        if (Test-PublicRunning) { Fail $script:msgPrivateBlocked }
                    }
                    Stop-Connection
                }
                else {
                    Acquire-Launcher
                    if (Active-Task (Get-OwnTask)) { Fail 'A connection started while you were editing. Refresh before saving.' }
                }
                if ($request.reconnect -eq $true) {
                    Invoke-WithTunnelGate {
                        if (Test-PublicRunning) { Fail $script:msgPrivateBlocked }
                    }
                }
                $previousId = if ([IO.File]::Exists($idPath)) { [IO.File]::ReadAllText($idPath) } else { $null }
                $idChanged = $null -eq $previousId -or $previousId.Trim() -cne $id
                if ($idChanged) { Write-Atomic $idPath $id }
                try { Write-Atomic $profilePath $cipher; $script:profileMetaCache.Remove($profilePath) } catch {
                    if ($idChanged) {
                        if ($null -eq $previousId) { [IO.File]::Delete($idPath) } else { Write-Atomic $idPath $previousId }
                    }
                    throw
                }
                Release-Launcher
                if ($request.reconnect -eq $true) { Start-Connection }
            }
            { $_ -in @('readDevices','saveDevices') } {
                $path = Join-Path $root 'peers.json'
                $raw = Read-PeersRaw $path
                $removedDirect = @()
                if ($request.action -eq 'saveDevices') {
                    if ($raw -cne [string]$request.original) { Fail 'The device list changed. Reload it before saving.' }
                    $prevList = try { @(($raw.TrimStart([char]0xFEFF) | ConvertFrom-Json)) } catch { @() }
                    $candidate = ConvertTo-Json -InputObject @($request.devices) -Depth 6 -Compress
                    $validator = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$request.validator))
                    $node = Get-RuntimeNodeExe
                    Push-Location -LiteralPath $root
                    try {
                        $code = $validator + [Environment]::NewLine + "import {readFileSync as readInput} from 'node:fs'; console.log(JSON.stringify(parsePeers(JSON.parse(readInput(0,'utf8')))));"
                        $next = $candidate | & $node --input-type=module-typescript --eval $code 2>$null
                        if ($LASTEXITCODE -ne 0 -or !$next) { Fail 'Check device entries: use unique IDs (letters, digits, _ or -, excluding local), names, valid host/alias (optional install folder) or direct pairing details (up to 32 devices).' }
                    } finally { Pop-Location }
                    $current = Read-PeersRaw $path
                    if ($current -cne $raw) { Fail 'The device list changed. Reload it before saving.' }
                    $newList = @(($next | ConvertFrom-Json))
                    $newIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                    foreach ($item in $newList) { [void]$newIds.Add([string]$item.id) }
                    foreach ($old in $prevList) {
                        if ($old.transport -eq 'direct' -and -not $newIds.Contains([string]$old.id)) {
                            $removedDirect += [string]$old.id
                        }
                    }
                    $raw = $next + [Environment]::NewLine
                    Write-Atomic $path $raw
                    if ($removedDirect.Count -gt 0 -and [IO.File]::Exists((Join-Path $root 'src\peer-cli.ts'))) {
                        try { $null = Invoke-PeerCli @{op='cleanup_tokens'; ids=$removedDirect} } catch {}
                    }
                }
                $sharing = @{running=$false}
                $controlFile = Join-Path $runtime 'peer-control.dpapi'
                if ([IO.File]::Exists($controlFile) -and [IO.File]::Exists((Join-Path $root 'src\peer-cli.ts'))) {
                    try {
                        $st = Invoke-PeerCli @{op='sharing_status'}
                        if ($st.ok -and $st.sharing) { $sharing = $st.sharing }
                    } catch {}
                }
                $result = @{devices=$raw; sshAliases=(Get-SshAliases); sharing=$sharing}
            }
            'pairDevice' {
                $res = Invoke-PeerCli @{op='pair'; code=[string]$request.code}
                if (-not $res.ok) { Fail ([string]$res.error) }
                $result = @{device=$res.device; devices=[string]$res.devices; version=[string]$res.version}
            }
            'addSsh' {
                $res = Invoke-PeerCli @{op='add_ssh'; host=[string]$request.host; name=[string]$request.name; install=[string]$request.install; trustHostKey=($request.trustHostKey -eq $true); saveOffline=($request.saveOffline -eq $true)}
                if (-not $res.ok) {
                    $result = @{ok=$true; failed=$true; error=[string]$res.error; needsHostTrust=($res.needsHostTrust -eq $true)}
                } else {
                    $result = $res
                }
            }
            'checkDevices' {
                $res = Invoke-PeerCli @{op='check_devices'; ids=@($request.ids)}
                if (-not $res.ok) { Fail ([string]$res.error) }
                $result = @{results=$res.results}
            }
            'removeDevice' {
                $res = Invoke-PeerCli @{op='remove_device'; id=[string]$request.id}
                if (-not $res.ok) { Fail ([string]$res.error) }
                $result = @{devices=[string]$res.devices}
            }
            'startSharing' {
                $sharing = Start-PeerSharing
                $result = @{sharing=$sharing}
            }
            'sharingStatus' {
                $controlFile = Join-Path $runtime 'peer-control.dpapi'
                if (-not [IO.File]::Exists($controlFile)) {
                    $result = @{sharing=@{running=$false}}
                } else {
                    $res = Invoke-PeerCli @{op='sharing_status'}
                    $result = @{sharing=$(if ($res.ok) { $res.sharing } else { @{running=$false} })}
                }
            }
            'sharingNewCode' {
                $res = Invoke-PeerCli @{op='sharing_new_code'}
                if (-not $res.ok) { Fail ([string]$res.error) }
                $result = @{sharing=$res.sharing}
            }
            'sharingRevoke' {
                $res = Invoke-PeerCli @{op='sharing_revoke'; all=($request.all -eq $true); controllerId=[string]$request.controllerId}
                if (-not $res.ok) { Fail ([string]$res.error) }
                $result = @{sharing=$res.sharing}
            }
            'sharingStop' {
                $res = Invoke-PeerCli @{op='sharing_stop'}
                if (-not $res.ok) { Fail ([string]$res.error) }
                $result = @{sharing=$res.sharing}
            }
            'saveSettings' {
                # Running servers retain their in-memory settings until reconnect.
                # Serialize saves independently of the lifetime launcher mutex.
                $saveLock = [Threading.Mutex]::new($false,"Local\PrivatePC-settings-$hash")
                $saving = $false
                try {
                    try { $saving = $saveLock.WaitOne(5000) } catch [Threading.AbandonedMutexException] { $saving = $true }
                    if (!$saving) { Fail 'Another save is in progress. Try again.' }
                    if ([IO.File]::ReadAllText($settingsPath) -cne [string]$request.original) { Fail 'Settings changed since they were loaded. Reload before saving.' }
                    $candidate = $request.settings | ConvertTo-Json -Depth 16 -Compress
                    $validator = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$request.validator))
                    $node = Get-RuntimeNodeExe
                    Push-Location -LiteralPath $root
                    try {
                        $candidate | & $node --input-type=module-typescript --eval ($validator + [Environment]::NewLine + "import {readFileSync as readInput} from 'node:fs'; validateSettings(process.cwd(),JSON.parse(readInput(0,'utf8')));") 2>$null | Out-Null
                        if ($LASTEXITCODE -ne 0) { Fail 'Settings are invalid. Check drive letters, limits, existing local workspace, and distinct additional folders.' }
                    } finally { Pop-Location }
                    if ([IO.File]::ReadAllText($settingsPath) -cne [string]$request.original) { Fail 'Settings changed during validation. Reload before saving.' }
                    Write-Atomic $settingsPath ($candidate + [Environment]::NewLine)
                    $script:settingsCache.Remove($settingsPath)
                } finally {
                    if ($saving) { $saveLock.ReleaseMutex() }
                    $saveLock.Dispose()
                }
            }
            default { Fail 'Unknown local manager operation.' }
        }
        if ($null -eq $result) {
            $wantSettings = if ($request.Contains('includeSettings') -and $request.includeSettings -is [bool]) { [bool]$request.includeSettings } else { $true }
            $result = Status $preloadedTask $hasPreloaded $wantSettings
        }
        if ($action -eq 'discover') { $result.root = $root }
    }
    if (-not $result.Contains('ok')) { $result.ok = $true }
} catch { $result = @{ok=$false;error=$script:msg} }
finally {
    if ($mutex) { Release-Launcher; $mutex.Dispose() }
    if ($request -and $request.Contains('key')) { $request.key = $null }
}
[Console]::WriteLine(($result | ConvertTo-Json -Depth 16 -Compress))
[Console]::Out.Flush()
}
if ($script:healthClient) { $script:healthClient.Dispose() }
