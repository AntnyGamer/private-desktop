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
function Fail([string]$message) { $script:msg = $message; throw [InvalidOperationException]::new('Manager operation refused.') }
function IsInstallation([string]$path) {
    if (-not $path -or $path -notmatch '^[A-Za-z]:\\' -or -not [IO.Directory]::Exists($path)) { return $false }
    foreach($file in @('Start-Probe.ps1','settings.json','package.json','.runtime\PrivatePC-v2.exe')) {
        if (-not [IO.File]::Exists([IO.Path]::Combine($path,$file))) { return $false }
    }
    try { return (([IO.File]::ReadAllText([IO.Path]::Combine($path,'package.json')) | ConvertFrom-Json).name -eq 'private-desktop') } catch { return $false }
}
function Get-OwnTask {
    $t = Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
    if (-not $t) { return }
    $expected = '-NoLogo -NoProfile -File "' + [IO.Path]::Combine($root,'Start-Probe.ps1') + '" -Desktop -Unattended'
    if ($t.Actions.Count -ne 1 -or $t.Actions[0].Execute -ne $exe -or $t.Actions[0].Arguments -cne $expected -or
        $t.Principal.RunLevel -ne 'Limited' -or $t.Principal.LogonType -ne 'Interactive') {
        Fail 'The scheduled task does not belong to this installation. No changes were made.'
    }
    $owner = $t.Principal.UserId
    if ($owner -ne $identity.Name -and $owner -ne $identity.User.Value) {
        try { $ownerSid = ([Security.Principal.NTAccount]::new($owner)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { Fail 'Cannot confirm the task owner.' }
        if ($ownerSid -ne $identity.User.Value) { Fail 'The startup task belongs to another user.' }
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
function Remaining-Helpers {
    $hostPath = Join-Path $root '.runtime\PrivatePC-v2.exe'
    @(Get-Process -Name 'PrivatePC-v2' -ErrorAction SilentlyContinue | Where-Object { $_.Path -ieq $hostPath })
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
function Start-Connection {
    Acquire-Launcher
    $t = Get-OwnTask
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
function Read-Profile {
    if (-not [IO.File]::Exists($profilePath)) { return $null }
    try {
        $secure = [IO.File]::ReadAllText($profilePath).Trim() | ConvertTo-SecureString
        try { $p = ([Net.NetworkCredential]::new('', $secure).Password | ConvertFrom-Json -ErrorAction Stop) } finally { $secure.Dispose() }
        if ($p.version -ne 1 -or $p.mode -cnotin @('review','routine') -or $p.tunnel -cnotmatch '^tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}$' -or [string]::IsNullOrWhiteSpace($p.key)) { throw 'Invalid profile.' }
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
            [IO.File]::Move($temp,$path,$true)
        } else { [IO.File]::Move($temp,$path) }
    } finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
}
function Test-LocalReady([string]$session) {
    # Each restart uses a new endpoint. Never fall back to an older attempt.
    try {
        $file = Get-ChildItem -LiteralPath $session -File -Filter 'health-*.url' |
            Where-Object Name -CMatch '^health-[1-9][0-9]{0,8}\.url$' |
            Sort-Object { [int]$_.BaseName.Substring(7) } -Descending | Select-Object -First 1
        if (-not $file -or $file.Length -gt 128 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $false }
        $address = [IO.File]::ReadAllText($file.FullName).Trim()
        if ($address -cnotmatch '^http://127\.0\.0\.1:([1-9][0-9]{0,4})$' -or [int]$Matches[1] -gt 65535) { return $false }
        $handler = [Net.Http.HttpClientHandler]::new()
        $handler.AllowAutoRedirect = $false
        $handler.UseProxy = $false
        $client = [Net.Http.HttpClient]::new($handler)
        try {
            $client.Timeout = [TimeSpan]::FromMilliseconds(1500)
            $reply = $client.GetAsync("$address/readyz",[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            try { return $reply.IsSuccessStatusCode } finally { $reply.Dispose() }
        } finally { $client.Dispose() }
    } catch { return $false }
}
function Get-AutoConnect {
    try {
        $file = [IO.FileInfo]::new($preferencePath)
        return $file.Exists -and $file.Length -eq 2 -and -not ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -and [IO.File]::ReadAllText($preferencePath) -ceq 'on'
    } catch { return $false }
}
function Status {
    $t = Get-OwnTask
    $saved = [IO.File]::Exists($profilePath)
    $mode = ''
    $profileId = ''
    if ($saved) { try { $p = Read-Profile; $mode = [string]$p.mode; $profileId = $p.tunnel; $p.key = $null } catch { $mode = 'unavailable' } }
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
    try {
        $newestSession = Get-ChildItem -LiteralPath $runtime -Directory -Filter 'session-*' -ErrorAction SilentlyContinue |
            Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
            Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
        if ($newestSession) {
            $candidateLog = Join-Path $newestSession.FullName 'events.log'
            if ([IO.File]::Exists($candidateLog)) {
                $logInfo = [IO.FileInfo]::new($candidateLog)
                if (-not ($logInfo.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $latestLog = $candidateLog }
            }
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
    if ($taskRunning -and $t.State -eq 'Running' -and $running -and $helpers.Count -eq 1) {
        # A log entry can outlive a connection or be stale after the log fills.
        # Use only a session created by this run, and verify its live health.
        $since = $helpers[0].StartTime.ToUniversalTime()
        $session = Get-ChildItem -LiteralPath $runtime -Directory -Filter 'session-*' -ErrorAction SilentlyContinue |
            Where-Object { $_.CreationTimeUtc -ge $since -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
            Sort-Object CreationTimeUtc -Descending | Select-Object -First 1
        if ($session) {
            $ready = Test-LocalReady $session.FullName
            $log = Join-Path $session.FullName 'events.log'
            if ($ready) {
                $state = 'Tunnel ready'; $detail = 'You can close this window and stay connected.'
            } elseif ([IO.File]::Exists($log)) {
                $events = @(Get-Content -LiteralPath $log -Tail 20 -ErrorAction SilentlyContinue)
                $failed = [bool]($events -match '^[^ ]+ (tunnel\.(restart_limit|integrity_failed|stop_timeout)|doctor\.failed|bridge\.stopped)(\s|$)')
                if ($failed) {
                    $state = 'Connection interrupted'; $detail = 'Check the key, tunnel association and installation.'
                } else {
                    $upstream = $events | Where-Object { $_ -match '^[^ ]+ tunnel\.upstream_status \| status=([45][0-9]{2})\b' } | Select-Object -Last 1
                    if ($upstream -and $upstream -match 'status=([45][0-9]{2})(?: \| category=[a-z_]+ \| area=(poll|response|mcp|health|connect))?') {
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
    return @{
        saved=$saved; valid=$valid; mode=$mode; tunnel=$id; latestLog=$latestLog
        running=($running -or $taskRunning -or $remaining); managed=$taskRunning
        ready=$ready; failed=$failed; started=$script:started; autoConnect=(Get-AutoConnect)
        startup=($t -and @($t.Triggers | Where-Object { $null -ne $_ }).Count -eq 1)
        state=$state; detail=$detail
        version=([IO.File]::ReadAllText((Join-Path $root 'package.json')) | ConvertFrom-Json).version
        settings=[IO.File]::ReadAllText($settingsPath)
    }
}
$mutex = $null
$script:locked = $false
$script:started = $false
$result = $null
try {
    if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Fail 'Open Private Desktop as your normal, non-elevated Windows user.' }
    $input = [Console]::In.ReadToEnd().TrimStart([char]0xFEFF)
    if ($input.Length -gt 524288) { Fail 'Request exceeded the local configuration limit.' }
    $request = $input | ConvertFrom-Json -AsHashtable
    $input = $null
    if ($request.action -eq 'discover') {
        $found = ''
        if (IsInstallation $request.root) { $found = $request.root }
        else {
            $t = Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
            if ($t -and $t.Actions.Count -eq 1 -and $t.Actions[0].Arguments -match '^-NoLogo -NoProfile -File "(.+\\Start-Probe\.ps1)" -Desktop -Unattended$') {
                $candidate = [IO.Path]::GetDirectoryName($Matches[1])
                if (IsInstallation $candidate) { $found = $candidate }
            }
        }
        $result = @{root=$found}
    } else {
        $root = [IO.Path]::GetFullPath([string]$request.root).TrimEnd('\')
        if (-not (IsInstallation $root)) { Fail 'Select the existing Private Desktop installation folder.' }
        $runtime = Join-Path $root '.runtime'
        $preferencePath = Join-Path $runtime ('connect-on-open-' + $identity.User.Value + '.txt')
        $profilePath = Join-Path $runtime 'connection-profile.dpapi'
        $idPath = Join-Path $runtime 'tunnel.id'
        $settingsPath = Join-Path $root 'settings.json'
        $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($root.ToLowerInvariant())))
        $mutex = [Threading.Mutex]::new($false,"Local\PrivatePC-$hash")
        if ($request.action -notin @('status','readDevices','saveDevices')) { $t = Get-OwnTask }
        switch ($request.action) {
            'status' {}
            'start' { if (-not (Active-Task $t)) { Start-Connection } }
            'autoConnect' {
                if ($request.enabled -isnot [bool]) { Fail 'Choose whether to connect on open.' }
                $preference = if ($request.enabled) { 'on' } else { 'off' }
                Write-Atomic $preferencePath $preference
            }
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
                if ($id -cnotmatch '^tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}$' -or $mode -cnotin @('routine','review')) { Fail 'Enter a valid tunnel ID and choose an approval mode.' }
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
                if ($request.reconnect -eq $true -and $request.replaceRunning -eq $true) { Stop-Connection }
                else {
                    Acquire-Launcher
                    if (Active-Task (Get-OwnTask)) { Fail 'A connection started while you were editing. Refresh before saving.' }
                }
                $previousId = if ([IO.File]::Exists($idPath)) { [IO.File]::ReadAllText($idPath) } else { $null }
                $idChanged = $null -eq $previousId -or $previousId.Trim() -cne $id
                if ($idChanged) { Write-Atomic $idPath $id }
                try { Write-Atomic $profilePath $cipher } catch {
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
                $raw = '[]'
                if ([IO.File]::Exists($path)) {
                    $file = [IO.FileInfo]::new($path)
                    if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -gt 65536) {
                        Fail 'Use a regular peers.json file under 64 KiB.'
                    }
                    $raw = [IO.File]::ReadAllText($path)
                }
                if ($request.action -eq 'saveDevices') {
                    if ($raw -cne [string]$request.original) { Fail 'The device list changed. Reload it before saving.' }
                    $candidate = ConvertTo-Json -InputObject @($request.devices) -Depth 5 -Compress
                    $validator = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$request.validator))
                    $node = Join-Path $env:ProgramFiles 'nodejs\node.exe'
                    Push-Location -LiteralPath $root
                    try {
                        $code = $validator + [Environment]::NewLine + "import {readFileSync as readInput} from 'node:fs'; console.log(JSON.stringify(parsePeers(JSON.parse(readInput(0,'utf8')))));"
                        $next = $candidate | & $node --input-type=module-typescript --eval $code 2>$null
                        if ($LASTEXITCODE -ne 0 -or !$next) { Fail 'Use up to 12 unique device IDs (letters, digits, _ or -, excluding local), names, SSH aliases and absolute Windows installation folders.' }
                    } finally { Pop-Location }
                    $current = if ([IO.File]::Exists($path)) { [IO.File]::ReadAllText($path) } else { '[]' }
                    if ($current -cne $raw) { Fail 'The device list changed. Reload it before saving.' }
                    $raw = $next + [Environment]::NewLine
                    Write-Atomic $path $raw
                }
                $result = @{devices=$raw}
            }
            'saveSettings' {
                # Running servers retain their in-memory settings until reconnect.
                # Serialize saves independently of the lifetime launcher mutex.
                $saveLock = [Threading.Mutex]::new($false,"Local\PrivatePC-settings-$hash")
                try {
                    try { $saving = $saveLock.WaitOne(5000) } catch [Threading.AbandonedMutexException] { $saving = $true }
                    if (!$saving) { Fail 'Another save is in progress. Try again.' }
                    if ([IO.File]::ReadAllText($settingsPath) -cne [string]$request.original) { Fail 'Settings changed since they were loaded. Reload before saving.' }
                    $candidate = $request.settings | ConvertTo-Json -Depth 16 -Compress
                    $validator = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$request.validator))
                    $node = Join-Path $env:ProgramFiles 'nodejs\node.exe'
                    Push-Location -LiteralPath $root
                    try {
                        $candidate | & $node --input-type=module-typescript --eval ($validator + [Environment]::NewLine + "import {readFileSync as readInput} from 'node:fs'; validateSettings(process.cwd(),JSON.parse(readInput(0,'utf8')));") 2>$null | Out-Null
                        if ($LASTEXITCODE -ne 0) { Fail 'Settings are invalid. Check drive letters, limits, existing local workspace, and distinct additional folders.' }
                    } finally { Pop-Location }
                    if ([IO.File]::ReadAllText($settingsPath) -cne [string]$request.original) { Fail 'Settings changed during validation. Reload before saving.' }
                    Write-Atomic $settingsPath ($candidate + [Environment]::NewLine)
                } finally {
                    if ($saving) { $saveLock.ReleaseMutex() }
                    $saveLock.Dispose()
                }
            }
            default { Fail 'Unknown local manager operation.' }
        }
        if ($null -eq $result) { $result = Status }
    }
    $result.ok = $true
} catch { $result = @{ok=$false;error=$script:msg} }
finally {
    if ($mutex) { Release-Launcher; $mutex.Dispose() }
    if ($request -and $request.Contains('key')) { $request.key = $null }
}
[Console]::WriteLine(($result | ConvertTo-Json -Depth 16 -Compress))
