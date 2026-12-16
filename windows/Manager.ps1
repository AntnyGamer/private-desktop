# Embedded local-only controller. Requests are supplied via stdin, not arguments.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$taskName = 'Private PC - reviewed connection'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$exe = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
$msg = 'The operation could not be completed. Check the installation and try again.'
function Fail([string]$message) { $script:msg = $message; throw [InvalidOperationException]::new('Manager operation refused.') }
function IsInstallation([string]$path) {
    if (-not $path -or $path -notmatch '^[A-Za-z]:\\' -or -not [IO.Directory]::Exists($path)) { return $false }
    foreach($file in @('Start-Probe.ps1','settings.json','package.json','.runtime\PrivatePC-v2.exe','.runtime\PrivatePC-review.exe')) {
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
function Stop-Connection {
    $t = Get-OwnTask
    if ($t -and $t.State -eq 'Running') {
        Stop-ScheduledTask -TaskName $taskName -TaskPath '\'
        $until = [DateTime]::UtcNow.AddSeconds(15)
        do { Start-Sleep -Milliseconds 250; $t = Get-OwnTask } while ($t -and $t.State -eq 'Running' -and [DateTime]::UtcNow -lt $until)
        if ($t -and $t.State -eq 'Running') { Fail 'The connection task is still running.' }
    }
    $until = [DateTime]::UtcNow.AddSeconds(5)
    do {
        try { $script:locked = $mutex.WaitOne(250) } catch [Threading.AbandonedMutexException] { $script:locked = $true }
    } while (-not $script:locked -and [DateTime]::UtcNow -lt $until)
    if (-not $script:locked) { Fail 'A manual connection is still active. Close its own launcher window first.' }
    Wait-Helpers
}
function Start-Connection {
    if (-not [IO.File]::Exists($profilePath)) { Fail 'Save a connection profile before connecting.' }
    Acquire-Launcher
    $t = Get-OwnTask
    if (-not $t) { Register-Connection $false; $t = Get-OwnTask }
    if ($t.State -eq 'Disabled') { Fail 'The Windows task is disabled. Enable it in Task Scheduler.' }
    Release-Launcher
    Start-ScheduledTask -TaskName $taskName -TaskPath '\'
}
function Read-Profile {
    if (-not [IO.File]::Exists($profilePath)) { return $null }
    try {
        $secure = [IO.File]::ReadAllText($profilePath).Trim() | ConvertTo-SecureString
        try { $p = ([Net.NetworkCredential]::new('', $secure).Password | ConvertFrom-Json -ErrorAction Stop) } finally { $secure.Dispose() }
        if ($p.version -ne 1 -or $p.mode -cnotin @('review','routine') -or $p.tunnel -cnotmatch '^tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}$' -or [string]::IsNullOrWhiteSpace($p.key)) { throw 'Invalid profile.' }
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
function Status {
    $t = Get-OwnTask
    $saved = [IO.File]::Exists($profilePath)
    $mode = ''
    if ($saved) { try { $p = Read-Profile; $mode = [string]$p.mode; $p.key = $null } catch { $mode = 'unavailable' } }
    $id = if ([IO.File]::Exists($idPath)) { [IO.File]::ReadAllText($idPath).Trim() } else { '' }
    if ($id -cnotmatch '^tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}$') { $id = '' }
    try { $available = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $available = $true }
    if ($available) { $mutex.ReleaseMutex() }
    $running = -not $available
    $taskRunning = $t -and $t.State -eq 'Running'
    $remaining = (-not $running -and -not $taskRunning -and @(Remaining-Helpers).Count -gt 0)
    $state = if ($taskRunning) { 'Starting / running' } elseif ($running) { 'Manual connection running' } elseif ($remaining) { 'Previous host still running' } else { 'Disconnected' }
    $detail = if ($taskRunning) { 'Waiting for local tunnel status.' } elseif ($running -or $remaining) { 'Close the original launcher to disconnect.' } else { 'Connect when ready.' }
    if ($taskRunning) {
        $info = Get-ScheduledTaskInfo -TaskName $taskName -TaskPath '\'
        $session = Get-ChildItem -LiteralPath $runtime -Directory -Filter 'session-*' -ErrorAction SilentlyContinue | Sort-Object CreationTimeUtc -Descending | Select-Object -First 1
        if ($session -and $session.CreationTimeUtc -ge $info.LastRunTime.ToUniversalTime().AddSeconds(-2)) {
            $log = Join-Path $session.FullName 'events.log'
            if ([IO.File]::Exists($log)) {
                $last = Select-String -LiteralPath $log -Pattern '^[^ ]+ (tunnel\.(?:ready|waiting|still_waiting|exited|reconnecting|restart_limit|readiness_timeout|integrity_failed|stop_timeout)|doctor\.failed|bridge\.stopped)(?:\s|$)' | Select-Object -Last 1
                if ($last) {
                    $event = $last.Matches[0].Groups[1].Value
                    if ($event -eq 'tunnel.ready') { $state = 'Tunnel ready'; $detail = 'Local tunnel reports ready. Check ChatGPT with a tool call.' }
                    elseif ($event -in @('doctor.failed','tunnel.restart_limit','tunnel.integrity_failed','tunnel.stop_timeout','bridge.stopped')) { $state = 'Connection interrupted'; $detail = 'Check the key, tunnel association and installation.' }
                    else { $state = 'Connecting / retrying'; $detail = 'Check your network and runtime key if this persists.' }
                }
            }
        }
    }
    return @{saved=$saved;mode=$mode;tunnel=$id;running=([bool]($running -or $taskRunning -or $remaining));managed=([bool]$taskRunning);startup=([bool]($t -and @($t.Triggers | Where-Object { $null -ne $_ }).Count -eq 1));state=$state;detail=$detail;version=([IO.File]::ReadAllText((Join-Path $root 'package.json')) | ConvertFrom-Json).version;settings=[IO.File]::ReadAllText($settingsPath)}
}
$mutex = $null
$script:locked = $false
$result = $null
try {
    if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Fail 'Open Private Desktop as your normal, non-elevated Windows user.' }
    $input = [Console]::In.ReadToEnd()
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
        $profilePath = Join-Path $runtime 'connection-profile.dpapi'
        $idPath = Join-Path $runtime 'tunnel.id'
        $settingsPath = Join-Path $root 'settings.json'
        $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($root.ToLowerInvariant())))
        $mutex = [Threading.Mutex]::new($false,"Local\PrivatePC-$hash")
        $t = Get-OwnTask
        switch ($request.action) {
            'status' {}
            'start' { if (-not ($t -and $t.State -eq 'Running')) { Start-Connection } }
            'stop' { Stop-Connection; Release-Launcher }
            'startup' {
                Acquire-Launcher
                if ([bool]$request.enabled) {
                    if (-not [IO.File]::Exists($profilePath)) { Fail 'Save your connection profile first.' }
                    if (-not $t) { Register-Connection $true }
                    elseif (@($t.Triggers | Where-Object { $null -ne $_ }).Count -eq 0) { Set-ScheduledTask -TaskName $taskName -TaskPath '\' -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $identity.Name) | Out-Null }
                } elseif ($t -and @($t.Triggers | Where-Object { $null -ne $_ }).Count -eq 1) {
                    Unregister-ScheduledTask -TaskName $taskName -TaskPath '\' -Confirm:$false
                }
                Release-Launcher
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
                if ($key.Length -lt 20 -or $key.Length -gt 3000 -or $key -match '\s') { Fail 'Enter a runtime key without spaces or line breaks.' }
                $profile = @{version=1;mode=$mode;tunnel=$id;key=$key}
                try {
                    $secure = ConvertTo-SecureString -String ($profile | ConvertTo-Json -Compress) -AsPlainText -Force
                    try { $cipher = $secure | ConvertFrom-SecureString } finally { $secure.Dispose() }
                } finally { $profile.key = $null; $key = $null }
                if ($request.reconnect -eq $true) { Stop-Connection } else { Acquire-Launcher }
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
            'saveSettings' {
                Acquire-Launcher
                if ([IO.File]::ReadAllText($settingsPath) -cne [string]$request.original) { Fail 'Settings changed since they were loaded. Reload before saving.' }
                $candidate = $request.settings | ConvertTo-Json -Depth 16 -Compress
                $validator = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$request.validator))
                $node = Join-Path $env:ProgramFiles 'nodejs\node.exe'
                Push-Location -LiteralPath $root
                try {
                    $candidate | & $node --input-type=module-typescript --eval ($validator + [Environment]::NewLine + "import {readFileSync as readInput} from 'node:fs'; validateSettings(process.cwd(),JSON.parse(readInput(0,'utf8')));") 2>$null | Out-Null
                    if ($LASTEXITCODE -ne 0) { Fail 'Settings are invalid. Check drive letters, limits, existing local workspace, and distinct additional folders.' }
                } finally { Pop-Location }
                Write-Atomic $settingsPath ($candidate + [Environment]::NewLine)
                Release-Launcher
            }
            default { Fail 'Unknown local manager operation.' }
        }
        $result = Status
    }
    $result.ok = $true
} catch { $result = @{ok=$false;error=$msg} }
finally {
    if ($mutex) { Release-Launcher; $mutex.Dispose() }
    if ($request -and $request.Contains('key')) { $request.key = $null }
}
[Console]::WriteLine(($result | ConvertTo-Json -Depth 16 -Compress))
