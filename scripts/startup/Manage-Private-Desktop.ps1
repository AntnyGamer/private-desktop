#Requires -Version 7.2
[CmdletBinding()]
param([ValidateSet('Status','Start','Stop','Restart','EnableStartup')][string]$Action)
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'lib\Common.ps1')
$installRoot = [IO.Path]::GetFullPath((Split-Path -Parent (Split-Path -Parent $PSScriptRoot))).TrimEnd('\')
$taskName='Private PC - reviewed connection'
$exe=Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
$script=Join-Path $installRoot 'Start-Probe.ps1'
$arguments='-NoLogo -NoProfile -File "'+$script+'" -Desktop -Unattended'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run as a standard user.'}
if(-not $Action){
    $Action=Read-Host 'Choose Status, Start, Stop, Restart, or EnableStartup'
    if($Action -notin @('Status','Start','Stop','Restart','EnableStartup')){return}
}
$task=Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
if($task){
    $check=Test-OwnTaskStrict $task $installRoot $identity $exe
    switch($check.Status){
        'unknown_owner' { throw 'Cannot confirm task ownership; no action taken.' }
        'other_user' { throw 'Task belongs to a different user; no action taken.' }
        'other_live' { throw "Task belongs to another live installation at: $($check.OtherDir). No action taken." }
        'other_stale' { throw "Task points to a missing installation folder: $($check.OtherDir). Rerun setup with -Repair to recover the stale task." }
        'invalid' { throw 'Task does not match Private Desktop security requirements; no action taken.' }
    }
}
if($Action -eq 'EnableStartup'){
    if($task){Write-Host 'Automatic startup is already registered.';return}
    & (Join-Path $PSScriptRoot 'Enable-Private-PC-Unattended.ps1') -StartupOnly
    return
}
if($Action -eq 'Status'){
    [pscustomobject]@{
        SavedProfile=(Test-Path -LiteralPath (Join-Path $installRoot '.runtime\connection-profile.dpapi') -PathType Leaf)
        AutomaticStartup=($null -ne $task)
        TaskState=if($task){[string]$task.State}else{'Not registered'}
        LastRun=if($task){(Get-ScheduledTaskInfo -TaskName $taskName -TaskPath '\').LastRunTime}else{$null}
    }
    Write-Host 'Task state does not prove tunnel connectivity. Check get_config from ChatGPT.'
    return
}
if(-not $task){throw 'No automatic startup task is registered. Use EnableStartup with an existing saved profile.'}
if($Action -in @('Start','Restart') -and (Test-ChatGptTunnelActive $installRoot)){
    throw $script:PrivateBlockedByChatGptMessage
}
if($Action -in @('Stop','Restart') -and $task.State -in @('Running','Queued')){
    if((Read-Host 'Type STOP to disconnect this task and stop its active work') -cne 'STOP'){return}
    if($Action -eq 'Restart' -and (Test-ChatGptTunnelActive $installRoot)){throw $script:PrivateBlockedByChatGptMessage}
    Stop-ScheduledTask -TaskName $taskName -TaskPath '\'
    $deadline=(Get-Date).AddSeconds(15)
    do {Start-Sleep -Milliseconds 250;$task=Get-ScheduledTask -TaskName $taskName -TaskPath '\'} while($task.State -in @('Running','Queued') -and (Get-Date) -lt $deadline)
    if($task.State -in @('Running','Queued')){throw 'Task is still running; no second launch attempted.'}
}
if($Action -in @('Start','Restart') -and $task.State -notin @('Running','Queued')){
    if(Test-ChatGptTunnelActive $installRoot){throw $script:PrivateBlockedByChatGptMessage}
    Start-ScheduledTask -TaskName $taskName -TaskPath '\'
    Write-Host 'Start requested. Check tunnel readiness using ChatGPT.'
}elseif($Action -eq 'Stop'){Write-Host 'Automatic connection task stopped; sign-in registration remains.'}
else{Write-Host 'Automatic connection task is already running.'}
