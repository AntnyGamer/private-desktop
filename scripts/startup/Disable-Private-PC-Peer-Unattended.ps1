#Requires -Version 7.2
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'lib\Common.ps1')
$installRoot = [IO.Path]::GetFullPath((Split-Path -Parent (Split-Path -Parent $PSScriptRoot))).TrimEnd('\')
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run as a standard user.'}
$taskName='Private PC - reviewed peer'
$exe=Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
$task=Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
if(-not $task){Write-Host 'No peer startup task found.';return}
$check=Test-OwnTaskStrict $task $installRoot $identity $exe 'Start-Private-PC-Peer.ps1' ' -Unattended'
switch($check.Status){
    'unknown_owner' { throw 'Cannot confirm task ownership; not removed.' }
    'other_user' { throw 'Task belongs to a different user; not removed.' }
    'other_live' { throw "Task belongs to another live installation ($($check.OtherDir)); not removed." }
    'other_stale' { throw "Task points to a missing installation folder ($($check.OtherDir)). Rerun Setup-Private-Desktop.ps1 -Repair to remove the stale task." }
    'invalid' { throw 'Task belongs to another installation or does not meet security requirements; not removed.' }
}
if((Read-Host 'Type DISABLE to stop and remove this peer startup task') -cne 'DISABLE'){return}
Stop-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
Write-Host 'Peer startup task removed.'
