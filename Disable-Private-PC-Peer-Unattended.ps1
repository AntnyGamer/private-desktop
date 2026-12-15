#Requires -Version 7.0
$ErrorActionPreference='Stop'
$taskName='Private PC - reviewed peer'
$task=Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if(-not $task){Write-Host 'No peer startup task found.';return}
if($task.Actions.Count -ne 1 -or $task.Actions[0].Arguments -ne ('-NoLogo -NoProfile -File "'+(Join-Path $PSScriptRoot 'Start-Private-PC-Peer.ps1')+'" -Unattended')){throw 'Task belongs to another installation; not removed.'}
if((Read-Host 'Type DISABLE to stop and remove this peer startup task') -cne 'DISABLE'){return}
Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
Write-Host 'Peer startup task removed.'
