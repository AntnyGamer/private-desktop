#Requires -Version 7.0
$ErrorActionPreference='Stop'
$taskName='Private PC - reviewed connection'
$keyPath=Join-Path $PSScriptRoot '.runtime\unattended-key.dpapi'
$task=Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if($task -and ($task.Actions.Count -ne 1 -or $task.Actions[0].Arguments -cne ('-NoLogo -NoProfile -File "'+(Join-Path $PSScriptRoot 'Start-Probe.ps1')+'" -Desktop -Unattended'))){throw 'Task belongs to another installation; not removed.'}
if((Read-Host 'Type DISABLE to stop and remove this startup task and its encrypted runtime key') -cne 'DISABLE'){return}
if($task){Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue;Unregister-ScheduledTask -TaskName $taskName -Confirm:$false}
if(Test-Path -LiteralPath $keyPath -PathType Leaf){Remove-Item -LiteralPath $keyPath}
$profilePath=Join-Path $PSScriptRoot '.runtime\connection-profile.dpapi'
if(Test-Path -LiteralPath $profilePath -PathType Leaf){Remove-Item -LiteralPath $profilePath}
$preferencePath=Join-Path $PSScriptRoot ('.runtime\connect-on-open-' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value + '.txt')
if(Test-Path -LiteralPath $preferencePath -PathType Leaf){Remove-Item -LiteralPath $preferencePath}
Write-Host 'Startup, connect on open and saved key removed. Revoke the dedicated key in Platform if no longer needed.'
