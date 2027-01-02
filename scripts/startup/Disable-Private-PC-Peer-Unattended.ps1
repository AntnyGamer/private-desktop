#Requires -Version 7.2
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'lib\Common.ps1')
$installRoot = [IO.Path]::GetFullPath((Split-Path -Parent (Split-Path -Parent $PSScriptRoot))).TrimEnd('\')
$identity=Assert-StandardUser
$taskName='Private PC - reviewed peer'
$exe=Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
$task=Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
if(-not $task){Write-Host 'No peer startup task found.';return}
Assert-OwnTaskStrict (Test-OwnTaskStrict $task $installRoot $identity $exe 'Start-Private-PC-Peer.ps1' ' -Unattended') 'Rerun Setup-Private-Desktop.ps1 -Repair to remove the stale task.'
if((Read-Host 'Type DISABLE to stop and remove this peer startup task') -cne 'DISABLE'){return}
Stop-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
Write-Host 'Peer startup task removed.'
