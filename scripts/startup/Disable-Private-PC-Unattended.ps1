#Requires -Version 7.2
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'lib\Common.ps1')
$installRoot = [IO.Path]::GetFullPath((Split-Path -Parent (Split-Path -Parent $PSScriptRoot))).TrimEnd('\')
$taskName='Private PC - reviewed connection'
$exe=Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
$keyPath=Join-Path $installRoot '.runtime\unattended-key.dpapi'
$identity=Assert-StandardUser
$task=Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
if($task){
    Assert-OwnTaskStrict (Test-OwnTaskStrict $task $installRoot $identity $exe) 'Rerun Setup-Private-Desktop.ps1 -Repair to remove the stale task.'
}
if((Read-Host 'Type DISABLE to stop and remove this startup task and its encrypted runtime key') -cne 'DISABLE'){return}
if($task){Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue;Unregister-ScheduledTask -TaskName $taskName -Confirm:$false}
if(Test-Path -LiteralPath $keyPath -PathType Leaf){Remove-Item -LiteralPath $keyPath}
$profilePath=Join-Path $installRoot '.runtime\connection-profile.dpapi'
if(Test-Path -LiteralPath $profilePath -PathType Leaf){Remove-Item -LiteralPath $profilePath}
$preferencePath=Join-Path $installRoot ('.runtime\connect-on-open-' + $identity.User.Value + '.txt')
if(Test-Path -LiteralPath $preferencePath -PathType Leaf){Remove-Item -LiteralPath $preferencePath}
Write-Host 'Startup, connect on open and saved key removed. Revoke the dedicated key in Platform if no longer needed.'
