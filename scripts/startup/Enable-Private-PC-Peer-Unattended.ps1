#Requires -Version 7.2
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'lib\Common.ps1')
$installRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$identity=Assert-StandardUser
$taskName='Private PC - reviewed peer'
if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue){throw 'Peer startup task already exists.'}
if (Get-ScheduledTask -TaskName 'Private PC - reviewed connection' -ErrorAction SilentlyContinue){throw 'Disable the main connector task on this peer first.'}
if ((Read-Host 'Type ENABLE to launch the loopback peer after sign-in, requiring approval in ChatGPT for each action') -cne 'ENABLE'){return}
$exe=Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
if(-not (Test-Path -LiteralPath $exe -PathType Leaf)){throw 'PowerShell 7.2 or newer must be installed under Program Files\PowerShell\7.'}
$script=Join-Path $installRoot 'Start-Private-PC-Peer.ps1'
$action=New-ScheduledTaskAction -Execute $exe -Argument ('-NoLogo -NoProfile -File "'+$script+'" -Unattended') -WorkingDirectory $installRoot
$trigger=New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
$principal=New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
$settings=New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 5) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Private PC reviewed SSH peer, current-user sign-in only' | Out-Null
Write-Host 'Peer startup registered. No connection has been started. It will start at next sign-in.'
