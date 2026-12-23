#Requires -Version 7.0
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'lib\Common.ps1')
$installRoot = [IO.Path]::GetFullPath((Split-Path -Parent (Split-Path -Parent $PSScriptRoot))).TrimEnd('\')
$taskName='Private PC - reviewed connection'
$exe=Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
$keyPath=Join-Path $installRoot '.runtime\unattended-key.dpapi'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run as a standard user.'}
$task=Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
if($task){
    $check=Test-OwnTaskStrict $task $installRoot $identity $exe
    switch($check.Status){
        'unknown_owner' { throw 'Cannot confirm task ownership; not removed.' }
        'other_user' { throw 'Task belongs to a different user; not removed.' }
        'other_live' { throw "Task belongs to another live installation ($($check.OtherDir)); not removed." }
        'other_stale' { throw "Task points to a missing installation folder ($($check.OtherDir)). Rerun Setup-Private-Desktop.ps1 -Repair to remove the stale task." }
        'invalid' { throw 'Task belongs to another installation; not removed.' }
    }
}
if((Read-Host 'Type DISABLE to stop and remove this startup task and its encrypted runtime key') -cne 'DISABLE'){return}
if($task){Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue;Unregister-ScheduledTask -TaskName $taskName -Confirm:$false}
if(Test-Path -LiteralPath $keyPath -PathType Leaf){Remove-Item -LiteralPath $keyPath}
$profilePath=Join-Path $installRoot '.runtime\connection-profile.dpapi'
if(Test-Path -LiteralPath $profilePath -PathType Leaf){Remove-Item -LiteralPath $profilePath}
$preferencePath=Join-Path $installRoot ('.runtime\connect-on-open-' + $identity.User.Value + '.txt')
if(Test-Path -LiteralPath $preferencePath -PathType Leaf){Remove-Item -LiteralPath $preferencePath}
Write-Host 'Startup, connect on open and saved key removed. Revoke the dedicated key in Platform if no longer needed.'
