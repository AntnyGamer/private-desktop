#Requires -Version 7.0
param([switch]$ManualOnly,[switch]$StartupOnly)
if($ManualOnly -and $StartupOnly){throw "Choose one setup mode."}
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'lib\Common.ps1')
$installRoot = [IO.Path]::GetFullPath((Split-Path -Parent (Split-Path -Parent $PSScriptRoot))).TrimEnd('\')
$exe = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run as a standard user.'}
$taskName='Private PC - reviewed connection'
$keyPath=Join-Path $installRoot '.runtime\connection-profile.dpapi'
$oldPath=Join-Path $installRoot '.runtime\unattended-key.dpapi'
$idFile=Join-Path $installRoot '.runtime\tunnel.id'
if(-not (Test-Path -LiteralPath $idFile -PathType Leaf)){throw 'Configure your dedicated tunnel ID first.'}
$id=[IO.File]::ReadAllText($idFile).Trim()
if($id -cnotmatch '^tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}$'){throw 'Invalid tunnel ID.'}
if(Test-Path -LiteralPath (Join-Path ([Environment]::GetFolderPath('Startup')) 'Private PC.lnk')){throw 'Remove the old interactive startup shortcut first.'}
if(Get-ScheduledTask -TaskName 'Private PC - reviewed peer' -TaskPath '\' -ErrorAction SilentlyContinue){throw 'Disable the peer startup task on this PC before enabling the main connection task.'}
$existingTask=Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
if($existingTask){
    $check=Test-OwnTaskStrict $existingTask $installRoot $identity $exe
    switch($check.Status){
        'unknown_owner' { throw 'Cannot confirm existing startup task ownership.' }
        'other_user' { throw 'A startup task with this name already belongs to another user.' }
        'other_live' { throw "A startup task already exists for another live installation at: $($check.OtherDir)" }
        'other_stale' { throw "A stale startup task points to a missing folder: $($check.OtherDir). Run scripts/Setup-Private-Desktop.ps1 -Repair to clean it up." }
        default { throw 'Disable the existing startup task first.' }
    }
}
function Register-PrivateStartup {
    $exe=Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
    $script=Join-Path $installRoot 'Start-Probe.ps1'
    $action=New-ScheduledTaskAction -Execute $exe -Argument ('-NoLogo -NoProfile -File "'+$script+'" -Desktop -Unattended') -WorkingDirectory $installRoot
    $trigger=New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
    $principal=New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
    $settings=New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 5) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Private PC: saved encrypted restricted key, scoped approvals, current-user sign-in only' | Out-Null
}
if($StartupOnly){
    if(-not (Test-Path -LiteralPath $keyPath -PathType Leaf)){throw 'Save a connection profile before registering automatic startup.'}
    if((Read-Host 'Type ENABLE to start your already saved reviewed connection at sign-in') -cne 'ENABLE'){return}
    Register-PrivateStartup
    Write-Host 'Automatic startup registered using the existing encrypted profile; the key and approval mode were not changed.'
    return
}

if((Test-Path -LiteralPath $keyPath) -or (Test-Path -LiteralPath $oldPath)){throw 'A saved credential already exists. Disable the old setup first.'}
Write-Host 'One-time setup: remember your private tunnel key and approval preference.'
Write-Host 'REVIEW: approve each action locally.'
Write-Host 'ROUTINE: allow ordinary file reads and edits in locally authorized folders and drives without repeated prompts.'
Write-Host 'Review sensitive requests in ChatGPT. Routine diagnostics and exact saved commands can run automatically.'
Write-Host 'The restricted runtime key and preference are encrypted for your Windows account with DPAPI. Other software running as your account may decrypt them.'
if ((Read-Host 'Type ENABLE to save this connection profile') -cne 'ENABLE'){return}
$choice=Read-Host 'Type ROUTINE to remember ordinary file approvals, or press Enter for REVIEW'
if($choice -ceq 'ROUTINE'){$mode='routine'}elseif($choice -ceq ''){$mode='review'}else{throw 'Invalid approval preference.'}
$key=Read-Host 'Enter the restricted Tunnels Read and Use runtime key once' -AsSecureString
$created=$false
try {
    if($key.Length -lt 20){throw 'Invalid runtime key.'}
    $profile=@{version=1;mode=$mode;tunnel=$id;key=[Net.NetworkCredential]::new('', $key).Password}
    try {
        $protected=ConvertTo-SecureString -String ($profile | ConvertTo-Json -Compress) -AsPlainText -Force
        try {$cipher=$protected | ConvertFrom-SecureString}finally{$protected.Dispose()}
    }finally{$profile.key=$null}
    $stream=[IO.File]::Open($keyPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    $created=$true
    try {$writer=[IO.StreamWriter]::new($stream,[Text.UTF8Encoding]::new($false));try{$writer.Write($cipher)}finally{$writer.Dispose()}}finally{$stream.Dispose()}
}catch{if($created){Remove-Item -LiteralPath $keyPath -ErrorAction SilentlyContinue};throw}
finally{$key.Dispose()}
try {
    if(-not $ManualOnly){
        Register-PrivateStartup
    }
}catch{Remove-Item -LiteralPath $keyPath -ErrorAction SilentlyContinue;throw}
if($ManualOnly){Write-Host 'Saved. Start-Private-PC.cmd now connects without startup prompts.'}
else{Write-Host 'Saved. Start-Private-PC.cmd now connects without startup prompts, and the task starts automatically at next sign-in.'}
