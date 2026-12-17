#Requires -Version 7.0
param([switch]$Unattended)
$ErrorActionPreference='Stop'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run as a standard user.'}
Write-Host 'This starts a local-only peer reachable through your own authenticated SSH account.'
Write-Host 'Keep this window open. Review in ChatGPT is the default; TRUST grants the configured session.'
$grant=if($Unattended){''}else{Read-Host 'Type TRUST only for a private, authorized SSH account, or press Enter to review requests'}
$env:PRIVATE_PC_GRANT=if($grant -ceq 'TRUST'){'trusted'}else{'review'}
$installHash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($PSScriptRoot.ToLowerInvariant())))
$mutex=[Threading.Mutex]::new($false,"Local\PrivatePC-$installHash")
$acquired=$false
$previousEncoding=[Console]::OutputEncoding
try {
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
try{$acquired=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$acquired=$true}
if(-not $acquired){throw 'This installation already has a launcher running.'}
$hostPath=Join-Path $PSScriptRoot '.runtime\PrivatePC-v2.exe'
$until=[DateTime]::UtcNow.AddSeconds(5)
do {
    $remaining=@(Get-Process -Name 'PrivatePC-v2' -ErrorAction SilentlyContinue | Where-Object { $_.Path -ieq $hostPath })
    if($remaining.Count){Start-Sleep -Milliseconds 200}
} while($remaining.Count -and [DateTime]::UtcNow -lt $until)
if($remaining.Count){throw 'Previous Private Desktop helper is still running. Close its launcher before reconnecting.'}

if($Unattended){$env:PRIVATE_PC_UNATTENDED='1'}else{Remove-Item Env:PRIVATE_PC_UNATTENDED -ErrorAction SilentlyContinue}
$launcherTicks=(Get-Process -Id $PID).StartTime.ToUniversalTime().Ticks
& (Join-Path $PSScriptRoot '.runtime\PrivatePC-v2.exe') peer ([string]$PID) ([string]$launcherTicks);exit $LASTEXITCODE}
finally {try{[Console]::OutputEncoding=$previousEncoding}finally{Remove-Item Env:PRIVATE_PC_GRANT,Env:PRIVATE_PC_UNATTENDED -ErrorAction SilentlyContinue;if($acquired){$mutex.ReleaseMutex()};$mutex.Dispose()}}
