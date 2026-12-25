#Requires -Version 7.0
param([switch]$Unattended,[switch]$Trusted,[switch]$Routine,[switch]$SshOnly)
$ErrorActionPreference='Stop'
if($Trusted -and $Routine){throw 'Choose either -Trusted or -Routine, not both.'}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run as a standard user.'}
$installHash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($PSScriptRoot.ToLowerInvariant())))
$mutex=[Threading.Mutex]::new($false,"Local\PrivatePC-peer-$installHash")
$acquired=$false
$previousEncoding=[Console]::OutputEncoding
try {
    [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
    try{$acquired=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$acquired=$true}
    if(-not $acquired){throw 'A Private Desktop peer is already running for this installation.'}
    $hostPath=Join-Path $PSScriptRoot '.runtime\PrivatePC-v2.exe'
    if(-not (Test-Path -LiteralPath $hostPath -PathType Leaf)){throw 'Private Desktop helper is missing. Run Setup-Private-Desktop.cmd first.'}
    if($Unattended){
        $env:PRIVATE_PC_UNATTENDED='1'
        Remove-Item Env:PRIVATE_PC_GRANT,Env:PRIVATE_PC_DIRECT_PAIR,Env:PRIVATE_PC_PRINT_CODE -ErrorAction SilentlyContinue
    }else{
        Remove-Item Env:PRIVATE_PC_UNATTENDED -ErrorAction SilentlyContinue
        $env:PRIVATE_PC_GRANT=if($Trusted){'trusted'}elseif($Routine){'routine'}else{'review'}
        if($SshOnly){
            Remove-Item Env:PRIVATE_PC_DIRECT_PAIR,Env:PRIVATE_PC_PRINT_CODE -ErrorAction SilentlyContinue
        }else{
            $env:PRIVATE_PC_DIRECT_PAIR='1'
            $env:PRIVATE_PC_PRINT_CODE='1'
        }
    }
    if($Trusted -and -not $Unattended){Write-Host 'Starting peer in one-session TRUST mode (review mode is the default).'}
    elseif($Routine -and -not $Unattended){Write-Host 'Starting peer in ROUTINE mode (non-dangerous authorized tools run automatically).'}
    elseif($SshOnly){Write-Host 'Starting loopback SSH-only peer (review mode).'}
    $launcherTicks=(Get-Process -Id $PID).StartTime.ToUniversalTime().Ticks
    Push-Location -LiteralPath $PSScriptRoot
    try {
        & $hostPath peer ([string]$PID) ([string]$launcherTicks)
        exit $LASTEXITCODE
    } finally {
        Pop-Location
    }
} finally {
    try{[Console]::OutputEncoding=$previousEncoding}finally{
        Remove-Item Env:PRIVATE_PC_GRANT,Env:PRIVATE_PC_UNATTENDED,Env:PRIVATE_PC_DIRECT_PAIR,Env:PRIVATE_PC_PRINT_CODE -ErrorAction SilentlyContinue
        if($acquired){$mutex.ReleaseMutex()}
        $mutex.Dispose()
    }
}
