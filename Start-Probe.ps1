#Requires -Version 7.0
param([switch]$Desktop,[switch]$Unattended,[switch]$ManualReview,[switch]$TrustedSession,[switch]$UnrestrictedSession)
$ErrorActionPreference = 'Stop'
if (($Unattended -and ($ManualReview -or $TrustedSession -or $UnrestrictedSession)) -or ($ManualReview -and ($TrustedSession -or $UnrestrictedSession)) -or ($TrustedSession -and $UnrestrictedSession)){throw 'Choose one launch mode.'}
if (($TrustedSession -or $UnrestrictedSession) -and -not $Desktop){throw 'Trusted and unrestricted sessions are available only for the desktop launcher.'}
if ($Unattended -and -not $Desktop) {throw 'Unattended mode is for the reviewed desktop only.'}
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

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run Private Desktop as a standard, non-elevated user.'
}
$profilePath=Join-Path $PSScriptRoot '.runtime\connection-profile.dpapi'
$useSaved=$Desktop -and -not $ManualReview -and (Test-Path -LiteralPath $profilePath -PathType Leaf)
$profile=$null
if($useSaved){
    $protected=Get-Content -Raw -LiteralPath $profilePath | ConvertTo-SecureString
    try {$profile=([Net.NetworkCredential]::new('', $protected).Password | ConvertFrom-Json -ErrorAction Stop)} finally {$protected.Dispose()}
    if($profile.version -ne 1 -or $profile.mode -cnotin @('routine','review','unrestricted') -or $profile.tunnel -cnotmatch '^tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}$' -or [string]::IsNullOrWhiteSpace($profile.key)){throw 'Invalid saved connection profile. Reconfigure locally.'}
}
if ($Desktop) {
    if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'settings.json') -PathType Leaf)) { throw 'Run scripts/Setup-Private-Desktop.ps1 locally before starting Private Desktop.' }
    $settings = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'settings.json') | ConvertFrom-Json
    if($UnrestrictedSession){Write-Host 'Private PC | One-time UNRESTRICTED session. Close this window or press Ctrl+C to disconnect.' -ForegroundColor Red}elseif($TrustedSession){Write-Host 'Private PC | One-time trusted session. Close this window or press Ctrl+C to disconnect.'}elseif($useSaved){Write-Host ('Private PC | Saved '+$profile.mode+' approval mode. Close or stop the task to disconnect.')}elseif($Unattended){Write-Host 'Private PC | Automatic reviewed session. Close or stop the task to disconnect.'}else{Write-Host 'Private PC | Manual session. Close this window or press Ctrl+C to disconnect.'}
    Write-Host "Default workspace: $($settings.root)"
    if($settings.ordinaryDrives){Write-Host ("Ordinary authorized drives: "+($settings.ordinaryDrives -join ", "))}
    if(($useSaved -and -not $TrustedSession -and -not $UnrestrictedSession) -or $Unattended){Write-Host 'Duration: until stopped.'}else{Write-Host "Session duration: $($settings.sessionMinutes) minutes"}
    Write-Host 'Commands run as you. They can reach files, credentials and network resources outside the workspace.' -ForegroundColor Yellow
    Write-Host 'Use only on your private personal tunnel. ChatGPT may still request confirmation.'
    $grant = if($UnrestrictedSession){
        if((Read-Host 'Type UNRESTRICTED to disable ALL restrictions for this session only; press Enter to cancel') -cne 'UNRESTRICTED'){Write-Host 'Launch cancelled.';return}
        'unrestricted'
    }elseif($TrustedSession){
        if((Read-Host 'Type TRUST to authorize this session only (including shell commands); press Enter to cancel') -cne 'TRUST'){Write-Host 'Launch cancelled.';return}
        'trusted'
    }elseif($useSaved){[string]$profile.mode}elseif($Unattended -or $ManualReview){''}else{
        $choice=Read-Host 'Type ROUTINE for ordinary actions, TRUST for low-friction, UNRESTRICTED for NO restrictions (this session only), or Enter for individual reviews'
        if($choice -ceq 'UNRESTRICTED'){'unrestricted'}elseif($choice -ceq 'TRUST'){'trusted'}elseif($choice -ceq 'ROUTINE'){'routine'}elseif($choice -ceq ''){''}else{throw 'Invalid approval preference.'}
    }
    if($grant -ceq 'trusted'){Write-Host 'TRUST allows callers on this tunnel to use many enabled tools without review in ChatGPT. Sensitive operations still require approval.'}
    if($grant -ceq 'unrestricted'){Write-Host 'UNRESTRICTED disables ALL approval prompts, path/hidden-file/dotfile blocks, blocked terms, redaction, shell/SSH allowlists, and browser/URL origin/IP restrictions for this session.' -ForegroundColor Red}
} else {
    Write-Host 'Private PC browser test for a dedicated personal OpenAI tunnel.'
    Write-Host 'Entering credentials authorizes one temporary receipt per surface for 30 minutes.'
    Write-Host 'No general files, shell or SSH. Press Ctrl+C to disconnect. Use a restricted runtime key.'
}
$idFile = Join-Path $PSScriptRoot '.runtime\tunnel.id'
if($useSaved){
    if(-not (Test-Path -LiteralPath $idFile -PathType Leaf) -or [IO.File]::ReadAllText($idFile).Trim() -cne $profile.tunnel){throw 'Tunnel ID changed. Reconfigure the saved profile locally.'}
    $id=[string]$profile.tunnel
} elseif (Test-Path -LiteralPath $idFile -PathType Leaf) {
    $id = [IO.File]::ReadAllText($idFile).Trim()
    if ($id -cnotmatch '^tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}$') {
        throw 'Check the configured tunnel ID before entering a key.'
    }
    Write-Host ('Using the configured tunnel ending in ' + $id.Substring($id.Length - 4) + '.')
} else {
    if($Unattended){throw 'Configured tunnel ID required.'}
    $id = Read-Host 'Tunnel ID'
}
$key = if($useSaved){$null}elseif($Unattended){Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '.runtime\unattended-key.dpapi') | ConvertTo-SecureString}else{Read-Host 'Runtime key (Tunnels Read and Use)' -AsSecureString}
$info = [Diagnostics.ProcessStartInfo]::new()
if ($Desktop) {
    $info.FileName = Join-Path $PSScriptRoot '.runtime\PrivatePC-v2.exe'
    $info.ArgumentList.Add('host')
    $info.ArgumentList.Add([string]$PID)
    $info.ArgumentList.Add([string]([Diagnostics.Process]::GetCurrentProcess().StartTime.ToUniversalTime().Ticks))
} else {
    . (Join-Path $PSScriptRoot 'scripts\lib\Common.ps1')
    $nodeVer = Get-PinnedScriptVersion (Join-Path $PSScriptRoot 'scripts\Install-Private-Desktop-Node.ps1') ''
    $preferredNode = if ($nodeVer) { Join-Path $PSScriptRoot ".runtime\node-v$nodeVer\node.exe" } else { '' }
    $info.FileName = if ($preferredNode -and (Test-Path -LiteralPath $preferredNode -PathType Leaf)) { $preferredNode } else {
        Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '.runtime') -Directory -Filter 'node-v*' -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending |
            ForEach-Object { Join-Path $_.FullName 'node.exe' } |
            Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
            Select-Object -First 1
    }
    if (-not $info.FileName) { throw 'Private Node.js runtime unavailable. Run Setup-Private-Desktop.cmd to repair.' }
    $info.ArgumentList.Add('src/start.ts')
    $info.ArgumentList.Add('--tunnel')
}
$info.WorkingDirectory = $PSScriptRoot
$info.UseShellExecute = $false
$info.RedirectStandardInput = $true
$info.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
$info.Environment.Clear()
if ($Unattended -or ($useSaved -and -not $TrustedSession -and -not $UnrestrictedSession)) { $info.Environment['PRIVATE_PC_UNATTENDED'] = '1' }
if ($Desktop -and $grant -ceq 'routine') {$info.Environment['PRIVATE_PC_GRANT']='routine'}
if ($Desktop -and -not $Unattended -and $grant -ceq 'trusted') { $info.Environment['PRIVATE_PC_GRANT'] = 'trusted' }
if ($Desktop -and $grant -ceq 'unrestricted') { $info.Environment['PRIVATE_PC_GRANT'] = 'unrestricted' }
foreach ($name in @('SystemRoot','WINDIR','SystemDrive','TEMP','TMP','USERPROFILE','HOMEDRIVE','HOMEPATH','LOCALAPPDATA','APPDATA','ProgramFiles','ProgramFiles(x86)','ProgramW6432','ProgramData','ComSpec','PATHEXT','USERNAME','USERDOMAIN','USERDOMAIN_ROAMINGPROFILE','COMPUTERNAME','OS','PROCESSOR_ARCHITECTURE','PROCESSOR_IDENTIFIER','NUMBER_OF_PROCESSORS')) {
    $value = [Environment]::GetEnvironmentVariable($name)
    if ($null -ne $value) { $info.Environment[$name] = $value }
}
$child = [Diagnostics.Process]::Start($info)
try {
    try {
        $child.StandardInput.WriteLine($id)
        if ($useSaved) {
            $child.StandardInput.WriteLine([string]$profile.key)
            $profile.key = $null
        } else {
            $child.StandardInput.WriteLine([Net.NetworkCredential]::new('', $key).Password)
        }
    } finally {
        $child.StandardInput.Close()
        if ($profile) { $profile.key = $null }
        if ($key) { $key.Dispose() }
    }
    $child.WaitForExit()
    exit $child.ExitCode
} finally {
    if (-not $child.HasExited -and -not $child.WaitForExit(3000)) {
        $child.Kill($true)
    }
    $child.Dispose()
}

} finally {try{[Console]::OutputEncoding=$previousEncoding}finally{if($acquired){$mutex.ReleaseMutex()};$mutex.Dispose()}}
