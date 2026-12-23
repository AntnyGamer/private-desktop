#Requires -Version 7.0
[CmdletBinding()]
param([switch]$Force)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$runtime=Join-Path $root '.runtime'
New-Item -Path $runtime -ItemType Directory -Force | Out-Null
$csc=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$source=Join-Path $root 'windows\Helper.cs'
$icon=Join-Path $root 'windows\assets\private-desktop.ico'
$target=Join-Path $runtime 'PrivatePC-v2.exe'
$marker=Join-Path $runtime '.helper-build-hash'

$cscInfo=[IO.FileInfo]::new($csc)
$hashInput=@(
    (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash,
    (Get-FileHash -LiteralPath $icon -Algorithm SHA256).Hash,
    "$($cscInfo.Length):$($cscInfo.LastWriteTimeUtc.Ticks)"
) -join '|'
$fingerprint=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($hashInput)))
if(-not $Force -and (Test-Path -LiteralPath $target -PathType Leaf) -and [IO.File]::Exists($marker) -and ([IO.File]::ReadAllText($marker).Trim() -ceq $fingerprint)){
    Write-Host 'Private Desktop helper is already up to date.'
    return
}

Get-ChildItem -LiteralPath $runtime -File -Filter 'helper-build-*.exe' -ErrorAction SilentlyContinue | Where-Object {
    $_.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddMinutes(-15)
} | Remove-Item -Force -ErrorAction SilentlyContinue

$temp=Join-Path $runtime ('helper-build-'+[Guid]::NewGuid().ToString('N')+'.exe')
try {
    & $csc /nologo /platform:x64 /optimize+ /r:System.Security.dll /target:exe ('/out:'+$temp) ('/win32icon:'+$icon) $source
    if($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $temp -PathType Leaf)){throw 'Could not build PrivatePC-v2.exe. Check the .NET Framework compiler.'}
    $moved=$false
    for($attempt=1;$attempt -le 6 -and -not $moved;$attempt++){
        try{ [IO.File]::Move($temp,$target,$true); $moved=$true }
        catch [IO.IOException]{ if($attempt -eq 6){throw}; Start-Sleep -Milliseconds (200*$attempt) }
    }
    [IO.File]::WriteAllText($marker,$fingerprint)
} finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
Write-Host 'Private Desktop helper compiled.'
