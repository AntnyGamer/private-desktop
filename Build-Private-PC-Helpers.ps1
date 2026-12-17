#Requires -Version 7.0
$ErrorActionPreference='Stop'
$runtime=Join-Path $PSScriptRoot '.runtime'
New-Item -Path $runtime -ItemType Directory -Force | Out-Null
$csc=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$source=Join-Path $PSScriptRoot 'windows\Helper.cs'
$icon=Join-Path $PSScriptRoot 'assets\private-desktop.ico'
$target=Join-Path $runtime 'PrivatePC-v2.exe'
$temp=Join-Path $runtime ('helper-build-'+[Guid]::NewGuid().ToString('N')+'.exe')
try {
    & $csc /nologo /platform:x64 /optimize+ /r:System.Security.dll /target:exe ('/out:'+$temp) ('/win32icon:'+$icon) $source
    if($LASTEXITCODE -ne 0){throw 'Could not build PrivatePC-v2.exe. Check the .NET Framework compiler.'}
    [IO.File]::Move($temp,$target,$true)
} finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
Write-Host 'Private Desktop helper compiled.'
