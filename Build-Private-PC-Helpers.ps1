#Requires -Version 7.0
$ErrorActionPreference='Stop'
$runtime=Join-Path $PSScriptRoot '.runtime'
New-Item -Path $runtime -ItemType Directory -Force | Out-Null
$csc=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$source=Join-Path $PSScriptRoot 'windows\Helper.cs'
$common=@('/nologo','/platform:x64','/optimize+','/r:System.Windows.Forms.dll','/r:System.Drawing.dll','/r:System.Security.dll')
foreach($build in @(@('exe','PrivatePC-v2.exe'),@('winexe','PrivatePC-review.exe'))){
    $target=Join-Path $runtime $build[1]
    & $csc @common ('/target:'+$build[0]) ('/out:'+$target) $source
    if($LASTEXITCODE -ne 0){throw ('Could not build '+$build[1]+'. Stop Private Desktop before rebuilding.')}
}
Write-Host 'Private Desktop helpers compiled.'
