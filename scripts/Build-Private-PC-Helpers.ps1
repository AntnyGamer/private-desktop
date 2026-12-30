#Requires -Version 7.2
[CmdletBinding()]
param([switch]$Force)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'lib\Common.ps1')
$root=Split-Path -Parent $PSScriptRoot
$runtime=Join-Path $root '.runtime'
New-Item -Path $runtime -ItemType Directory -Force | Out-Null
$source=Join-Path $root 'windows\Helper.cs'
$shared=Join-Path $root 'windows\Shared.cs'
$icon=Join-Path $root 'windows\assets\private-desktop.ico'
$target=Join-Path $runtime 'PrivatePC-v2.exe'
$marker=Join-Path $runtime '.helper-build-hash'
$null=Invoke-CscBuild -Target $target -Marker $marker -HashPaths @($source,$shared,$icon) -TempDir $runtime -TempPrefix 'helper-build-' `
    -CscArgs @('/nologo','/platform:x64','/optimize+','/r:System.Security.dll','/target:exe',('/win32icon:'+$icon),$source,$shared) `
    -Label 'PrivatePC-v2.exe' -Force:$Force
