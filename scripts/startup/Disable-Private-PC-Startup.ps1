#Requires -Version 7.0
$ErrorActionPreference = 'Stop'
$installRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$link = Join-Path ([Environment]::GetFolderPath('Startup')) 'Private PC.lnk'
if (-not (Test-Path -LiteralPath $link -PathType Leaf)) { Write-Host 'No startup shortcut found.'; return }
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($link)
if ($shortcut.TargetPath -ine (Join-Path $installRoot 'Start-Private-PC.cmd')) { throw 'Shortcut belongs to another installation; not removed.' }
if ((Read-Host 'Type DISABLE to remove this startup shortcut') -cne 'DISABLE') { return }
Remove-Item -LiteralPath $link
Write-Host 'Startup shortcut removed. Close any running launcher separately.'
