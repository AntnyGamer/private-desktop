#Requires -Version 7.0
$ErrorActionPreference = 'Stop'
Write-Host 'This adds a shortcut to open the normal Private PC launcher at Windows sign-in.'
Write-Host 'It does not store a key, grant TRUST, or connect until you enter credentials.'
if ((Read-Host 'Type ENABLE to add the current-user shortcut') -cne 'ENABLE') { return }
$folder = [Environment]::GetFolderPath('Startup')
if (-not $folder) { throw 'Cannot locate the current-user Startup folder.' }
$target = Join-Path $PSScriptRoot 'Start-Private-PC.cmd'
if (-not (Test-Path -LiteralPath $target -PathType Leaf)) { throw 'Launcher missing.' }
$link = Join-Path $folder 'Private PC.lnk'
if (Test-Path -LiteralPath $link) { throw 'Startup shortcut already exists. Remove it before replacing.' }
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($link)
$shortcut.TargetPath = $target
$shortcut.WorkingDirectory = $PSScriptRoot
$shortcut.Description = 'Private PC reviewed launcher (credentials entered locally)'
$shortcut.Save()
Write-Host 'Startup shortcut added. No connection has been started.'
