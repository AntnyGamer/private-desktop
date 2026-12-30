#Requires -Version 7.2
[CmdletBinding()]
param([switch]$CreateShortcuts,[switch]$UpdateStaleShortcuts,[switch]$Force)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Build Private Desktop as your normal, non-elevated Windows user.'
}
. (Join-Path $PSScriptRoot 'lib\Common.ps1')
$root = Split-Path -Parent $PSScriptRoot
$runtime = Join-Path $root '.runtime'
New-Item -Path $runtime -ItemType Directory -Force | Out-Null
$target = Join-Path $root 'Private Desktop.exe'
$source = Join-Path $root 'windows\Manager.cs'
$shared = Join-Path $root 'windows\Shared.cs'
$controller = Join-Path $root 'windows\Manager.ps1'
$validator = Join-Path $root 'src\settings-policy.ts'
$devices = Join-Path $root 'src\peer-policy.ts'
$icon = Join-Path $root 'windows\assets\private-desktop.ico'
$marker = Join-Path $runtime '.manager-build-hash'
$null = Invoke-CscBuild -Target $target -Marker $marker -HashPaths @($source,$shared,$controller,$validator,$devices,$icon) `
    -TempDir $root -TempPrefix '.manager-' `
    -CscArgs @('/nologo','/target:winexe','/platform:x64','/optimize+','/r:System.Windows.Forms.dll','/r:System.Drawing.dll','/r:System.Web.Extensions.dll','/r:System.Security.dll',('/win32icon:'+$icon),('/resource:'+$controller+',Manager.ps1'),('/resource:'+$validator+',settings-policy.ts'),('/resource:'+$devices+',peer-policy.ts'),$source,$shared) `
    -Label 'Private Desktop.exe' -Force:$Force

if ($CreateShortcuts -or $UpdateStaleShortcuts) {
    $shell = New-Object -ComObject WScript.Shell
    foreach ($folder in @([Environment]::GetFolderPath('DesktopDirectory'),[Environment]::GetFolderPath('Programs'))) {
        if (-not $folder -or -not [IO.Directory]::Exists($folder)) { continue }
        $link = Join-Path $folder 'Private Desktop.lnk'
        if (Test-Path -LiteralPath $link) {
            $existing = $shell.CreateShortcut($link)
            $existingTarget = [string]$existing.TargetPath
            if ($existingTarget -and ($existingTarget -ine $target)) {
                $targetMissing = -not [IO.File]::Exists($existingTarget)
                if ($targetMissing -and $UpdateStaleShortcuts) {
                    Write-Host "Updating stale shortcut ($existingTarget missing): $link"
                } elseif ($targetMissing) {
                    Write-Host "Replacing broken shortcut pointing to missing file ($existingTarget): $link"
                } else {
                    Write-Warning "Existing shortcut points to another live installation ($existingTarget); left unchanged: $link"
                    continue
                }
            }
        } elseif (-not $CreateShortcuts) {
            continue
        }
        $shortcut = $shell.CreateShortcut($link)
        $shortcut.TargetPath = $target
        $shortcut.WorkingDirectory = $root
        $shortcut.IconLocation = "$target,0"
        $shortcut.Description = 'Manage your private ChatGPT connection'
        $shortcut.Save()
    }
}
