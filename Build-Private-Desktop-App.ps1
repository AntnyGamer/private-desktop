#Requires -Version 7.0
[CmdletBinding()]
param([switch]$CreateShortcuts)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Build Private Desktop as your normal, non-elevated Windows user.'
}
$csc = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$target = Join-Path $PSScriptRoot 'Private Desktop.exe'
$source = Join-Path $PSScriptRoot 'windows\Manager.cs'
$controller = Join-Path $PSScriptRoot 'windows\Manager.ps1'
$validator = Join-Path $PSScriptRoot 'src\settings-policy.ts'
$devices = Join-Path $PSScriptRoot 'src\peer-policy.ts'
$icon = Join-Path $PSScriptRoot 'assets\private-desktop.ico'
$temp = Join-Path $PSScriptRoot ('.manager-' + [Guid]::NewGuid().ToString('N') + '.exe')
try {
    & $csc /nologo /target:winexe /platform:x64 /optimize+ /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Web.Extensions.dll ('/out:'+$temp) ('/win32icon:'+$icon) ('/resource:'+$controller+',Manager.ps1') ('/resource:'+$validator+',settings-policy.ts') ('/resource:'+$devices+',peer-policy.ts') $source
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $temp -PathType Leaf)) { throw 'Could not compile Private Desktop.exe.' }
    if (Test-Path -LiteralPath $target) { [IO.File]::Move($temp,$target,$true) } else { [IO.File]::Move($temp,$target) }
} finally { if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp } }
if ($CreateShortcuts) {
    $shell = New-Object -ComObject WScript.Shell
    foreach ($folder in @([Environment]::GetFolderPath('DesktopDirectory'),[Environment]::GetFolderPath('Programs'))) {
        if (-not $folder -or -not [IO.Directory]::Exists($folder)) { continue }
        $link = Join-Path $folder 'Private Desktop.lnk'
        if (Test-Path -LiteralPath $link) {
            $existing = $shell.CreateShortcut($link)
            if ($existing.TargetPath -ine $target) { Write-Warning "Existing shortcut points elsewhere; left unchanged: $link"; continue }
        }
        $shortcut = $shell.CreateShortcut($link)
        $shortcut.TargetPath = $target
        $shortcut.WorkingDirectory = $PSScriptRoot
        $shortcut.IconLocation = "$target,0"
        $shortcut.Description = 'Manage your private ChatGPT connection'
        $shortcut.Save()
    }
}
Write-Host 'Built Private Desktop.exe.'
