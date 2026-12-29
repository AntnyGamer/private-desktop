#Requires -Version 7.2
[CmdletBinding()]
param([switch]$CreateShortcuts,[switch]$UpdateStaleShortcuts,[switch]$Force)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Build Private Desktop as your normal, non-elevated Windows user.'
}
$root = Split-Path -Parent $PSScriptRoot
$runtime = Join-Path $root '.runtime'
New-Item -Path $runtime -ItemType Directory -Force | Out-Null
$csc = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$target = Join-Path $root 'Private Desktop.exe'
$source = Join-Path $root 'windows\Manager.cs'
$controller = Join-Path $root 'windows\Manager.ps1'
$validator = Join-Path $root 'src\settings-policy.ts'
$devices = Join-Path $root 'src\peer-policy.ts'
$icon = Join-Path $root 'windows\assets\private-desktop.ico'
$marker = Join-Path $runtime '.manager-build-hash'

$cscInfo = [IO.FileInfo]::new($csc)
$hashInput = @(
    (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash,
    (Get-FileHash -LiteralPath $controller -Algorithm SHA256).Hash,
    (Get-FileHash -LiteralPath $validator -Algorithm SHA256).Hash,
    (Get-FileHash -LiteralPath $devices -Algorithm SHA256).Hash,
    (Get-FileHash -LiteralPath $icon -Algorithm SHA256).Hash,
    "$($cscInfo.Length):$($cscInfo.LastWriteTimeUtc.Ticks)"
) -join '|'
$fingerprint = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($hashInput)))

if (-not $Force -and (Test-Path -LiteralPath $target -PathType Leaf) -and [IO.File]::Exists($marker) -and ([IO.File]::ReadAllText($marker).Trim() -ceq $fingerprint)) {
    Write-Host 'Private Desktop.exe is already up to date.'
} else {
    Get-ChildItem -LiteralPath $root -File -Filter '.manager-*.exe' -ErrorAction SilentlyContinue | Where-Object {
        $_.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddMinutes(-15)
    } | Remove-Item -Force -ErrorAction SilentlyContinue
    $temp = Join-Path $root ('.manager-' + [Guid]::NewGuid().ToString('N') + '.exe')
    try {
        & $csc /nologo /target:winexe /platform:x64 /optimize+ /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Web.Extensions.dll /r:System.Security.dll ('/out:'+$temp) ('/win32icon:'+$icon) ('/resource:'+$controller+',Manager.ps1') ('/resource:'+$validator+',settings-policy.ts') ('/resource:'+$devices+',peer-policy.ts') $source
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $temp -PathType Leaf)) { throw 'Could not compile Private Desktop.exe.' }
        $moved = $false
        for ($attempt = 1; $attempt -le 6 -and -not $moved; $attempt++) {
            try {
                if (Test-Path -LiteralPath $target) { [IO.File]::Move($temp,$target,$true) } else { [IO.File]::Move($temp,$target) }
                $moved = $true
            } catch [IO.IOException] {
                if ($attempt -eq 6) { throw 'Could not replace Private Desktop.exe because it is in use. Close the Private Desktop window and retry.' }
                Start-Sleep -Milliseconds (250 * $attempt)
            }
        }
        [IO.File]::WriteAllText($marker,$fingerprint)
        Write-Host 'Built Private Desktop.exe.'
    } finally { if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue } }
}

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
