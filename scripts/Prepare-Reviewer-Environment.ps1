#Requires -Version 7.2
<#
.SYNOPSIS
  Create or reset harmless synthetic sample files inside a single reviewer shared folder.
.DESCRIPTION
  Never reads or modifies personal files, credentials, or folders outside the explicit
  ChatGPT-<uuid> directory. Use -Reset to remove only the sample files created by this script.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateScript({ $_ -match '^.+[\\/]ChatGPT-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' })]
    [string]$SharedFolder,
    [switch]$IncludeNegativeFixture,
    [switch]$Reset
)
$ErrorActionPreference = 'Stop'
if ($SharedFolder -match '(^|[\\/])\.\.([\\/]|$)') {
    throw 'Parent traversal (..) is not allowed.'
}
$resolved = [IO.Path]::GetFullPath($SharedFolder)
if ([IO.Path]::GetFileName($resolved) -notmatch '^ChatGPT-[0-9a-fA-F-]{36}$') {
    throw 'Target folder must be a ChatGPT-<uuid> shared folder.'
}

$fixtures = [ordered]@{
    'briefing.md' = "The sample is cobalt blue.`n"
    'agenda.txt'  = "Review the sample on Monday.`n"
    'ignored.csv' = "col1,col2`n1,2`n"
}
if ($IncludeNegativeFixture) {
    # Synthetic non-secret string that triggers Private Desktop's redaction refusal.
    $fixtures['synthetic-secret.txt'] = "password=example123`n"
}

if ($Reset) {
    if (-not [IO.Directory]::Exists($resolved)) {
        Write-Host "Nothing to reset: $resolved does not exist."
        return
    }
    $removed = @()
    foreach ($name in @('briefing.md', 'agenda.txt', 'ignored.csv', 'synthetic-secret.txt')) {
        $target = Join-Path $resolved $name
        if ([IO.File]::Exists($target)) {
            $item = Get-Item -LiteralPath $target -Force
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Refusing to remove linked file: $target"
            }
            Remove-Item -LiteralPath $target -Force
            $removed += $name
        }
    }
    Write-Host ("Reset complete. Removed: " + ($removed.Count ? ($removed -join ', ') : 'none'))
    return
}

[void][IO.Directory]::CreateDirectory($resolved)
$folderItem = Get-Item -LiteralPath $resolved -Force
if ($folderItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw "Refusing to write into linked folder: $resolved"
}
$utf8NoBom = [Text.UTF8Encoding]::new($false)
foreach ($entry in $fixtures.GetEnumerator()) {
    $target = Join-Path $resolved $entry.Key
    if ([IO.File]::Exists($target)) {
        $item = Get-Item -LiteralPath $target -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Refusing to overwrite linked file: $target"
        }
    }
    [IO.File]::WriteAllText($target, $entry.Value, $utf8NoBom)
}
Write-Host ("Prepared sample fixtures in $resolved : " + ($fixtures.Keys -join ', '))
