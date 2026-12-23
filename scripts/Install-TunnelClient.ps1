#Requires -Version 7.0
[CmdletBinding()]
param([string]$Archive,[switch]$Repair)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
. (Join-Path $PSScriptRoot 'lib\Common.ps1')
$version = '0.0.23'
$expected = '9a6916c05318ec1eca4caeb2b1706e6f888560476633784aa93b887519bc5e36'
$exeHash = 'c1a06b0ee0f6f5c50eef66069d97a1936188420717f20f9461e39d5f127932a4'
$runtime = Join-Path (Split-Path -Parent $PSScriptRoot) '.runtime'
$destination = Join-Path $runtime "tunnel-$version"
$installed = Join-Path $destination 'tunnel-client.exe'

Remove-StaleRuntimeDirs $runtime @('tunnel-install-*','tunnel-broken-*') 30
if (Test-Path -LiteralPath $destination) {
    if (Test-ReparsePath $destination) { throw "Tunnel client path is a link or junction ($destination). Remove it safely and rerun setup." }
    if (-not $Repair -and (Test-Path -LiteralPath $installed -PathType Leaf) -and -not (Test-ReparsePath $installed) -and
        (Get-FileHash -Algorithm SHA256 -LiteralPath $installed).Hash -ieq $exeHash) {
        Write-Output "Verified tunnel-client $version is already installed."
        return
    }
    if ((Get-ProcessesUsingDir $destination).Count -gt 0) {
        throw 'Existing tunnel client failed verification while in use. Disconnect Private Desktop before replacing it.'
    }
    Write-Warning "Existing tunnel client $version failed verification or is incomplete; recovering automatically."
}
New-Item -ItemType Directory -Path $runtime -Force | Out-Null
$stage = Join-Path $runtime ('tunnel-install-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage -Force | Out-Null
try {
    if (-not $Archive) {
        $Archive = Join-Path $stage 'release.zip'
        Invoke-WebRequest -Uri "https://github.com/openai/tunnel-client/releases/download/v$version/tunnel-client-v$version-windows-amd64.zip" -OutFile $Archive -TimeoutSec 90
    }
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $Archive).Hash -ine $expected) { throw 'OpenAI tunnel archive failed SHA-256 verification.' }
    $extract = Join-Path $stage 'extract'
    New-Item -ItemType Directory -Path $extract -Force | Out-Null
    $zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $Archive).Path)
    try {
        foreach ($name in @('tunnel-client.exe','LICENSE','NOTICE',"tunnel-client-v$version-windows-amd64-licenses.txt")) {
            $item = $zip.GetEntry($name)
            if (-not $item) { throw "Missing release file $name" }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($item, (Join-Path $extract $name), $false)
        }
    } finally { $zip.Dispose() }
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $extract 'tunnel-client.exe')).Hash -ine $exeHash) { throw 'Extracted tunnel client failed SHA-256 verification.' }
    Move-DirectoryAtomic $runtime $extract $destination 'tunnel-broken'
    Write-Output "Verified and installed tunnel-client $version."
} finally {
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
}
