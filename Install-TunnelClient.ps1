#Requires -Version 7.0
[CmdletBinding()]
param([string]$Archive)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$expected = '9a6916c05318ec1eca4caeb2b1706e6f888560476633784aa93b887519bc5e36'
$exeHash = 'c1a06b0ee0f6f5c50eef66069d97a1936188420717f20f9461e39d5f127932a4'
$runtime = Join-Path $PSScriptRoot '.runtime'
$destination = Join-Path $runtime 'tunnel-0.0.23'
$installed = Join-Path $destination 'tunnel-client.exe'
if (Test-Path -LiteralPath $destination) {
    if ((Test-Path -LiteralPath $installed -PathType Leaf) -and (Get-FileHash -Algorithm SHA256 -LiteralPath $installed).Hash -eq $exeHash) {
        Write-Output 'Verified tunnel-client 0.0.23 is already installed.'
        return
    }
    throw 'Existing tunnel client failed verification. Inspect the installation locally before replacing it.'
}
New-Item -ItemType Directory -Path $runtime -Force | Out-Null
$stage = Join-Path $runtime ('tunnel-install-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage | Out-Null
try {
    if (-not $Archive) {
        $Archive = Join-Path $stage 'release.zip'
        Invoke-WebRequest -Uri 'https://github.com/openai/tunnel-client/releases/download/v0.0.23/tunnel-client-v0.0.23-windows-amd64.zip' -OutFile $Archive -TimeoutSec 60
    }
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $Archive).Hash -ne $expected) {
        throw 'OpenAI tunnel archive failed SHA-256 verification.'
    }
    $extract = Join-Path $stage 'extract'
    New-Item -ItemType Directory -Path $extract | Out-Null
    $zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $Archive).Path)
    try {
        foreach ($name in @('tunnel-client.exe','LICENSE','NOTICE','tunnel-client-v0.0.23-windows-amd64-licenses.txt')) {
            $item = $zip.GetEntry($name)
            if (-not $item) { throw "Missing release file $name" }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($item, (Join-Path $extract $name), $false)
        }
    } finally {
        $zip.Dispose()
    }
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $extract 'tunnel-client.exe')).Hash -ne $exeHash) {
        throw 'Extracted tunnel client failed SHA-256 verification.'
    }
    [IO.Directory]::Move($extract,$destination)
    Write-Output 'Verified and installed tunnel-client 0.0.23.'
} finally {
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
}
