#Requires -Version 7.0
[CmdletBinding()]
param([string]$Archive,[switch]$Repair)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
. (Join-Path $PSScriptRoot 'lib\Common.ps1')
$version='16.0.0'
$name="ripgrep-$version-x86_64-pc-windows-msvc"
$archiveHash='F418AE83E63046A94A7B5F3A44BF3A169F66E689164856ECEE02547131C73931'
$exeHash='A140AC0EC5346E6AA59E13BDB09F001237632BAFCEDE54C13B885E08EFCECF64'
$runtime=Join-Path (Split-Path -Parent $PSScriptRoot) '.runtime'
$target=Join-Path $runtime "ripgrep-$version"
$exe=Join-Path $target "$name\rg.exe"

Remove-StaleRuntimeDirs $runtime @('search-install-*','search-broken-*') 30
if(Test-Path -LiteralPath $target){
    if(Test-ReparsePath $target){ throw "Search dependency path is a link or junction ($target). Remove it safely and rerun setup." }
    if(-not $Repair -and (Test-Path -LiteralPath $exe -PathType Leaf) -and -not (Test-ReparsePath $exe) -and
        (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ceq $exeHash){
        Optimize-RipgrepDir $target
        Write-Host "Verified ripgrep $version is already installed."
        return
    }
    if((Get-ProcessesUsingDir $target).Count -gt 0){
        throw 'Existing search dependency failed verification while in use. Disconnect Private Desktop before replacing it.'
    }
    Write-Warning "Existing ripgrep $version failed verification or is incomplete; recovering automatically."
}
New-Item -ItemType Directory -Path $runtime -Force | Out-Null
$stage=Join-Path $runtime ('search-install-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage -Force | Out-Null
try{
    $zip=$Archive
    if(-not $zip){
        $zip=Join-Path $stage 'release.zip'
        Invoke-WebRequest -Uri "https://github.com/BurntSushi/ripgrep/releases/download/$version/$name.zip" -OutFile $zip -TimeoutSec 90
    }
    if((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -cne $archiveHash){ throw 'Ripgrep archive SHA-256 mismatch.' }
    $extract=Join-Path $stage 'extract'
    New-Item -ItemType Directory -Path $extract -Force | Out-Null
    [IO.Compression.ZipFile]::ExtractToDirectory((Resolve-Path -LiteralPath $zip).Path,$extract,$true)
    $stagedExe=Join-Path $extract "$name\rg.exe"
    if(-not (Test-Path -LiteralPath $stagedExe -PathType Leaf) -or (Get-FileHash -LiteralPath $stagedExe -Algorithm SHA256).Hash -cne $exeHash){ throw 'Ripgrep executable SHA-256 mismatch.' }
    Move-DirectoryAtomic $runtime $extract $target 'search-broken'
    Optimize-RipgrepDir $target
    Write-Host "Verified and installed ripgrep $version privately; system PATH was not modified."
}finally{
    if(Test-Path -LiteralPath $stage){ Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
}
