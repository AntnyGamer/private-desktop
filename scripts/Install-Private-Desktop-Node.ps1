#Requires -Version 7.0
[CmdletBinding()]
param([string]$Archive,[switch]$Repair)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
. (Join-Path $PSScriptRoot 'lib\Common.ps1')
$version='26.15.1'
$archiveHash='d2547f11d5f9b9d227c73ae32ce7c47ea9acfdf1fe77421268909c5e0c37de1e'
$runtime=Join-Path (Split-Path -Parent $PSScriptRoot) '.runtime'
$target=Join-Path $runtime "node-v$version"

function Test-NodeRuntime([string]$dir){
    if(-not (Test-Path -LiteralPath $dir -PathType Container) -or (Test-ReparsePath $dir)){ return $false }
    $nodeExe=Join-Path $dir 'node.exe'
    $npmCli=Join-Path $dir 'node_modules\npm\bin\npm-cli.js'
    if(-not (Test-Path -LiteralPath $nodeExe -PathType Leaf) -or (Test-ReparsePath $nodeExe) -or -not (Test-Path -LiteralPath $npmCli -PathType Leaf)){ return $false }
    try{
        & $nodeExe -e "if(process.version!=='v$version'||process.arch!=='x64')process.exit(1)" 2>$null
        return $LASTEXITCODE -eq 0
    }catch{ return $false }
}

Remove-StaleRuntimeDirs $runtime @('node-stage-*','node-broken-*') 30
if(Test-Path -LiteralPath $target){
    if(Test-ReparsePath $target){ throw "Private Node runtime path is a link or junction ($target). Remove it safely and rerun setup." }
    if(-not $Repair -and (Test-NodeRuntime $target)){
        Optimize-NodeRuntime $target
        Write-Output "Verified private Node.js v$version is already installed."
        return
    }
    $holders=@(Get-ProcessesUsingDir $target)
    if($holders.Count -gt 0){
        $desc=($holders | ForEach-Object { "$($_.ProcessName) ($($_.Id))" }) -join ', '
        throw "Private Node runtime is incomplete or needs repair, but processes are still using it: $desc. Disconnect Private Desktop and rerun setup."
    }
    Write-Warning "Private Node runtime v$version is incomplete or invalid; recovering automatically."
}

New-Item -ItemType Directory -Path $runtime -Force | Out-Null
$stage=Join-Path $runtime ('node-stage-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage -Force | Out-Null
try{
    $zip=$Archive
    if(-not $zip){
        $zip=Join-Path $stage 'node.zip'
        Invoke-WebRequest -Uri "https://nodejs.org/dist/v$version/node-v$version-win-x64.zip" -OutFile $zip -TimeoutSec 120
    }
    if((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ine $archiveHash){ throw "Node v$version archive SHA-256 checksum mismatch." }
    $extractRoot=Join-Path $stage 'extract'
    New-Item -ItemType Directory -Path $extractRoot -Force | Out-Null
    [IO.Compression.ZipFile]::ExtractToDirectory((Resolve-Path -LiteralPath $zip).Path,$extractRoot,$true)
    $extracted=Join-Path $extractRoot "node-v$version-win-x64"
    if(-not (Test-NodeRuntime $extracted)){ throw "Downloaded Node v$version runtime is incomplete or invalid." }
    Move-DirectoryAtomic $runtime $extracted $target 'node-broken'
    Optimize-NodeRuntime $target
    Write-Output "Verified and installed private Node.js v$version."
}finally{
    if(Test-Path -LiteralPath $stage){ Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
}
