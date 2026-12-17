#Requires -Version 7.0
[CmdletBinding()]
param([string]$Archive)
$ErrorActionPreference='Stop'
$version='16.0.0'
$name="ripgrep-$version-x86_64-pc-windows-msvc"
$archiveHash='F418AE83E63046A94A7B5F3A44BF3A169F66E689164856ECEE02547131C73931'
$exeHash='A140AC0EC5346E6AA59E13BDB09F001237632BAFCEDE54C13B885E08EFCECF64'
$runtime=Join-Path $PSScriptRoot '.runtime'
$target=Join-Path $runtime "ripgrep-$version"
$exe=Join-Path $target "$name\rg.exe"
if(Test-Path -LiteralPath $target){
    if((Test-Path -LiteralPath $exe -PathType Leaf) -and (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ceq $exeHash){
        Write-Host "Verified ripgrep $version is already installed."
        return
    }
    throw "Existing search dependency did not match its pinned hash. Stop Private Desktop and inspect the installation locally before replacing it."
}
New-Item -ItemType Directory -Path $runtime -Force | Out-Null
$stage=Join-Path $runtime ('search-install-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage | Out-Null
try{
    $zip=$Archive
    if(!$zip){
        $zip=Join-Path $stage 'release.zip'
        Invoke-WebRequest -Uri "https://github.com/BurntSushi/ripgrep/releases/download/$version/$name.zip" -OutFile $zip -TimeoutSec 60
    }
    if((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -cne $archiveHash){throw 'Archive SHA-256 mismatch.'}
    Expand-Archive -LiteralPath $zip -DestinationPath $stage
    $stagedExe=Join-Path $stage "$name\rg.exe"
    if((Get-FileHash -LiteralPath $stagedExe -Algorithm SHA256).Hash -cne $exeHash){throw 'Executable SHA-256 mismatch.'}
    [IO.Directory]::Move($stage,$target)
    Write-Host "Verified and installed ripgrep $version privately; system PATH was not modified."
}finally{
    if(Test-Path -LiteralPath $stage){Remove-Item -LiteralPath $stage -Recurse -Force}
}
