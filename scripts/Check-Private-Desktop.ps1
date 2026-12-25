#Requires -Version 7.0
param([switch]$FullTests,[switch]$Audit)
$ErrorActionPreference='Stop'
$installRoot = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $installRoot
try{
    $package=Get-Content -LiteralPath 'package.json' -Raw | ConvertFrom-Json
    Write-Host "Private Desktop source version: $($package.version)"
    $preferredNode=Join-Path $installRoot '.runtime\node-v26.15.1\node.exe'
    $node=if(Test-Path -LiteralPath $preferredNode -PathType Leaf){$preferredNode}else{
        Get-ChildItem -LiteralPath (Join-Path $installRoot '.runtime') -Directory -Filter 'node-v*' -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending |
            ForEach-Object { Join-Path $_.FullName 'node.exe' } |
            Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
            Select-Object -First 1
    }
    if(-not $node){throw 'Node.js runtime unavailable.'}
    $npmCli=Join-Path (Split-Path -Parent $node) 'node_modules\npm\bin\npm-cli.js'
    & $node --version
    if($LASTEXITCODE){throw 'Node.js unavailable.'}
    $scripts = @(Get-ChildItem -LiteralPath $installRoot -File -Filter '*.ps1') + @(Get-ChildItem -LiteralPath (Join-Path $installRoot 'src') -File -Filter '*.ps1') + @(Get-ChildItem -LiteralPath (Join-Path $installRoot 'windows') -File -Filter '*.ps1') + @(Get-ChildItem -LiteralPath (Join-Path $installRoot 'scripts') -Recurse -File -Filter '*.ps1') + @(Get-ChildItem -LiteralPath (Join-Path $installRoot 'test') -File -Filter '*.ps1')
    foreach($f in $scripts){
        $tokens=$null;$errors=$null
        [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName,[ref]$tokens,[ref]$errors)
        if($errors.Count){throw "$($f.Name) contains syntax errors."}
    }
    & $node --input-type=module -e "import {checkExecutable} from './src/tunnel.ts'; import {verifyRipgrep} from './src/regex.ts'; import {authorizedFolders} from './src/local.ts'; await checkExecutable(); await verifyRipgrep(); console.log('Pinned executables verified. Authorized folders:', authorizedFolders().map(x=>x.path).join(', '));"
    if($LASTEXITCODE){throw 'Pinned dependency or file policy check failed.'}
    & $node $npmCli run check
    if($LASTEXITCODE){throw 'TypeScript check failed.'}
    & '.\.runtime\formats-env\Scripts\python.exe' -I -c "import ast, pathlib; [ast.parse(p.read_text(encoding='utf-8-sig'), filename=str(p)) for p in pathlib.Path('src').glob('*.py')]; print('Python source syntax verified.')"
    if($LASTEXITCODE){throw 'Python source syntax check failed.'}
    & '.\.runtime\formats-env\Scripts\python.exe' -m pip check
    if($LASTEXITCODE){throw 'Python dependency consistency check failed.'}
    if($Audit){
        & $node $npmCli audit --audit-level=high
        if($LASTEXITCODE){throw 'npm dependency audit reported a problem.'}
    }
    if($FullTests){
        & $node $npmCli test
        if($LASTEXITCODE){throw 'Automated tests failed.'}
        & (Join-Path $installRoot 'test\manager.test.ps1')
    }
    Write-Host 'Local verification passed. Live tunnel availability and interactive approvals must be checked through the connected client.'
}finally{Pop-Location}
