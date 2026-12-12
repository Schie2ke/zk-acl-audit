param([Parameter(Mandatory)][string]$Repo, [Parameter(Mandatory)][string]$Compiler,
      [Parameter(Mandatory)][string]$Destination, [string]$Python="python")
$ErrorActionPreference="Stop"
function Assert-ExperimentExit([string]$Job) { if ($LASTEXITCODE -ne 0) {throw "Error at $Job ($LASTEXITCODE)"} }
if (Test-Path -LiteralPath $Destination){throw "Choose a new output folder."}
$src=(Resolve-Path -LiteralPath $Repo).Path
$env:ZKFW_NODE_MODULES=(Resolve-Path -LiteralPath "$src/node_modules").Path
$env:ZKFW_SOURCE=(Resolve-Path -LiteralPath "$src/circom").Path
$env:CIRCOM_NATIVE=(Resolve-Path -LiteralPath $Compiler).Path
$env:RAYON_NUM_THREADS="4"
$env:GOMAXPROCS="6"
$env:COMPILE_ONLY='1'
$env:PYTHONDONTWRITEBYTECODE='1'
$env:PYTHONUTF8='1'
if ((& $env:CIRCOM_NATIVE --version|Out-String) -notmatch '2\.2\.3'){throw 'Requires Circom 2.2.3'}
if ((Get-Content -LiteralPath "$env:ZKFW_NODE_MODULES/snarkjs/package.json" -Raw|ConvertFrom-Json).version -ne '0.7.5'){throw 'Requires snarkjs 0.7.5'}
New-Item -Type Directory -Path $Destination|Out-Null
$dst=(Resolve-Path -LiteralPath $Destination).Path
$env:BENCH_OLD=$dst
foreach($p in @('srs','seed','make.cjs','setups.ps1','threads.cjs','plan.cjs','roots.cjs','oracle.py','prove.cjs','measure.ps1','replay.cjs','summary.py')){
 Copy-Item -LiteralPath "$PSScriptRoot/$p" -Destination $dst -Recurse
}
foreach($p in @('circuits','circomlib')){
 Copy-Item -LiteralPath "$env:ZKFW_SOURCE/$p" -Destination $dst -Recurse
}
Push-Location -LiteralPath $dst
try{
 Push-Location srs
 try{
  go build -o ../benchkey.exe .
  Assert-ExperimentExit "test key generator"
  go build -o ../prove.exe ./native
  Assert-ExperimentExit "prover"
  go build -o ../verify.exe ./verify
  Assert-ExperimentExit "verification"
 }finally{Pop-Location}
 node plan.cjs
 Assert-ExperimentExit "paired inputs"
 & $Python oracle.py
 Assert-ExperimentExit "plaintext replay"
 node roots.cjs
 Assert-ExperimentExit "configuration roots"
 $jobs=@()
 foreach($n in @(256,512,1024,2048)){
  $jobs+=@("pure_${n}","freeze_${n}_28","lock_${n}_28","ckpt_${n}")
 }
 & ./setups.ps1 -Jobs $jobs *> setup.log
 & ./measure.ps1 *> main.log
 ./verify.exe proofs
 Assert-ExperimentExit "pairings"
 node replay.cjs
 Assert-ExperimentExit "signed histories"
 & $Python summary.py
 Assert-ExperimentExit "summary"
 Write-Output "Completed $dst/results"
}finally{Pop-Location}

