param(
 [Parameter(Mandatory)][string]$Repo,
 [string]$Python="python",
 [string]$Moj,
 [string]$Compiler,
 [string]$Destination,
 [switch]$Deep,
 [switch]$Rerun
)
$ErrorActionPreference="Stop"
function Assert-LastRun([string]$Name) { if($LASTEXITCODE -ne 0){throw "Failed: $Name (code $LASTEXITCODE)"} }
$env:PY_BIN=(Get-Command $Python).Source
$env:PYTHONUTF8="1"
$env:PYTHONDONTWRITEBYTECODE="1"
$env:ZKREPO=(Resolve-Path -LiteralPath $Repo).Path
$env:ZKFW_SOURCE=Join-Path $env:ZKREPO 'circom'
$env:ZKFW_NODE_MODULES=Join-Path $env:ZKREPO 'node_modules'
$env:RAYON_NUM_THREADS="4"
$env:GOMAXPROCS="16"
if ((git -C $Repo rev-parse HEAD) -ne '59879b884039bdb88bdec31fa6e75817ca01e121') {throw "Use repository revision 59879b884039bdb88bdec31fa6e75817ca01e121."}
if (-not (Test-Path -LiteralPath "$env:ZKFW_NODE_MODULES/snarkjs")) { throw 'Install the pinned npm dependencies first.' }
if($Rerun) {
 if(!$Moj -or !$Compiler -or !$Destination){throw "For rerun supply -Moj, -Compiler and -Destination."}
 $env:MOJ=(Resolve-Path -LiteralPath $Moj).Path
 $env:CIRCOM_NATIVE=(Resolve-Path -LiteralPath $Compiler).Path
 if ((& $env:CIRCOM_NATIVE --version|Out-String) -notmatch '2\.2\.3'){throw 'Use Circom 2.2.3'}
 if(Test-Path -LiteralPath $Destination){throw 'Use an empty, new folder name.'}
 New-Item -ItemType Directory -Path $Destination | Out-Null
 $dst=(Resolve-Path -LiteralPath $Destination).Path
} else {
 $dst=Join-Path ([IO.Path]::GetTempPath()) ('cn-moj-verify-'+[guid]::NewGuid().ToString('N'))
 New-Item -ItemType Directory -Path $dst | Out-Null
 Push-Location -LiteralPath $PSScriptRoot
 try{& $env:PY_BIN checksum.py check; Assert-LastRun 'hashes'}finally{Pop-Location}
 foreach($f in @('data','evidence','fullpipe')){Copy-Item -LiteralPath "$PSScriptRoot/$f" -Destination $dst -Recurse}
}
foreach($f in @('srs','threads.cjs','extract.py','compile.py','export.py','bench.cjs','audit.cjs','core.cjs','summary.py','design.py','capacity.py')){Copy-Item -LiteralPath "$PSScriptRoot/$f" -Destination $dst -Recurse}
Push-Location -LiteralPath $dst
try{
 Push-Location -LiteralPath 'srs'
 try {
  go build -o ../verify.exe ./verify
  Assert-LastRun 'Go verifier'
  if($Rerun){
   go build -o ../benchkey.exe .
   Assert-LastRun 'test keygen'
   go build -o ../prove.exe ./native
   Assert-LastRun 'Go prover'
  }
 }finally{Pop-Location}
 if($Rerun) {
  & $env:PY_BIN extract.py --moj $env:MOJ --audit $env:ZKREPO --out data
  Assert-LastRun 'pinned tables'
  & $env:PY_BIN compile.py
  Assert-LastRun 'compiler and setup'
 }
 & $env:PY_BIN design.py
 Assert-LastRun 'design and plaintext reference'
 if($Rerun){
  & $env:PY_BIN export.py --check
  Assert-LastRun 'historical export'
  node bench.cjs evidence
  Assert-LastRun 'normalized input'
  node bench.cjs fullpipe --export
  Assert-LastRun 'HCL input'
  & $env:PY_BIN capacity.py
  Assert-LastRun 'capacity diagnostic'
 }else{
  foreach($f in @('cases.json','screen.csv')){
   if((Get-FileHash -LiteralPath "data/$f").Hash -ne (Get-FileHash -LiteralPath "$PSScriptRoot/data/$f").Hash){throw "Different derived dataset $f"}
  }
 }
 & $env:PY_BIN summary.py
 Assert-LastRun 'aggregation'
 .\verify.exe evidence
 Assert-LastRun 'pairings A'
 .\verify.exe fullpipe
 Assert-LastRun 'pairings B'
 if($Deep){node audit.cjs --snarkjs}else{node audit.cjs}
 Assert-LastRun 'commitments, signatures and sequences'
 Write-Output "Results in $dst/results"
}finally{Pop-Location}

