param([Parameter(Mandatory)][string]$Repo,
      [Parameter(Mandatory)][string]$Compiler,
      [Parameter(Mandatory)][string]$Destination,
      [string]$Python="python")
$ErrorActionPreference="Stop"
if(Test-Path -LiteralPath $Destination){throw "Please choose a NEW, non-existing output directory."}
$root=(Resolve-Path -LiteralPath $Repo).Path
$env:ZKFW_NODE_MODULES=(Resolve-Path -LiteralPath "$root/node_modules").Path
$env:ZKFW_SOURCE=(Resolve-Path -LiteralPath "$root/circom").Path
$env:CIRCOM_NATIVE=(Resolve-Path -LiteralPath $Compiler).Path
$env:RAYON_NUM_THREADS='4'
$env:GOMAXPROCS="6"
$env:COMPILE_ONLY='1'
$env:PYTHONDONTWRITEBYTECODE='1'
$env:PYTHONUTF8='1'
function Assert-BenchmarkExit([string]$Operation){
    if($LASTEXITCODE -ne 0){throw "Failed at $Operation (exit $LASTEXITCODE)"}
}
$version=(& $env:CIRCOM_NATIVE --version | Out-String)
if ($version -notmatch '2\.2\.3'){throw "Use Circom 2.2.3"}
if ((Get-Content -LiteralPath "$root/node_modules/snarkjs/package.json" -Raw|ConvertFrom-Json).version -ne '0.7.5'){throw "Use snarkjs 0.7.5"}
New-Item -ItemType Directory -Path $Destination|Out-Null
$dst=(Resolve-Path -LiteralPath $Destination).Path
foreach($f in @("make.cjs","inputs.cjs","validate.py","bench.cjs","threads.cjs","setups.ps1","measure.ps1","summarize.py","reverify.cjs","bindings.cjs","capacity.cjs","check_capacity.py","srs")){
    Copy-Item -Recurse -LiteralPath "$PSScriptRoot/$f" -Destination $dst
}
foreach($f in @('circuits','circomlib')){
    Copy-Item -Recurse -LiteralPath "$env:ZKFW_SOURCE/$f" -Destination $dst
}
Push-Location -LiteralPath $dst
try{
    Push-Location -LiteralPath 'srs'
    try{
        go build -o ../benchkey.exe .
        Assert-BenchmarkExit "key generator"
        go build -o ../verify.exe ./verify
        Assert-BenchmarkExit "verifier"
    }finally{Pop-Location}
    node inputs.cjs
    Assert-BenchmarkExit "input generation"
    & $Python validate.py
    Assert-BenchmarkExit "plaintext checks"
    node bindings.cjs
    Assert-BenchmarkExit "Poseidon bindings"
    $jobs=@()
    foreach ($n in @(256,512,1024,2048)){
        $jobs+=@("freeze_${n}_28","lock_${n}_28","pure_${n}")
    }
    & ./setups.ps1 -Jobs $jobs *> setup.log
    & ./measure.ps1 *> run.log
    ./verify.exe run
    Assert-BenchmarkExit "pairing check"
    node reverify.cjs
    Assert-BenchmarkExit "verification"
    & $Python summarize.py
    Assert-BenchmarkExit "summary"
    node --expose-gc capacity.cjs
    Assert-BenchmarkExit "capacity witness checks"
    & $Python check_capacity.py
    Assert-BenchmarkExit "capacity oracle"
    Write-Output "Results saved to $dst/results"
}finally{Pop-Location}

