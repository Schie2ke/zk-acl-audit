param([string[]] $Jobs)
$ErrorActionPreference="Stop"
foreach ($job in $Jobs) {
  $dir="build/$job"
  if (!(Test-Path "$dir/compiled.json")) {node make.cjs $job; if ($LASTEXITCODE -ne 0) {throw "compile $job"}}
  $m=Get-Content "$dir/compiled.json" -Raw | ConvertFrom-Json
  if (!(Test-Path "$dir/benchvk.json")) { 
   ./benchkey.exe setup "$dir/$($m.name).r1cs" "$dir/bench.zkey"
   if ($LASTEXITCODE -ne 0){throw "key $job"}
   node -r ./threads.cjs "$env:ZKFW_NODE_MODULES/snarkjs/build/cli.cjs" zkey export verificationkey "$dir/bench.zkey" "$dir/benchvk.json" 
   if ($LASTEXITCODE -ne 0){throw "vk $job"}
  }
  Write-Output "$job READY"
}
