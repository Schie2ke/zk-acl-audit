param([int[]]$Sizes=@(256,1024,512,2048),[string[]]$Stages=@(),[int]$Repetitions=3)
$ErrorActionPreference="Stop"
Set-Location -LiteralPath $PSScriptRoot
$env:GOMAXPROCS='16'
$env:GOMEMLIMIT='12GiB'
foreach($n in $Sizes){
 $order=if($n -in 256,512){ @('small','pure','ckpt') } else { @('ckpt','pure','small') }
 if($Stages.Count -gt 0){$order=$Stages}
 foreach($k in $order){
  $tag="proofs/completed_${n}_${k}_${Repetitions}.txt"
  if(Test-Path -LiteralPath $tag){continue}
  Write-Output "START $n $k $(Get-Date -Format o)"
  node --expose-gc --max-old-space-size=6144 prove.cjs $n $k proofs $Repetitions
  if($LASTEXITCODE -ne 0){throw "Failed at $n $k"}
  Get-Date -Format o|Set-Content -LiteralPath $tag -Encoding ascii
 }
}
