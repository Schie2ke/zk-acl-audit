param([string[]]$Jobs=@('freeze_512_28','lock_512_28','pure_512','lock_1024_28','pure_1024','freeze_1024_28','pure_256','freeze_256_28','lock_256_28','freeze_2048_28','lock_2048_28','pure_2048'),[int]$Rounds=3)
$ErrorActionPreference="Stop"
Set-Location -LiteralPath $PSScriptRoot
$p=[System.Diagnostics.Process]::GetCurrentProcess()
if ([System.Environment]::OSVersion.Platform -eq 'Win32NT' -and [Environment]::ProcessorCount -ge 15){
 $p.ProcessorAffinity=[IntPtr]21760
 Write-Output ("Mask = "+$p.ProcessorAffinity)
}
foreach($job in $Jobs){
 if(Test-Path -LiteralPath "run/$job/done.json"){continue}
 Write-Output ("START "+$job+" "+(Get-Date -Format o))
 node --expose-gc --max-old-space-size=6144 bench.cjs $job run $Rounds
 if ($LASTEXITCODE -ne 0){throw "Benchmark stopped at $job"}
 Write-Output ("END "+$job+" "+(Get-Date -Format o))
}
