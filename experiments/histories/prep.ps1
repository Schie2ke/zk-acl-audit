param([int]$N,[int]$CPU)
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
$p=[System.Diagnostics.Process]::GetCurrentProcess()
$p.ProcessorAffinity=[IntPtr](1 -shl $CPU)
Write-Output "Compiling workload N=$N CPU=$CPU at $(Get-Date -Format o)"
node plan.cjs $N
if($LASTEXITCODE -ne 0){throw "failed workload $N"}
Write-Output "Completed N=$N at $(Get-Date -Format o)"

