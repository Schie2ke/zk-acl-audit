param([string]$RepositoryPath = (Join-Path $PSScriptRoot 'repository'))
$ErrorActionPreference = 'Stop'
$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()
$process = [System.Diagnostics.Process]::GetCurrentProcess()
$process.ProcessorAffinity = [IntPtr]85
$sourceUrl = 'https://github.com/ministryofjustice/modernisation-platform.git'
$requestedUtc = [DateTime]::UtcNow.ToString('o')
$repoFull = [System.IO.Path]::GetFullPath($RepositoryPath)
$pilotFull = [System.IO.Path]::GetFullPath($PSScriptRoot)
if (-not $repoFull.StartsWith($pilotFull + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
  throw 'Repository snapshot must stay within moj_pilot'
}
try {
  if (-not (Test-Path -LiteralPath (Join-Path $repoFull '.git'))) {
    if (Test-Path -LiteralPath $repoFull) { throw 'Existing non-repository path is preserved; choose a different path' }
    & git clone --filter=blob:none --no-checkout --single-branch --branch main $sourceUrl $repoFull
    if ($LASTEXITCODE -ne 0) { throw 'Full main-ancestry clone did not complete' }
  }
  $head = (& git -C $repoFull rev-parse HEAD).Trim()
  if ($LASTEXITCODE -ne 0 -or $head -notmatch '^[0-9a-f]{40}$') { throw 'HEAD was not resolved' }
  $shallow = (& git -C $repoFull rev-parse --is-shallow-repository).Trim()
  if ($LASTEXITCODE -ne 0 -or $shallow -ne 'false') { throw 'A shallow repository cannot support the required full historical scan' }
  $commitCount = [int]((& git -C $repoFull rev-list --count HEAD).Trim())
  if ($LASTEXITCODE -ne 0) { throw 'Reachable history count failed' }
  $headDate = (& git -C $repoFull show -s --format=%cI HEAD).Trim()
  if ($LASTEXITCODE -ne 0) { throw 'HEAD date failed' }
  $metadata = [ordered]@{ source_url=$sourceUrl; requested_utc=$requestedUtc; completed_utc=[DateTime]::UtcNow.ToString('o'); repository_path=$repoFull; head_commit=$head; head_committer_date=$headDate; reachable_commit_count=$commitCount; shallow=$false; acquisition_complete=$true; scan_complete=$false; interpretation='Historical IaC Revision Replay; source acquisition is not a completed scan' }
  $metadata | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'stageA_source_metadata.json') -Encoding utf8
  Write-Output ($metadata | ConvertTo-Json -Depth 8)
} catch {
  $failure = [ordered]@{ source_url=$sourceUrl; requested_utc=$requestedUtc; failed_utc=[DateTime]::UtcNow.ToString('o'); repository_path=$repoFull; head_commit=$null; acquisition_complete=$false; scan_complete=$false; stageB_gate=$false; error=$_.Exception.Message }
  $failure | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'stageA_source_acquisition_failure.json') -Encoding utf8
  throw
}
