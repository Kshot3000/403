# Smoke-test only. Samples this PowerShell process and a helper that only sleeps.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0
$path = Join-Path $PSScriptRoot 'Measure-403Resources.ps1'
$sha = '0000000000000000000000000000000000000000'

function Assert-Receipt([bool]$Condition, [string]$Reason) {
    if (-not $Condition) { throw $Reason }
}

$service = & $path -ProcessId $PID,$PID -Mode Service -Commit $sha -Seconds 1 | ConvertFrom-Json
Assert-Receipt ($service.process_count -eq 1 -and $service.sample_count -ge 2) 'ID dedupe or sampling'
Assert-Receipt ($service.duration_seconds -ge 1 -and $service.sampled_peak_combined_working_set_bytes -gt 0) 'Resource samples missing'
Assert-Receipt ($service.cpu_target_pct_of_machine -eq 2 -and $service.memory_target_bytes -eq 150000000) 'Incorrect service limits'
Assert-Receipt ($service.declared_git_commit -eq $sha) 'Incorrect provenance field'
$shell = Get-Process -Id $PID
try { $executable = $shell.Path } finally { $shell.Dispose() }
$helper = Start-Process -FilePath $executable -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep -Seconds 10') -PassThru
try {
    $desktop = & $path -ProcessId $PID,$helper.Id -Mode Desktop -Commit $sha -Seconds 1 | ConvertFrom-Json
    Assert-Receipt ($null -eq $desktop.cpu_target_pct_of_machine -and $desktop.memory_target_bytes -eq 80000000) 'Incorrect desktop limits'
    Assert-Receipt ($desktop.process_count -eq 2) 'Combined process sample missing'
} finally {
    if (-not $helper.HasExited) { $helper | Stop-Process }
    $helper.Dispose()
}
$tray = & $path -ProcessId $PID -Mode Tray -Commit $sha -Seconds 1 | ConvertFrom-Json
Assert-Receipt ($null -eq $tray.cpu_target_pct_of_machine -and $tray.memory_target_bytes -eq 15000000) 'Incorrect tray limits'
$rejected = $false
try {
    & $path -ProcessId 2147483647 -Mode Service -Commit $sha -Seconds 1
} catch {
    $rejected = $_.Exception.Message -like '*No receipt*'
}
Assert-Receipt $rejected 'Missing PID was not rejected'
Write-Output 'PASS: service, desktop, tray, combined sampling, and missing PID rejection'
