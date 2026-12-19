# Read-only engineering receipt. Does not start, stop, or reconfigure 403.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateRange(1, 2147483647)]
    [int[]] $ProcessId,

    [Parameter(Mandatory)]
    [ValidateSet('Service', 'Desktop', 'Tray')]
    [string] $Mode,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-fA-F]{40}$')]
    [string] $Commit,

    [ValidateRange(1, 3600)]
    [int] $Seconds = 60
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$ids = @($ProcessId | Sort-Object -Unique)
$memoryBudgetBytes = switch ($Mode) {
    'Service' { 150000000 }
    'Desktop' { 80000000 }
    'Tray'    { 15000000 }
}
$logicalCpus = [Environment]::ProcessorCount
$identity = @{}
$lastCpu = @{}
$initialCpu = 0.0
$finalCpu = 0.0
$peakWorkingSet = 0L
$sampleCount = 0
$clock = [Diagnostics.Stopwatch]::StartNew()
$firstSampleTime = 0.0
$lastSampleTime = 0.0

do {
    $cpu = 0.0
    $workingSet = 0L
    foreach ($id in $ids) {
        try {
            $process = Get-Process -Id $id -ErrorAction Stop
            try {
                $startTicks = $process.StartTime.ToUniversalTime().Ticks
                $cpuSeconds = $process.TotalProcessorTime.TotalSeconds
                $workingSetBytes = $process.WorkingSet64
            } finally {
                $process.Dispose()
            }
        } catch {
            throw "PID $id is unavailable or unreadable. No receipt was produced."
        }

        if ($identity.ContainsKey($id)) {
            if ($identity[$id] -ne $startTicks -or $lastCpu[$id] -gt $cpuSeconds) {
                throw "PID $id changed identity or its CPU counter reset. No receipt was produced."
            }
        } else {
            $identity[$id] = $startTicks
        }
        $lastCpu[$id] = $cpuSeconds
        $cpu += $cpuSeconds
        $workingSet += $workingSetBytes
    }

    $lastSampleTime = $clock.Elapsed.TotalSeconds
    if ($sampleCount -eq 0) {
        $firstSampleTime = $lastSampleTime
        $initialCpu = $cpu
    }
    $sampleCount++
    $finalCpu = $cpu
    $peakWorkingSet = [Math]::Max($peakWorkingSet, $workingSet)
    $elapsed = $lastSampleTime - $firstSampleTime
    if ($elapsed -lt $Seconds) { Start-Sleep -Milliseconds 1000 }
} until ($elapsed -ge $Seconds)

$averageCpuPercent = 100.0 * ($finalCpu - $initialCpu) / ($elapsed * $logicalCpus)
$cpuTarget = $null
$cpuUnderTarget = $null
if ($Mode -eq 'Service') {
    $cpuTarget = 2
    $cpuUnderTarget = ($averageCpuPercent -lt $cpuTarget)
}

[ordered]@{
    receipt_version = 1
    declared_git_commit = $Commit.ToLowerInvariant()
    declared_mode = $Mode
    os_version = [Environment]::OSVersion.VersionString
    logical_cpu_count = $logicalCpus
    process_count = $ids.Count
    sample_count = $sampleCount
    duration_seconds = [Math]::Round($elapsed, 3)
    average_cpu_pct_of_machine = [Math]::Round($averageCpuPercent, 4)
    sampled_peak_combined_working_set_bytes = $peakWorkingSet
    memory_target_bytes = $memoryBudgetBytes
    sampled_memory_under_target = ($peakWorkingSet -lt $memoryBudgetBytes)
    cpu_target_pct_of_machine = $cpuTarget
    sampled_cpu_under_target = $cpuUnderTarget
    limitations = @(
        'Samples only the operator-supplied PIDs; helpers are not discovered.'
        'Working sets can double-count shared pages and miss peaks between samples.'
        'Commit, workload, and build provenance must be verified separately.'
    )
} | ConvertTo-Json -Depth 3
