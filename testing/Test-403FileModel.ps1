#Requires -Version 7
<#
.SYNOPSIS
  Counts how many of this PC's own programs the file model calls harmful.

.DESCRIPTION
  Scores every program under the Windows and program folders and lists each one at
  or above the alert threshold. 403 only checks programs without a trusted
  signature, so only those count as false alarms. Nothing is started or changed.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Scorer,
    [string[]]$Folder = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, "$env:SystemDrive\hostedtoolcache"),
    [double]$MaxFalseAlarmPercent = 1.0
)

$ErrorActionPreference = "Stop"
$options = [IO.EnumerationOptions]@{ RecurseSubdirectories = $true; IgnoreInaccessible = $true; AttributesToSkip = "ReparsePoint" }
$timer = [Diagnostics.Stopwatch]::StartNew()
# WinSxS holds more links to the files in the other Windows folders.
$files = @(foreach ($root in $Folder) {
        if ($root -and (Test-Path $root)) {
            [IO.DirectoryInfo]::new($root).EnumerateFiles("*.exe", $options) | Where-Object FullName -NotLike "*\WinSxS\*"
        }
    }) | Sort-Object Name, Length -Unique | ForEach-Object FullName
Write-Host ("Found {0} different programs in {1:N1} s" -f @($files).Count, $timer.Elapsed.TotalSeconds)

$timer.Restart()
$scored = @($files | & $Scorer | ForEach-Object {
    $flag, $score, $path = $_ -split "`t", 3
    [pscustomobject]@{ Flagged = $flag -eq "ALERT"; Score = [double]$score; Path = $path }
})
if ($LASTEXITCODE -ne 0 -or -not $scored) { throw "The scorer failed" }
Write-Host ("Scored {0} programs in {1:N1} s" -f $scored.Count, $timer.Elapsed.TotalSeconds)

$timer.Restart()
$unsigned = @($scored | ForEach-Object -ThrottleLimit 8 -Parallel {
    # Windows Update can delete its own files while this runs. Skip only those.
    $signature = Get-AuthenticodeSignature -LiteralPath $_.Path -ErrorAction SilentlyContinue
    if ($signature.Status -ne "Valid" -and (Test-Path -LiteralPath $_.Path)) { $_ }
})
Write-Host ("Checked signatures in {0:N1} s" -f $timer.Elapsed.TotalSeconds)
$alarms = @($unsigned | Where-Object Flagged)
$scored | Where-Object Flagged | Sort-Object Score -Descending | ForEach-Object {
    $kind = if ($alarms.Path -contains $_.Path) { "ALARM " } else { "signed" }
    Write-Host ("{0} {1:N4}  {2}" -f $kind, $_.Score, $_.Path)
}
$percent = 100 * $alarms.Count / [Math]::Max(1, $unsigned.Count)
$summary = "File model: $($alarms.Count) false alarms on $($unsigned.Count) unsigned programs ({0:N2}%), out of $($scored.Count) programs on this PC." -f $percent
Write-Host $summary
if ($env:GITHUB_STEP_SUMMARY) { Add-Content -Path $env:GITHUB_STEP_SUMMARY -Value $summary }
if ($percent -gt $MaxFalseAlarmPercent) { throw "More than $MaxFalseAlarmPercent% false alarms" }
