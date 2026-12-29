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
    [string[]]$Folder = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, "$env:SystemDrive\hostedtoolcache", $env:USERPROFILE),
    [double]$MaxFalseAlarmPercent = 1.0
)

$ErrorActionPreference = "Stop"
$options = [IO.EnumerationOptions]@{ RecurseSubdirectories = $true; IgnoreInaccessible = $true; AttributesToSkip = "ReparsePoint" }
$files = foreach ($root in $Folder) {
    if ($root -and (Test-Path $root)) { [IO.Directory]::EnumerateFiles($root, "*.exe", $options) }
}
# Windows keeps several links to one file, and copies of the same program.
$files = @($files | Get-FileHash -ErrorAction SilentlyContinue | Sort-Object Hash -Unique | ForEach-Object Path)

$timer = [Diagnostics.Stopwatch]::StartNew()
$scored = @($files | & $Scorer | ForEach-Object {
    $flag, $score, $path = $_ -split "`t", 3
    [pscustomobject]@{ Flagged = $flag -eq "ALERT"; Score = [double]$score; Path = $path }
})
if ($LASTEXITCODE -ne 0 -or -not $scored) { throw "The scorer failed" }
Write-Host ("Scored {0} programs in {1:N1} s" -f $scored.Count, $timer.Elapsed.TotalSeconds)

$unsigned = @($scored | Where-Object { (Get-AuthenticodeSignature -LiteralPath $_.Path).Status -ne "Valid" })
$alarms = @($unsigned | Where-Object Flagged)
$scored | Where-Object Flagged | Sort-Object Score -Descending | ForEach-Object {
    $kind = if ($_ -in $alarms) { "ALARM " } else { "signed" }
    Write-Host ("{0} {1:N4}  {2}" -f $kind, $_.Score, $_.Path)
}
$percent = 100 * $alarms.Count / [Math]::Max(1, $unsigned.Count)
$summary = "File model: $($alarms.Count) false alarms on $($unsigned.Count) unsigned programs ({0:N2}%), out of $($scored.Count) programs on this PC." -f $percent
Write-Host $summary
if ($env:GITHUB_STEP_SUMMARY) { Add-Content -Path $env:GITHUB_STEP_SUMMARY -Value $summary }
if ($percent -gt $MaxFalseAlarmPercent) { throw "More than $MaxFalseAlarmPercent% false alarms" }
