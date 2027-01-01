#Requires -Version 5.1
<#
.SYNOPSIS
  Does ordinary work with many compressed files and checks that 403 leaves it alone.

.DESCRIPTION
  Run on a disposable test machine with the MSI installed, from an elevated shell.
  Compressed files look as random as encrypted ones, so each task is one that a
  careless ransomware rule would freeze. Fails if 403 froze any of them or
  warned that it changed many files.
#>
[CmdletBinding()]
param([int]$TimeoutSeconds = 60)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "403Ipc.ps1")

$system = "$env:SystemRoot\System32"
$work = Join-Path $env:TEMP ("403-everyday-" + [Guid]::NewGuid().ToString("n"))
$photos = New-Item -ItemType Directory -Path "$work\photos"

# Random bytes after the start of a real photo file.
$random = New-Object Random 403
$bytes = New-Object byte[] 60000
$start = [byte[]](0xFF, 0xD8, 0xFF, 0xE0)
foreach ($n in 1..400) {
    $random.NextBytes($bytes)
    $start.CopyTo($bytes, 0)
    [IO.File]::WriteAllBytes("$photos\$n.jpg", $bytes)
}

# Many programs save to a temporary file and then rename it.
$save = "`$r = New-Object Random; `$b = New-Object byte[] 20000; 1..300 | % { `$r.NextBytes(`$b); [IO.File]::WriteAllBytes('$work\saved\tmp' + `$_, `$b); [IO.File]::Move('$work\saved\tmp' + `$_, '$work\saved\' + `$_ + '.dat') }"

$tasks = [ordered]@{
    "pack 400 photos into one zip"         = "$system\tar.exe", "-a -c -f `"$work\photos.zip`" -C `"$photos`" ."
    "unpack a zip of 400 photos"           = "$system\tar.exe", "-x -f `"$work\photos.zip`" -C `"$work\unpacked`""
    "copy 400 photos to another folder"    = "$system\robocopy.exe", "`"$photos`" `"$work\copied`" /njh /njs /nfl /ndl"
    "copy them again over the old copies"  = "$system\robocopy.exe", "`"$photos`" `"$work\copied`" /is /njh /njs /nfl /ndl"
    "save 300 files with a program"        = "$system\WindowsPowerShell\v1.0\powershell.exe", "-NoProfile -Command `"$save`""
    "download one zip file"                = "$system\curl.exe", "-sSL --limit-rate 20M -o `"$work\node.zip`" https://nodejs.org/dist/v22.12.0/node-v22.12.0-win-x64.zip"
    "fetch a repository with git"          = (Get-Command git).Source, "clone -q --depth 1 https://github.com/git/git `"$work\clone`""
    "tidy that repository"                 = (Get-Command git).Source, "-C `"$work\clone`" gc -q"
}
New-Item -ItemType Directory -Path "$work\unpacked", "$work\saved" | Out-Null

function Get-Warnings {
    (Invoke-403 @{ op = "list_alerts"; limit = 500 }).alerts |
        Where-Object rule_id -in "ransomware_fast_path", "tier1_risk_score"
}

$stopped = @()
$warned = @()
try {
    foreach ($name in $tasks.Keys) {
        $known = @((Invoke-403 @{ op = "list_containment_actions"; limit = 100 }).actions | ForEach-Object action_id)
        $before = @(Get-Warnings | ForEach-Object id)
        $child = Start-Process $tasks[$name][0] -ArgumentList $tasks[$name][1] -PassThru -WindowStyle Hidden
        $null = $child.Handle
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        $new = @()
        while ((Get-Date) -lt $deadline -and -not $new) {
            $ended = $child.WaitForExit(500)
            $new = @((Invoke-403 @{ op = "list_containment_actions"; limit = 100 }).actions | Where-Object { $_.action_id -notin $known })
            if ($ended) { break }
        }
        if ($new) {
            $stopped += $name
            $new | ForEach-Object { Write-Host "FROZEN    $name ($($_.target_path))" }
            # Leave nothing frozen behind.
            $new | ForEach-Object { Invoke-403 @{ op = "resume_process"; action_id = $_.action_id } | Out-Null }
            $child.WaitForExit(20000) | Out-Null
        } elseif ($child.HasExited) {
            Write-Host "FINISHED  $name (exit code $($child.ExitCode))"
        } else {
            Write-Host "TOO SLOW  $name"
        }
        if (-not $child.HasExited) { $child.Kill() }
        $alerts = @(Get-Warnings | Where-Object { $_.id -notin $before })
        if ($alerts) {
            $warned += $name
            $alerts | Group-Object image_name, summary | ForEach-Object { Write-Host "WARNED    $($_.Count) x $($_.Name)" }
        }
    }
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

$summary = "Everyday work: 403 froze $($stopped.Count) and warned about $($warned.Count) of $($tasks.Count) harmless tasks."
Write-Host $summary
if ($env:GITHUB_STEP_SUMMARY) { Add-Content -Path $env:GITHUB_STEP_SUMMARY -Value $summary }
if ($stopped -or $warned) { exit 1 }
exit 0
