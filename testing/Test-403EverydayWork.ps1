#Requires -Version 5.1
<#
.SYNOPSIS
  Does ordinary work with many compressed files and checks that 403 stops none of it.

.DESCRIPTION
  Run on a disposable test machine with the MSI installed, from an elevated shell.
  Compressed files look as random as encrypted ones, so each task is one that a
  careless ransomware rule would freeze. Fails if 403 froze any of them.
#>
[CmdletBinding()]
param([int]$TimeoutSeconds = 60)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "403Ipc.ps1")

$system = "$env:SystemRoot\System32"
$work = Join-Path $env:TEMP ("403-everyday-" + [Guid]::NewGuid().ToString("n"))
$photos = New-Item -ItemType Directory -Path "$work\photos"

# Random bytes stand in for photos. Written slowly enough not to look like a burst.
$random = New-Object Random 403
$bytes = New-Object byte[] 60000
foreach ($n in 1..400) {
    $random.NextBytes($bytes)
    [IO.File]::WriteAllBytes("$photos\$n.jpg", $bytes)
    if ($n % 10 -eq 0) { Start-Sleep -Milliseconds 1000 }
}

$tasks = [ordered]@{
    "pack 400 photos into one zip"       = "$system\tar.exe", "-a -c -f `"$work\photos.zip`" -C `"$photos`" ."
    "unpack a zip of 400 photos"         = "$system\tar.exe", "-x -f `"$work\photos.zip`" -C `"$work\unpacked`""
    "copy 400 photos to another folder"  = "$system\robocopy.exe", "`"$photos`" `"$work\copied`" /njh /njs /nfl /ndl"
    "download one zip file"              = "$system\curl.exe", "-sSL --limit-rate 20M -o `"$work\node.zip`" https://nodejs.org/dist/v22.12.0/node-v22.12.0-win-x64.zip"
    "fetch a repository with git"        = (Get-Command git).Source, "clone -q --depth 1 https://github.com/git/git `"$work\clone`""
}
New-Item -ItemType Directory -Path "$work\unpacked" | Out-Null

$stopped = @()
try {
    foreach ($name in $tasks.Keys) {
        $known = @((Invoke-403 @{ op = "list_containment_actions"; limit = 100 }).actions | ForEach-Object action_id)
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
    }
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

$summary = "Everyday work: 403 froze $($stopped.Count) of $($tasks.Count) harmless tasks."
Write-Host $summary
if ($env:GITHUB_STEP_SUMMARY) { Add-Content -Path $env:GITHUB_STEP_SUMMARY -Value $summary }
if ($stopped) { exit 1 }
exit 0
