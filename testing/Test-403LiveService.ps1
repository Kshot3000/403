#Requires -Version 5.1
<#
.SYNOPSIS
  Checks an installed 403Service against real Windows events, using harmless activity.

.DESCRIPTION
  Run on a disposable test machine with the MSI installed, from an elevated shell.
  Fails if the service stops, the pipe does not answer, or no live event is scored.

  Then runs harmless commands that should each raise an alert, and reports which
  did. A missed detection is reported but does not fail the run unless
  -RequireDetections is set, so known gaps stay visible.
#>
[CmdletBinding()]
param(
    [int]$TimeoutSeconds = 30,
    [switch]$RequireDetections
)

$ErrorActionPreference = "Stop"

function Read-Exactly([IO.Stream]$Stream, [int]$Count) {
    $buffer = New-Object byte[] $Count
    $offset = 0
    while ($offset -lt $Count) {
        $read = $Stream.Read($buffer, $offset, $Count - $offset)
        if ($read -eq 0) { throw "403Ipc closed the connection early" }
        $offset += $read
    }
    , $buffer
}

# One request per connection: little-endian u32 length, then UTF-8 JSON.
function Invoke-403([hashtable]$Request) {
    $pipe = New-Object IO.Pipes.NamedPipeClientStream(".", "403Ipc", [IO.Pipes.PipeDirection]::InOut)
    try {
        $pipe.Connect(5000)
        $body = [Text.Encoding]::UTF8.GetBytes(($Request | ConvertTo-Json -Compress))
        $frame = [BitConverter]::GetBytes([uint32]$body.Length) + $body
        $pipe.Write($frame, 0, $frame.Length)
        $pipe.Flush()
        $length = [BitConverter]::ToUInt32((Read-Exactly $pipe 4), 0)
        [Text.Encoding]::UTF8.GetString((Read-Exactly $pipe $length)) | ConvertFrom-Json
    } finally {
        $pipe.Dispose()
    }
}

function Get-Evaluations { [long](Invoke-403 @{ op = "get_scoring_health" }).evaluations }

$before = Get-Evaluations
$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
do {
    & "$env:SystemRoot\System32\whoami.exe" | Out-Null
    Start-Sleep -Seconds 1
    $after = Get-Evaluations
} while ($after -le $before -and (Get-Date) -lt $deadline)
if ($after -le $before) { throw "403Service scored no live events in $TimeoutSeconds seconds" }
Write-Host "PASS  Live events are being scored ($before -> $after)"

$powershell = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$harmless = "Write-Output '403 harmless encoded command test 0123456789 ABCDEFGHIJKLMNOPQRSTUVWXYZ'; Start-Sleep 3"
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($harmless))
$work = Join-Path $env:TEMP ("403-live-" + [Guid]::NewGuid().ToString("n"))
New-Item -ItemType Directory -Path $work | Out-Null

try {
    $simulations = [ordered]@{
        # Prints a line and exits.
        encoded_powershell_entropy = {
            & $powershell -NoProfile -EncodedCommand $encoded | Out-Null
        }
        # Only echoes the text. vssadmin never runs.
        credential_access          = {
            & "$env:SystemRoot\System32\cmd.exe" /c "echo vssadmin delete shadows & ping -n 4 127.0.0.1" | Out-Null
        }
        # Writes random bytes to new files in a private temp folder.
        ransomware_fast_path       = {
            $script = "`$r = New-Object Random; `$b = New-Object byte[] 65536; 1..150 | % { `$r.NextBytes(`$b); [IO.File]::WriteAllBytes('$work\' + `$_ + '.bin', `$b) }"
            $child = Start-Process $powershell -ArgumentList "-NoProfile", "-Command", $script -PassThru -WindowStyle Hidden
            if (-not $child.WaitForExit(20000)) { $child.Kill() }
        }
    }

    $missed = @()
    foreach ($rule in $simulations.Keys) {
        $known = @((Invoke-403 @{ op = "list_alerts"; limit = 500 }).alerts | ForEach-Object id)
        & $simulations[$rule]
        $hit = $null
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        while (-not $hit -and (Get-Date) -lt $deadline) {
            Start-Sleep -Seconds 1
            $hit = (Invoke-403 @{ op = "list_alerts"; limit = 500 }).alerts |
                Where-Object { $_.id -notin $known -and $_.rule_id -match $rule } | Select-Object -First 1
        }
        if ($hit) {
            Write-Host "DETECTED  $rule -> $($hit.action_taken): $($hit.summary)"
        } else {
            $missed += $rule
            Write-Host "MISSED    $rule"
        }
    }
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

$service = Get-Service 403Service
if ($service.Status -ne "Running") { throw "403Service is $($service.Status) after the live test" }
$process = Get-Process 403d
Write-Host ("Service memory: {0:N0} MB; CPU time: {1:N1} s; events scored: {2}" -f ($process.WorkingSet64 / 1MB), $process.CPU, (Get-Evaluations))
$health = Invoke-403 @{ op = "get_scoring_health" }
Write-Host "Scoring backend: $($health.backend) ($($health.heuristic_reason)); failures: $($health.scoring_failures)"

$total = $simulations.Count
$summary = "Live detection: $($total - $missed.Count) of $total harmless simulations raised the expected alert."
if ($missed) { $summary += " Missed: $($missed -join ', ')." }
Write-Host $summary
if ($env:GITHUB_STEP_SUMMARY) { Add-Content -Path $env:GITHUB_STEP_SUMMARY -Value $summary }
if ($missed) {
    if ($env:GITHUB_ACTIONS) { Write-Host "::warning::$summary" }
    if ($RequireDetections) { exit 1 }
}
exit 0
