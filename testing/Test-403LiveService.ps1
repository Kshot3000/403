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
    [int]$RansomwareRuns = 10,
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

$fileTotal = 3000
$writes = @()
$undo = 0

# Undoes a freeze as the desktop app would. Returns how many more files the
# program wrote, or zero when it stayed frozen or was frozen again.
function Test-Undo($Child, $Action, [string]$Folder, [int]$Before) {
    if (-not $Action) { return 0 }
    $reply = Invoke-403 @{ op = "resume_process"; action_id = $Action.action_id }
    Start-Sleep -Seconds 5
    $more = @([IO.Directory]::GetFiles($Folder, '*.bin')).Count - $Before
    $again = @((Invoke-403 @{ op = "list_containment_actions"; limit = 100 }).actions |
        Where-Object { $_.target_pid -eq $Child.Id -and $_.status -eq "active" }).Count
    Write-Host "UNDO      reply=$($reply | ConvertTo-Json -Compress -Depth 4)"
    Write-Host "UNDO      wrote $more more files in 5 seconds; frozen again=$($again -gt 0); exited=$($Child.HasExited)"
    if ($again -gt 0) { return 0 }
    return $more
}

# Writes a program that only exits, shaped like the packed programs that much
# malware ships as: random data where the code should be and four loader imports.
function New-PackedLookingProgram([string]$Path) {
    $image = New-Object byte[] 0x2600
    $write = {
        param([int]$At, $Values, [int]$Size = 4)
        foreach ($value in $Values) {
            [Array]::Copy([BitConverter]::GetBytes([uint32]$value), 0, $image, $At, $Size)
            $At += $Size
        }
    }
    $text = { param([int]$At, [string]$Value) [Text.Encoding]::ASCII.GetBytes($Value).CopyTo($image, $At) }

    # Body at 0x400, loaded at 0x21000: "xor eax, eax; ret", then random bytes.
    $random = New-Object byte[] 8000
    (New-Object Random 403).NextBytes($random)
    $random.CopyTo($image, 0x410)
    ([byte[]](0x31, 0xC0, 0xC3)).CopyTo($image, 0x400)

    # DOS, file and optional headers.
    & $text 0 "MZ"
    & $write 2 (0x90, 3, 0, 4, 0, 0xFFFF, 0, 0xB8, 0, 0, 0, 0x40) 2
    & $write 0x3C 0x80
    & $text 0x4E "This program cannot be run in DOS mode."
    & $text 0x80 "PE"
    & $write 0x84 (0x14C, 3) 2
    & $write 0x88 0x66000000
    & $write 0x94 (224, 0x10F, 0x10B, 6) 2
    & $write 0x9C (0x2000, 0x200, 0x20000, 0x21000, 0x21000, 0x23000, 0x400000, 0x1000, 0x200)
    & $write 0xC0 (4, 0, 0, 0, 4, 0) 2
    & $write 0xD0 (0x24000, 0x400)
    & $write 0xDC 2 2
    & $write 0xE0 (0x100000, 0x1000, 0x100000, 0x1000, 0, 16)

    # Sections: name, memory size, address, file size, file offset, flags.
    $at = 0x178
    foreach ($section in @(
            @("UPX0", 0x20000, 0x1000, 0, 0, 0xE0000080L),
            @("UPX1", 0x2000, 0x21000, 0x2000, 0x400, 0xE0000040L),
            @(".rsrc", 0x100, 0x23000, 0x200, 0x2400, 0xC0000040L))) {
        & $text $at $section[0]
        & $write ($at + 8) $section[1..4]
        & $write ($at + 36) $section[5]
        $at += 40
    }

    # One library and four functions, at 0x2400 in the file and 0x23000 in memory.
    & $write 0x100 (0x23000, 40)
    & $write 0x2400 (0x23030, 0, 0, 0x230B0, 0x23050)
    & $text 0x24B0 "KERNEL32.DLL"
    $name = 0x72
    $slot = 0
    foreach ($function in "LoadLibraryA", "GetProcAddress", "ExitProcess", "Sleep") {
        & $text (0x2402 + $name) $function
        & $write (0x2430 + $slot) (0x23000 + $name)
        & $write (0x2450 + $slot) (0x23000 + $name)
        $name += $function.Length + 3 - ($function.Length + 1) % 2
        $slot += 4
    }
    [IO.File]::WriteAllBytes($Path, $image)
}

# Returns how many files the writer finished, or -1 when 403 never stopped it.
# InPlace overwrites and renames existing documents, as most ransomware does.
function Measure-RansomwareStop([int]$Run, [switch]$InPlace) {
    $folder = Join-Path $work $Run
    New-Item -ItemType Directory -Path $folder | Out-Null
    $script = "`$r = New-Object Random; `$b = New-Object byte[] 16384; 1..$fileTotal | % { `$r.NextBytes(`$b); [IO.File]::WriteAllBytes('$folder\' + `$_ + '.bin', `$b) }"
    if ($InPlace) {
        $text = "An ordinary document with ordinary words in it. " * 340
        foreach ($n in 1..$fileTotal) { [IO.File]::WriteAllText("$folder\$n.txt", $text) }
        # Let the setup writes age out of the three second window.
        Start-Sleep -Seconds 4
        $script = "`$r = New-Object Random; `$b = New-Object byte[] 16384; 1..$fileTotal | % { `$p = '$folder\' + `$_ + '.txt'; `$r.NextBytes(`$b); `$f = [IO.File]::Open(`$p, 'Open', 'ReadWrite'); `$f.Write(`$b, 0, `$b.Length); `$f.Close(); [IO.File]::Move(`$p, `$p + '.bin') }"
    }
    $child = Start-Process $powershell -ArgumentList "-NoProfile", "-Command", $script -PassThru -WindowStyle Hidden
    try {
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        $count = 0
        $steady = 0
        # A frozen writer is still running but adds no files for two seconds.
        while (-not $child.HasExited -and $steady -lt 8 -and (Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 250
            $now = @([IO.Directory]::GetFiles($folder, '*.bin')).Count
            if ($now -gt 0 -and $now -eq $count) { $steady++ } else { $steady = 0 }
            $count = $now
        }
        if (-not $child.HasExited -and $steady -ge 8) {
            # The alert carries the time of the write that raised it, and the
            # action carries the time 403 froze the writer.
            $action = (Invoke-403 @{ op = "list_containment_actions"; limit = 100 }).actions |
                Where-Object { $_.target_pid -eq $child.Id } | Select-Object -Last 1
            $trigger = (Invoke-403 @{ op = "list_alerts"; limit = 500 }).alerts |
                Where-Object { $action -and $_.id -eq $action.alert_id } | Select-Object -First 1
            if ($trigger) {
                $began = $child.StartTime.ToUniversalTime()
                $write = ([DateTimeOffset]$trigger.timestamp_utc).UtcDateTime
                $froze = ([DateTimeOffset]$action.timestamp_utc).UtcDateTime
                Write-Host ("TIMING    run {0}: deciding write {1:N0} ms after start, frozen {2:N0} ms after that write" -f $Run, ($write - $began).TotalMilliseconds, ($froze - $write).TotalMilliseconds)
            }
            if ($InPlace) { $script:undo = Test-Undo $child $action $folder $count }
            return $count
        }
        # Say what 403 knew about this process, so a miss can be explained.
        $exited = $child.HasExited
        Start-Sleep -Seconds 2
        $alerts = @((Invoke-403 @{ op = "list_alerts"; limit = 500 }).alerts | Where-Object { $_.pid -eq $child.Id })
        $actions = @((Invoke-403 @{ op = "list_containment_actions"; limit = 100 }).actions | Where-Object { $_.target_pid -eq $child.Id })
        Write-Host "UNSTOPPED detail: run $Run pid $($child.Id) wrote $count files, exited=$exited, alerts=$($alerts.Count), actions=$($actions.Count)"
        $alerts | Group-Object rule_id, action_taken | ForEach-Object { Write-Host "    $($_.Count) x $($_.Name)" }
        return -1
    } finally {
        if (-not $child.HasExited) { $child.Kill(); $child.WaitForExit() }
    }
}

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
        # Only echoes the text. No log is cleared.
        protection_turned_off      = {
            & "$env:SystemRoot\System32\cmd.exe" /c "echo wevtutil cl security & ping -n 4 127.0.0.1" | Out-Null
        }
        # Only exits. The file model should dislike the shape of its file.
        harmful_file_model         = {
            $program = Join-Path $work "packed.exe"
            New-PackedLookingProgram $program
            $child = Start-Process $program -PassThru -WindowStyle Hidden
            $child.WaitForExit(5000) | Out-Null
            Write-Host "PACKED    exited=$($child.HasExited) code=$($child.ExitCode)"
        }
        # Writes random bytes to new files in a private temp folder, then checks
        # how many were written before 403 froze the writer.
        ransomware_fast_path       = {
            foreach ($run in 1..$RansomwareRuns) { $script:writes += Measure-RansomwareStop $run }
            $script:writes += Measure-RansomwareStop ($RansomwareRuns + 1) -InPlace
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
            # Alerts are listed newest first. Report the one that was raised first.
            $hit = (Invoke-403 @{ op = "list_alerts"; limit = 500 }).alerts |
                Where-Object { $_.id -notin $known -and $_.rule_id -match $rule } | Select-Object -Last 1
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

$run = 0
foreach ($count in $writes) {
    $run++
    if ($count -ge 0) {
        Write-Host "STOPPED   ransomware run $run after $count of $fileTotal files"
    } else {
        Write-Host "UNSTOPPED ransomware run $run wrote files without being frozen"
    }
}
$stopped = @($writes | Where-Object { $_ -ge 0 })

$service = Get-Service 403Service
if ($service.Status -ne "Running") { throw "403Service is $($service.Status) after the live test" }
$process = Get-Process 403d
Write-Host ("Service memory: {0:N0} MB; CPU time: {1:N1} s; events scored: {2}" -f ($process.WorkingSet64 / 1MB), $process.CPU, (Get-Evaluations))
$health = Invoke-403 @{ op = "get_scoring_health" }
Write-Host "Scoring backend: $($health.backend) ($($health.heuristic_reason)); failures: $($health.scoring_failures)"

if ($undo -le 0) { throw "Undo did not let the frozen program carry on" }

$total = $simulations.Count
$summary = "Live detection: $($total - $missed.Count) of $total harmless simulations raised the expected alert."
if ($missed) { $summary += " Missed: $($missed -join ', ')." }
$summary += " Ransomware frozen in $($stopped.Count) of $($writes.Count) runs"
if ($stopped) { $summary += " after $($stopped -join ', ') files" }
$summary += "."
Write-Host $summary
if ($env:GITHUB_STEP_SUMMARY) { Add-Content -Path $env:GITHUB_STEP_SUMMARY -Value $summary }
if ($missed -or $stopped.Count -lt $writes.Count) {
    if ($env:GITHUB_ACTIONS) { Write-Host "::warning::$summary" }
    if ($RequireDetections) { exit 1 }
}
exit 0
