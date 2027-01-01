#Requires -Version 5.1
<#
.SYNOPSIS
  Checks the AI guard of an installed 403Service with real, harmless programs.

.DESCRIPTION
  Run on a disposable test machine with the MSI installed, from an elevated shell.
  This script plays the part of the AI, so it needs no model and no API key. It
  checks what the service does with each answer: hold, evidence, limits, release
  and ending the program. The commands only print text.
#>
[CmdletBinding()]
param([int]$TimeoutSeconds = 30)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "403Ipc.ps1")

$ai = @{ provider = "test"; model = "test-script" }
$cmd = "$env:SystemRoot\System32\cmd.exe"

function Assert($Condition, [string]$What, $Reply) {
    if (-not $Condition) {
        if ($Reply) { $Reply | ConvertTo-Json -Depth 8 | Write-Host }
        throw "FAIL  $What"
    }
    Write-Host "PASS  $What"
}

function Test-Frozen([int]$Id) {
    $process = Get-Process -Id $Id -ErrorAction SilentlyContinue
    if (-not $process) { return $false }
    $running = @($process.Threads | Where-Object {
            $_.ThreadState -ne "Wait" -or $_.WaitReason -ne "Suspended" })
    return $running.Count -eq 0
}

# Starts a program that 403 has to notice, and takes its case as the AI would.
function Start-Case([string]$Text) {
    Invoke-403 @{ op = "claim_case"; investigator = $ai; take = $false } | Out-Null
    $child = Start-Process $cmd -ArgumentList "/d /c `"echo $Text & ping -n 45 127.0.0.1`"" -PassThru -WindowStyle Hidden
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        Start-Sleep -Milliseconds 300
        $reply = Invoke-403 @{ op = "claim_case"; investigator = $ai; take = $true }
        if ($reply.claim -and $reply.claim.case.pid -ne $child.Id) {
            # Something else on the test machine. Let it go on.
            Write-Host "OTHER  $($reply.claim.case.program): $($reply.claim.case.trigger_summary)"
            Invoke-403 @{ op = "fail_case"; case_id = $reply.claim.case.id; claim = $reply.claim.claim; failure = "other" } | Out-Null
            $reply = $null
        }
    } while (-not $reply.claim -and (Get-Date) -lt $deadline)
    if (-not $reply.claim) {
        Invoke-403 @{ op = "get_guard" } | ConvertTo-Json -Depth 8 | Write-Host
        throw "FAIL  403 opened no case for: $Text"
    }
    $case = $reply.claim.case
    $delay = ([DateTimeOffset]$case.opened_utc).UtcDateTime - $child.StartTime.ToUniversalTime()
    Write-Host ("CASE   {0} ({1}), opened {2:N0} ms after the program started" -f $case.id, $case.trigger, $delay.TotalMilliseconds)
    @{ child = $child; case = $case; claim = $reply.claim.claim }
}

function Send-Verdict($Opened, [string]$Verdict, [string[]]$Cited, $Rule) {
    $body = @{ verdict = $Verdict; confidence = 95; headline = "Test verdict"; explanation = "Written by a test script."; cited = $Cited }
    if ($Rule) { $body.rule = $Rule }
    Invoke-403 @{ op = "submit_verdict"; case_id = $Opened.case.id; claim = $Opened.claim; verdict = $body }
}

$children = @()
$status = Invoke-403 @{ op = "set_guard"; settings = @{ enabled = $true; hold = $true } }
Assert ($status.op -eq "guard" -and $status.status.settings.enabled) "the AI guard can be turned on"
try {
    # A learned rule is only kept after a test on 200 normal program starts.
    for ($i = 0; $i -lt 230; $i++) { & $cmd /d /c "rem normal" }
    $ended = Get-Date
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        Start-Sleep -Milliseconds 500
        $starts = (Invoke-403 @{ op = "get_guard" }).status.recorded_starts
    } while ($starts -lt 220 -and (Get-Date) -lt $deadline)
    Assert ($starts -ge 220) "403 recorded $starts normal program starts, $([int]((Get-Date) - $ended).TotalMilliseconds) ms after the last"

    # An attack, according to the AI.
    $bad = Start-Case "vssadmin delete shadows /all /quiet"
    $children += $bad.child
    Assert ($bad.case.frozen) "the program is held while the AI looks"
    Assert (Test-Frozen $bad.child.Id) "Windows shows it as suspended"

    foreach ($kind in "alert", "program_file", "file_text", "process_tree", "activity", "history") {
        $reply = Invoke-403 @{ op = "case_evidence"; case_id = $bad.case.id; claim = $bad.claim; kind = $kind }
        Assert ($reply.op -eq "evidence") "evidence of the kind $kind"
        $reply.facts | ForEach-Object { Write-Host "       [$($_.id)] $($_.label): $($_.value)" }
        if ($kind -eq "alert") {
            Assert (($reply.facts.value -join " ") -match "vssadmin delete shadows") "the alert has the command"
        }
        if ($kind -eq "program_file") {
            Assert (($reply.facts.value -join " ") -match "[A-Z]:\\Windows\\System32\\cmd\.exe") "its path has a drive letter"
        }
    }
    $stranger = Invoke-403 @{ op = "case_evidence"; case_id = $bad.case.id; claim = "wrong"; kind = "alert" }
    Assert ($stranger.op -eq "guard_rejected") "another claim is refused"
    $reply = Send-Verdict $bad "malicious" @("alert.99")
    Assert ($reply.error.code -eq "bad_verdict") "a made-up fact is refused: $($reply.error.message)"

    $rule = @{ program = "cmd.exe"; command_contains = @("vssadmin delete shadows /all /quiet") }
    $reply = Send-Verdict $bad "malicious" @("alert.1", "process_tree.1") $rule
    Assert ($reply.case.state -eq "harmful" -and $reply.case.frozen) "a harmful program stays frozen" $reply
    Start-Sleep -Seconds 3
    Assert (Test-Frozen $bad.child.Id) "and Windows still shows it as suspended"

    $reply = Invoke-403 @{ op = "decide_case"; case_id = $bad.case.id; decision = "remove" }
    Assert ($reply.case.state -eq "removed") "the person can end it"
    Assert ($bad.child.WaitForExit(5000)) "it has ended"
    Assert (Test-Path $cmd) "the Windows program that it ran in was left alone"
    Write-Host "STEPS"
    $reply.case.steps | ForEach-Object { Write-Host "       $($_.at_utc) $($_.text)" }

    $guard = (Invoke-403 @{ op = "get_guard" }).status
    Assert (@($guard.rules).Count -eq 1) "it learned one rule, tested on $($guard.rules[0].tested_starts) starts" $guard.rules
    $again = Start-Process $cmd -ArgumentList "/d /c `"echo vssadmin delete shadows /all /quiet & ping -n 45 127.0.0.1`"" -PassThru -WindowStyle Hidden
    $children += $again
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while (-not (Test-Frozen $again.Id) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 200 }
    Assert (Test-Frozen $again.Id) "the learned rule stops it the next time, without the AI"
    $latest = (Invoke-403 @{ op = "get_guard" }).status.cases[0]
    Assert ($latest.pid -eq $again.Id -and $latest.stopped_by_rule -eq $guard.rules[0].id -and -not $latest.verdict) "the case names the rule" $latest
    foreach ($rule in $guard.rules) { Invoke-403 @{ op = "forget_rule"; rule_id = $rule.id } | Out-Null }

    # Harmless, according to the AI.
    $good = Start-Case "wevtutil cl security"
    $children += $good.child
    Assert ($good.case.frozen) "a second program is held"
    $facts = Invoke-403 @{ op = "case_evidence"; case_id = $good.case.id; claim = $good.claim; kind = "alert" }
    $reply = Send-Verdict $good "benign" @($facts.facts[0].id)
    Assert ($reply.case.state -eq "harmless" -and -not $reply.case.frozen) "a harmless program is released" $reply
    Start-Sleep -Seconds 2
    Assert (-not (Test-Frozen $good.child.Id)) "and it runs again"
    Assert (-not $good.child.HasExited) "without having been ended"

    # The AI goes away in the middle of a check.
    $left = Start-Case "vssadmin delete shadows /for=c:"
    $children += $left.child
    Assert ($left.case.frozen) "a third program is held"
    $deadline = (Get-Date).AddSeconds(40)
    while ((Test-Frozen $left.child.Id) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 1 }
    Assert (-not (Test-Frozen $left.child.Id)) "it is released when the AI stops answering"
} finally {
    foreach ($child in $children) {
        if (-not $child.HasExited) { & taskkill.exe /pid $child.Id /t /f 2>&1 | Out-Null }
    }
    Invoke-403 @{ op = "set_guard"; settings = @{ enabled = $false; hold = $true } } | Out-Null
}
$service = Get-Service 403Service
Assert ($service.Status -eq "Running") "403Service is still running"
if ($env:GITHUB_STEP_SUMMARY) {
    Add-Content -Path $env:GITHUB_STEP_SUMMARY -Value "AI guard: held, read, judged, ended and released real programs."
}
