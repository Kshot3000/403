#Requires -Version 5.1
<#
.SYNOPSIS
  Lists every program 403 froze and ends each freeze that lasts too long.

.DESCRIPTION
  For disposable test machines. Start it outside the process tree of the test
  (Win32_Process.Create), so that a freeze of the test runner cannot stop it.
#>
param([string]$Log, [int]$Minutes = 10, [int]$HoldSeconds = 15)

. (Join-Path $PSScriptRoot "403Ipc.ps1")
function Write-Line([string]$Text) { Add-Content -Path $Log -Value ("{0:HH:mm:ss} {1}" -f (Get-Date), $Text) }

Write-Line "watching"
$seen = @{}
$stop = (Get-Date).AddMinutes($Minutes)
while ((Get-Date) -lt $stop) {
    Start-Sleep -Seconds 1
    try {
        foreach ($action in (Invoke-403 @{ op = "list_containment_actions"; limit = 100 }).actions) {
            if (-not $seen[$action.action_id]) {
                $seen[$action.action_id] = Get-Date
                $alert = (Invoke-403 @{ op = "list_alerts"; limit = 500 }).alerts | Where-Object id -eq $action.alert_id
                $process = Get-CimInstance Win32_Process -Filter "ProcessId=$($action.target_pid)" -OperationTimeoutSec 5
                Write-Line "FROZE pid=$($action.target_pid) path=$($action.target_path) why=$($alert.summary) command=$($process.CommandLine) tree=$($action.rollback_handle)"
            } elseif ($action.status -eq "active" -and ((Get-Date) - $seen[$action.action_id]).TotalSeconds -gt $HoldSeconds) {
                $reply = Invoke-403 @{ op = "resume_process"; action_id = $action.action_id }
                Write-Line "ENDED pid=$($action.target_pid) path=$($action.target_path) reply=$($reply.op) $($reply.message)"
                $seen[$action.action_id] = (Get-Date).AddHours(1)
            }
        }
    } catch { Write-Line "ERROR $($_.Exception.Message)" }
}
