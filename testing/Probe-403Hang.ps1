# Temporary: what is the machine doing? Writes to the folder that gets uploaded.
param([string]$Name)
$out = "probe\$Name.txt"
. (Join-Path $PSScriptRoot "403Ipc.ps1")
function Say($Title, [scriptblock]$Do) {
    "== $Title $((Get-Date).ToString('HH:mm:ss.fff'))" | Out-File $out -Append
    try { & $Do 2>&1 | Out-String -Width 300 | Out-File $out -Append } catch { "ERROR $_" | Out-File $out -Append }
}
Say "frozen programs" {
    Get-Process | ForEach-Object {
        $threads = @($_.Threads); $held = @($threads | Where-Object { $_.ThreadState -eq "Wait" -and $_.WaitReason -eq "Suspended" })
        if ($held.Count) { "$($_.Name) $($_.Id): $($held.Count) of $($threads.Count) threads suspended, path $($_.Path)" }
    }
}
Say "403d" { Get-Process 403d, 403, msedgewebview2, msiexec -ErrorAction SilentlyContinue | Select-Object Name, Id, CPU, StartTime, HandleCount, WorkingSet64 | Format-Table
    (Get-Process 403d).Threads | Select-Object Id, ThreadState, WaitReason, TotalProcessorTime | Format-Table
    sc.exe queryex 403Service }
Say "busiest" { Get-Process | Sort-Object CPU -Descending | Select-Object -First 12 Name, Id, CPU | Format-Table }
Say "disk" { Get-PSDrive C | Format-List Used, Free; Get-Counter '\PhysicalDisk(_Total)\Current Disk Queue Length', '\Memory\Available MBytes', '\System\Processor Queue Length' | ForEach-Object CounterSamples | Format-Table Path, CookedValue }
Say "sessions" { logman query -ets }
Say "health" { Invoke-403 @{ op = "get_scoring_health" } | ConvertTo-Json -Depth 6 }
Say "actions" { (Invoke-403 @{ op = "list_containment_actions"; limit = 100 }).actions | ConvertTo-Json -Depth 6 -Compress }
Say "alerts" { (Invoke-403 @{ op = "list_alerts"; limit = 500 }).alerts | Select-Object timestamp_utc, pid, rule_id, action_taken, summary | Format-Table -AutoSize }
Say "events" { Get-WinEvent -FilterHashtable @{ LogName = "Application", "System"; Level = 1, 2, 3; StartTime = (Get-Date).AddMinutes(-15) } -ErrorAction SilentlyContinue | Select-Object -First 40 TimeCreated, ProviderName, Message | Format-Table -Wrap }
