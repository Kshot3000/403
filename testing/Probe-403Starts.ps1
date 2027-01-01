# Temporary: are program starts lost, and where? Five rounds while files are written.
. (Join-Path $PSScriptRoot "403Ipc.ps1")
Invoke-403 @{ op = "set_guard"; settings = @{ enabled = $true; hold = $true } } | Out-Null
function Count { [int](Invoke-403 @{ op = "get_guard" }).status.recorded_starts }
$work = Join-Path $env:TEMP "403-starts"; mkdir $work -Force | Out-Null
foreach ($case in "plain", "clock", "clock", "cpu", "cpu+files") {
    $load = @()
    if ($case -like "cpu*") { $load = foreach ($w in 1..([Environment]::ProcessorCount * 2)) { $p = Start-Process pwsh -WindowStyle Hidden -PassThru -ArgumentList "-NoProfile", "-Command", "while (`$true) { $(if ($case -like '*files') { "foreach (`$n in 1..200) { [IO.File]::WriteAllText('$work\$w-' + `$n + '.txt', 'plain words ' * 50) }" }) }"; $p.PriorityClass = "AboveNormal"; $p } }
    Start-Sleep 3
    $before = Count
    foreach ($i in 1..230) {
        & cmd.exe /d /c "rem normal"
        if ($case -eq "clock" -and $i -eq 115) { Set-Date (Get-Date).AddSeconds(-1) | Out-Null }
    }
    $load | Where-Object { $_ } | ForEach-Object { Stop-Process -Id $_.Id -Force }
    Start-Sleep 12
    Write-Host "STARTS  case=$case recorded $((Count) - $before) of 230"
}
logman query "403Service-ETW" -ets | Select-String "Lost|Buffer|Name"
logman query -ets
