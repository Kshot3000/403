# Temporary: are program starts lost, and where? Five rounds while files are written.
. (Join-Path $PSScriptRoot "403Ipc.ps1")
Invoke-403 @{ op = "set_guard"; settings = @{ enabled = $true; hold = $true } } | Out-Null
function Count { [int](Invoke-403 @{ op = "get_guard" }).status.recorded_starts }
$work = Join-Path $env:TEMP "403-starts"; mkdir $work -Force | Out-Null
foreach ($busy in 0, 0, 2, 2, 4) {
    $load = foreach ($w in 1..4) { if ($w -le $busy) { Start-Process pwsh -WindowStyle Hidden -PassThru -ArgumentList "-NoProfile", "-Command", "while (`$true) { foreach (`$n in 1..200) { [IO.File]::WriteAllText('$work\$w-' + `$n + '.txt', 'plain words ' * 50) } }" } }
    Start-Sleep 3
    $before = Count
    foreach ($i in 1..230) { & cmd.exe /d /c "rem normal" }
    $load | Where-Object { $_ } | ForEach-Object { Stop-Process -Id $_.Id -Force }
    Start-Sleep 12
    Write-Host "STARTS  writers=$busy recorded $((Count) - $before) of 230"
}
logman query "403Service-ETW" -ets | Select-String "Lost|Buffer|Name"
logman query -ets
