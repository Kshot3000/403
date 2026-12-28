# Runs `cargo test` as LocalSystem, the account 403Service uses. The quarantine
# vault is readable only by SYSTEM, so its tests cannot pass as a normal admin.
param([Parameter(Mandatory)][string]$WorkingDirectory)

$ErrorActionPreference = "Stop"
$dir = (Resolve-Path $WorkingDirectory).Path
$work = Join-Path $env:RUNNER_TEMP ("system-tests-" + [Guid]::NewGuid().ToString("n"))
$temp = New-Item -ItemType Directory -Force -Path (Join-Path $work "temp")
$log = Join-Path $work "out.log"
$code = Join-Path $work "exit.txt"
$script = Join-Path $work "run.ps1"

$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { "$env:USERPROFILE\.cargo" }
$rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { "$env:USERPROFILE\.rustup" }
@"
`$env:PATH = '$($env:PATH)'
`$env:CARGO_HOME = '$cargoHome'
`$env:RUSTUP_HOME = '$rustupHome'
`$env:TEMP = '$temp'
`$env:TMP = '$temp'
Set-Location '$dir'
cmd /c "cargo test --workspace --locked --no-fail-fast > ""$log"" 2>&1"
Set-Content -Path '$code' -Value `$LASTEXITCODE
"@ | Set-Content -Path $script -Encoding utf8BOM

$task = "403-tests-" + [Guid]::NewGuid().ToString("n")
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$script`""
Register-ScheduledTask -TaskName $task -Action $action -User "SYSTEM" -RunLevel Highest | Out-Null
try {
    Start-ScheduledTask -TaskName $task
    $deadline = (Get-Date).AddMinutes(20)
    while (-not (Test-Path $code) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 }
    if (Test-Path $log) { Get-Content $log }
    if (-not (Test-Path $code)) { throw "Tests did not finish within 20 minutes" }
    Start-Sleep -Milliseconds 500
    exit [int](Get-Content $code)
} finally {
    Unregister-ScheduledTask -TaskName $task -Confirm:$false
}
