#Requires -Version 5.1
<#
.SYNOPSIS
  Post-install checks for 403Service, vault DACLs, named pipe, and 403.exe.

.DESCRIPTION
  Read-mostly verification for a Windows 10/11 machine after the MSI is installed.
  Does not contact the network. Named-pipe and process launch checks require the
  service and UI to be present on the host.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "${env:ProgramFiles}\403",
    [switch]$LaunchUi
)

$ErrorActionPreference = "Stop"
$failures = New-Object System.Collections.Generic.List[string]

function Add-Failure {
    param([string]$Message)
    $failures.Add($Message) | Out-Null
    Write-Host "FAIL  $Message"
}

function Add-Pass {
    param([string]$Message)
    Write-Host "PASS  $Message"
}

$service = Get-Service -Name "403Service" -ErrorAction SilentlyContinue
if (-not $service) {
    Add-Failure "SCM service 403Service is not registered"
} else {
    Add-Pass "SCM service 403Service is registered (Status=$($service.Status))"
    $cim = Get-CimInstance -ClassName Win32_Service -Filter "Name='403Service'"
    if ($cim.StartName -ne "LocalSystem") {
        Add-Failure "403Service StartName is $($cim.StartName); expected LocalSystem"
    } else {
        Add-Pass "403Service runs as LocalSystem (SYSTEM)"
    }
    if ($cim.PathName -notmatch "403d\.exe") {
        Add-Failure "403Service PathName does not reference 403d.exe: $($cim.PathName)"
    } else {
        Add-Pass "403Service binary is 403d.exe"
    }
    $failure = & sc.exe qfailure 403Service
    if ($LASTEXITCODE -ne 0 -or ($failure -join "`n") -notmatch "RESTART") {
        Add-Failure "403Service failure recovery is not set to restart"
    } else {
        Add-Pass "403Service failure recovery restarts the service"
    }
}

$serviceExe = Join-Path $InstallDir "403d.exe"
if (-not (Test-Path -LiteralPath $serviceExe)) {
    Add-Failure "Service binary missing: $serviceExe"
} else {
    Add-Pass "Service binary present: $serviceExe"
}

$askExe = Join-Path $InstallDir "403-ask.exe"
if (-not (Test-Path -LiteralPath $askExe)) {
    Add-Failure "Chat helper missing: $askExe"
} else {
    # Without a model it stops with exit code 1. A missing DLL gives a different code.
    $ask = Start-Process -FilePath $askExe -WindowStyle Hidden -PassThru -Wait
    if ($ask.ExitCode -eq 1) {
        Add-Pass "Chat helper starts"
    } else {
        Add-Failure "Chat helper does not start (exit code $($ask.ExitCode))"
    }
}

$cleanup = Join-Path $InstallDir "Invoke-403UninstallCleanup.ps1"
if (-not (Test-Path -LiteralPath $cleanup)) {
    Add-Failure "Uninstall cleanup script missing: $cleanup"
} else {
    Add-Pass "Uninstall cleanup script present"
}

foreach ($name in "LICENSE.txt", "THIRD_PARTY_NOTICES.txt") {
    if (Test-Path -LiteralPath (Join-Path $InstallDir $name)) {
        Add-Pass "$name present"
    } else {
        Add-Failure "$name missing"
    }
}

function Test-UsersCannotWrite {
    param([string]$Path, [string]$Label)
    if (-not (Test-Path -LiteralPath $Path)) {
        Add-Failure "$Label directory missing: $Path"
        return
    }
    $acl = Get-Acl -Path $Path
    $writers = @($acl.Access) | Where-Object {
        $_.AccessControlType -eq "Allow" -and
        $_.IdentityReference.Value -match '\\Users$|Everyone|Authenticated Users' -and
        $_.FileSystemRights.ToString() -match "Write|Modify|FullControl|Delete"
    }
    if ($writers) {
        Add-Failure "$Label DACL allows Users/Everyone write: $Path"
    } else {
        Add-Pass "$Label DACL denies Users write: $Path"
    }
}

Test-UsersCannotWrite -Path $InstallDir -Label "Install folder"
Test-UsersCannotWrite -Path "C:\ProgramData\403" -Label "Data root"
Test-UsersCannotWrite -Path "C:\ProgramData\403\models" -Label "Models"
Test-UsersCannotWrite -Path "C:\ProgramData\403\data" -Label "App data"

$vault = "C:\ProgramData\403\Vault"
if (-not (Test-Path $vault)) {
    Add-Failure "Vault directory $vault is missing"
} else {
    Add-Pass "Vault directory exists: $vault"
    $acl = Get-Acl -Path $vault
    $rules = @($acl.Access)
    $nonSystem = $rules | Where-Object {
        $_.IdentityReference.Value -notmatch "SYSTEM|NT AUTHORITY\\SYSTEM"
    }
    if ($nonSystem) {
        Add-Failure "Vault DACL grants access to non-SYSTEM identities"
    } else {
        Add-Pass "Vault DACL is SYSTEM-only"
    }
}

$pipePath = "\\.\pipe\403Ipc"
try {
    $pipe = New-Object System.IO.Pipes.NamedPipeClientStream(".", "403Ipc", [System.IO.Pipes.PipeDirection]::InOut)
    $pipe.Connect(1500)
    Add-Pass "Named pipe $pipePath accepted a local client"
    $pipe.Dispose()
} catch {
    Add-Failure "Named pipe $pipePath is not reachable: $($_.Exception.Message)"
}

$ui = Join-Path $InstallDir "403.exe"
if (-not (Test-Path $ui)) {
    Add-Failure "Desktop binary missing: $ui"
} else {
    Add-Pass "Desktop binary present: $ui"
    if ($LaunchUi) {
        $proc = Start-Process -FilePath $ui -PassThru
        Start-Sleep -Seconds 3
        if ($proc.HasExited) {
            Add-Failure "403.exe exited immediately with code $($proc.ExitCode)"
        } else {
            Add-Pass "403.exe launched (PID $($proc.Id))"
        }
    }
}

$runKey = Get-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run" -ErrorAction SilentlyContinue
if (-not $runKey -or -not $runKey.'403') {
    Add-Failure "Tray autostart value HKLM\\...\\Run\\403 is missing"
} else {
    Add-Pass "Tray autostart entry is present"
}

if ($failures.Count -gt 0) {
    Write-Host "$($failures.Count) check(s) failed"
    exit 1
}

Write-Host "All 403 install checks passed"
exit 0
