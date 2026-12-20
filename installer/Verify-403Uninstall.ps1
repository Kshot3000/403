#Requires -Version 5.1
<#
.SYNOPSIS
  Post-uninstall checks for 403Service removal, leftover 403-Block rules, and vault preservation.

.DESCRIPTION
  Read-mostly verification after `msiexec /x`. Does not contact the network.
  The quarantine vault is expected to remain so evidence is not wiped by uninstall.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "${env:ProgramFiles}\403",
    [string]$VaultDir = "C:\ProgramData\403\Vault",
    [string]$FirewallPrefix = "403-Block-"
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
if ($service) {
    Add-Failure "SCM service 403Service is still registered (Status=$($service.Status))"
} else {
    Add-Pass "SCM service 403Service is removed"
}

$ui = Join-Path $InstallDir "403.exe"
$svcExe = Join-Path $InstallDir "403d.exe"
if (Test-Path -LiteralPath $ui) {
    Add-Failure "Desktop binary still present: $ui"
} else {
    Add-Pass "Desktop binary removed"
}
if (Test-Path -LiteralPath $svcExe) {
    Add-Failure "Service binary still present: $svcExe"
} else {
    Add-Pass "Service binary removed"
}

$runKey = Get-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run" -ErrorAction SilentlyContinue
if ($runKey -and $runKey.'403') {
    Add-Failure "Tray autostart value HKLM\\...\\Run\\403 is still present"
} else {
    Add-Pass "Tray autostart entry is removed"
}

$leftover = @()
try {
    $leftover = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object {
        $_.DisplayName -and $_.DisplayName.StartsWith($FirewallPrefix, [System.StringComparison]::Ordinal)
    })
} catch {
    Add-Failure "Could not enumerate firewall rules: $($_.Exception.Message)"
}
if ($leftover.Count -gt 0) {
    $names = ($leftover | ForEach-Object { $_.DisplayName }) -join ", "
    Add-Failure "Managed firewall rules remain after uninstall: $names"
} else {
    Add-Pass "No $FirewallPrefix firewall rules remain"
}

if (-not (Test-Path -LiteralPath $VaultDir)) {
    Add-Failure "Vault directory $VaultDir was deleted; uninstall must preserve quarantine evidence"
} else {
    Add-Pass "Vault directory preserved: $VaultDir"
    $acl = Get-Acl -Path $VaultDir
    $nonSystem = @($acl.Access) | Where-Object {
        $_.IdentityReference.Value -notmatch "SYSTEM|NT AUTHORITY\\SYSTEM"
    }
    if ($nonSystem) {
        Add-Failure "Preserved vault DACL grants access to non-SYSTEM identities"
    } else {
        Add-Pass "Preserved vault DACL is SYSTEM-only"
    }
}

$uiProc = Get-Process -Name "403" -ErrorAction SilentlyContinue
if ($uiProc) {
    Add-Failure "403.exe is still running after uninstall"
} else {
    Add-Pass "403.exe is not running"
}

if ($failures.Count -gt 0) {
    Write-Host "$($failures.Count) check(s) failed"
    exit 1
}

Write-Host "All 403 uninstall checks passed"
exit 0
