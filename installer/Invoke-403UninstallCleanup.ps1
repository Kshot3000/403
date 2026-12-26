#Requires -Version 5.1
<#
.SYNOPSIS
  Offline uninstall cleanup for 403: stop the tray UI and drop 403-Block firewall rules.

.DESCRIPTION
  Invoked by the MSI as SYSTEM during a full uninstall (not during MajorUpgrade).
  Does not contact the network. Leaves C:\ProgramData\403\Vault in place so
  quarantined evidence survives product removal. 403Service stop/remove is
  handled by ServiceControl in 403.wxs.
#>
[CmdletBinding()]
param(
    [string]$VaultDir = "C:\ProgramData\403\Vault",
    [string]$FirewallPrefix = "403-Block-"
)

$ErrorActionPreference = "Stop"

function Test-ManagedFirewallRuleName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) {
        return $false
    }
    if ($Name -ne $Name.Trim()) {
        return $false
    }
    # Closed prefix: 403-Block-<PID> or 403-Block-<PID>-<ip-token>. Never touch foreign rules.
    return $Name.StartsWith($FirewallPrefix, [System.StringComparison]::Ordinal)
}

# Stop the interactive tray UI if it is still running. ServiceControl stops 403Service.
Get-Process -Name "403" -ErrorAction SilentlyContinue | ForEach-Object {
    try {
        Stop-Process -Id $_.Id -Force -ErrorAction Stop
        Write-Host "Stopped 403.exe PID $($_.Id)"
    } catch {
        Write-Host "Could not stop 403.exe PID $($_.Id): $($_.Exception.Message)"
    }
}

$removed = 0
$skipped = 0
try {
    $rules = @(Get-NetFirewallRule -ErrorAction Stop)
} catch {
    Write-Host "Get-NetFirewallRule unavailable: $($_.Exception.Message)"
    $rules = @()
}

foreach ($rule in $rules) {
    $display = [string]$rule.DisplayName
    if (-not (Test-ManagedFirewallRuleName -Name $display)) {
        $skipped++
        continue
    }
    try {
        Remove-NetFirewallRule -Name $rule.Name -ErrorAction Stop
        Write-Host "Removed firewall rule $display"
        $removed++
    } catch {
        Write-Host "Failed to remove firewall rule $display : $($_.Exception.Message)"
    }
}

if (Test-Path -LiteralPath $VaultDir) {
    Write-Host "Preserved vault directory $VaultDir"
} else {
    Write-Host "Vault directory $VaultDir is already absent"
}

Write-Host "403 uninstall cleanup removed $removed managed firewall rule(s); skipped $skipped unrelated rule(s)"
exit 0
