#Requires -Version 5.1
<#
.SYNOPSIS
  Opens the installed desktop app and checks that its pages appear.

.DESCRIPTION
  Run with the MSI installed and a desktop. A started process proves little: the
  window can hold a browser error. Reads the page the way a screen reader does.

.PARAMETER Pictures
  Prints each page as base64 JPEG lines that start with PIC.
#>
[CmdletBinding()]
param([string[]]$Page = @("Guard", "Alerts", "Quarantine", "Your AI", "Settings"), [int]$TimeoutSeconds = 40, [switch]$Pictures)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing, UIAutomationClient, UIAutomationTypes
Add-Type @"
using System; using System.Runtime.InteropServices;
public class Window403 {
    public struct Area { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr window, IntPtr target, uint flags);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr window, out Area area);
}
"@

function Write-Picture([IntPtr]$Window, [string]$Name) {
    $area = New-Object Window403+Area
    $null = [Window403]::GetWindowRect($Window, [ref]$area)
    $picture = New-Object Drawing.Bitmap ($area.Right - $area.Left), ($area.Bottom - $area.Top)
    $graphics = [Drawing.Graphics]::FromImage($picture)
    $target = $graphics.GetHdc()
    # 2 includes the web page, even behind another window.
    $null = [Window403]::PrintWindow($Window, $target, 2)
    $graphics.ReleaseHdc($target)
    $stream = New-Object IO.MemoryStream
    $picture.Save($stream, [Drawing.Imaging.ImageFormat]::Jpeg)
    [Convert]::ToBase64String($stream.ToArray()) -split "(.{200})" | Where-Object { $_ } | ForEach-Object { Write-Host "PIC $($Name -replace '\W') $_" }
}

$window = [IntPtr]::Zero
Start-Process "$env:ProgramFiles\403\403.exe"
$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
while ($window -eq [IntPtr]::Zero) {
    if ((Get-Date) -gt $deadline) { throw "403.exe opened no window" }
    Start-Sleep -Milliseconds 500
    $shown = Get-Process -Name "403" -ErrorAction SilentlyContinue | Where-Object MainWindowHandle -ne 0 | Select-Object -First 1
    if ($shown) { $window = $shown.MainWindowHandle }
}
$app = [Windows.Automation.AutomationElement]::FromHandle($window)
$everything = [Windows.Automation.Condition]::TrueCondition

foreach ($name in $Page) {
    $button = $null
    while (-not $button) {
        $found = @($app.FindAll("Descendants", $everything) | ForEach-Object { $_ })
        $button = $found | Where-Object {
            $_.Current.Name -match "^$name\b" -and $_.Current.ControlType.ProgrammaticName -match "Button|TabItem|Hyperlink"
        } | Select-Object -First 1
        if (-not $button -and (Get-Date) -gt $deadline) {
            if ($Pictures) { Write-Picture $window "missing" }
            $found | Select-Object -First 60 | ForEach-Object { Write-Host "  $($_.Current.ControlType.ProgrammaticName): $($_.Current.Name)" }
            throw "The window shows no $name page"
        }
        if (-not $button) { Start-Sleep 1 }
    }
    $pattern = $null
    if ($button.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern, [ref]$pattern)) { $pattern.Invoke() }
    elseif ($button.TryGetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern, [ref]$pattern)) { $pattern.Select() }
    Start-Sleep 2
    if ($Pictures) { Write-Picture $window $name }
    Write-Host "PASS  The window shows $name"
}
