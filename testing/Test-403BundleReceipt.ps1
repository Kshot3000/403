# Exercises the static checks without compiling or running a model or executable.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0
$script = Join-Path $PSScriptRoot 'Get-403BundleReceipt.ps1'
$sha = '1234567890abcdef1234567890abcdef12345678'
$temp = Join-Path ([IO.Path]::GetTempPath()) ('403-bundle-test-' + [Guid]::NewGuid().ToString('n'))
[void][IO.Directory]::CreateDirectory($temp)
$service = Join-Path $temp '403d.exe'
$desktop = Join-Path $temp '403.exe'

function Write-TestHeader([string] $Path, [uint16] $Machine, [uint16] $Flags = 2) {
    # Header fixture only. It is intentionally not a runnable PE.
    $bytes = [byte[]]::new(352)
    $bytes[0] = 0x4d
    $bytes[1] = 0x5a
    $bytes[60] = 0x40
    $bytes[64] = 0x50
    $bytes[65] = 0x45
    $bytes[68] = [byte]($Machine -band 255)
    $bytes[69] = [byte]($Machine -shr 8)
    $bytes[84] = 0xf0
    $bytes[86] = [byte]($Flags -band 255)
    $bytes[87] = [byte]($Flags -shr 8)
    $bytes[88] = 0x0b
    $bytes[89] = 0x02
    [IO.File]::WriteAllBytes($Path, $bytes)
}

function Assert-True([bool] $Condition, [string] $Case) {
    if (-not $Condition) { throw "Unexpected result: $Case" }
}

function Assert-Rejected([string] $Text) {
    $failure = $null
    try { $null = & $script -BundleRoot $temp -Commit $sha }
    catch { $failure = $_.Exception.Message }
    Assert-True ($failure -like "*$Text*") $Text
}

try {
    Write-TestHeader $service 0x8664
    Assert-Rejected 'Missing required executable: 403.exe'
    Write-TestHeader $desktop 0x8664
    $receipt = & $script -BundleRoot $temp -Commit $sha | ConvertFrom-Json
    Assert-True ($receipt.artifacts.Count -eq 2 -and $receipt.declared_git_commit -eq $sha) 'two-file identity'
    Assert-True ($receipt.artifacts[0].sha256 -eq (Get-FileHash -LiteralPath $service).Hash.ToLowerInvariant()) 'SHA-256'
    Assert-True ($receipt.artifacts[0].bytes -eq 352 -and $receipt.expected_architecture -eq 'x64') 'size and architecture'
    Write-TestHeader $desktop 0xAA64
    Assert-Rejected 'does not match the requested architecture'
    Write-TestHeader $service 0xAA64
    $receipt = & $script -BundleRoot $temp -Commit $sha -Architecture arm64 | ConvertFrom-Json
    Assert-True ($receipt.expected_architecture -eq 'arm64') 'arm64 declaration'
    Write-TestHeader $service 0x8664
    Write-TestHeader $desktop 0x8664 0x2002
    Assert-Rejected 'not a DLL'
    [IO.File]::WriteAllText($desktop, 'not a Windows executable')
    Assert-Rejected 'is not a Windows PE image'
    Write-TestHeader $desktop 0x8664
    $bytes = [IO.File]::ReadAllBytes($desktop)
    $bytes[60] = 0xff
    $bytes[61] = 0xff
    [IO.File]::WriteAllBytes($desktop, $bytes)
    Assert-Rejected 'invalid PE header'
    Write-Output 'PASS: x64/arm64 headers, exact file digests and sizes, missing/wrong/malformed/DLL rejection'
} finally {
    Remove-Item -LiteralPath $temp -Recurse -Force
}
