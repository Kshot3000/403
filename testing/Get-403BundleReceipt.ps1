# Static-only validation of the two candidate Windows executables.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $BundleRoot,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-fA-F]{40}$')]
    [string] $Commit,

    [ValidateSet('x64', 'arm64')]
    [string] $Architecture = 'x64'
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$root = Get-Item -LiteralPath $BundleRoot
if (-not ($root -is [IO.DirectoryInfo])) {
    throw 'BundleRoot must be an extracted directory.'
}
$machine = if ($Architecture -eq 'x64') { 0x8664 } else { 0xAA64 }

$artifacts = foreach ($name in @('403d.exe', '403.exe')) {
    $path = Join-Path $root.FullName $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Missing required executable: $name"
    }
    $file = Get-Item -LiteralPath $path
    if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "$name must be a regular file, not a link."
    }
    $stream = [IO.File]::Open($file.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $reader = [IO.BinaryReader]::new($stream, [Text.Encoding]::ASCII, $true)
        try {
            if ($stream.Length -lt 90 -or $reader.ReadUInt16() -ne 0x5A4D) {
                throw "$name is not a Windows PE image."
            }
            $stream.Position = 0x3c
            $offset = [long]$reader.ReadUInt32()
            if ($offset -lt 64 -or $offset -gt ($stream.Length - 26)) {
                throw "$name has a truncated or invalid PE header."
            }
            $stream.Position = $offset
            if ($reader.ReadUInt32() -ne 0x00004550) {
                throw "$name has the wrong PE signature."
            }
            if ($reader.ReadUInt16() -ne $machine) {
                throw "$name does not match the requested architecture: $Architecture."
            }
            $stream.Position = $offset + 20
            $optionalSize = $reader.ReadUInt16()
            $flags = $reader.ReadUInt16()
            if ($optionalSize -lt 2 -or ($offset + 24 + $optionalSize) -gt $stream.Length) {
                throw "$name has an incomplete optional header."
            }
            if (($flags -band 0x0002) -eq 0 -or ($flags -band 0x2000) -ne 0 -or $reader.ReadUInt16() -ne 0x020b) {
                throw "$name must declare a 64-bit executable image, not a DLL."
            }
        } finally {
            $reader.Dispose()
        }

        $stream.Position = 0
        $digest = Get-FileHash -Algorithm SHA256 -InputStream $stream
        [ordered]@{
            name = $name
            bytes = $stream.Length
            sha256 = $digest.Hash.ToLowerInvariant()
        }
    } finally {
        $stream.Dispose()
    }
}

[ordered]@{
    receipt_version = 1
    declared_git_commit = $Commit.ToLowerInvariant()
    expected_architecture = $Architecture
    check_scope = 'static_executable_headers_and_file_identity_only'
    artifacts = @($artifacts)
} | ConvertTo-Json -Depth 4
