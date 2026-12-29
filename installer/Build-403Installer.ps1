#Requires -Version 5.1
<#
.SYNOPSIS
  Offline WiX v4 build for the 403 MSI.

.DESCRIPTION
  Builds 403d.exe, 403.exe and 403-ask.exe from the local checkout, then runs `wix build`.
  Does not download packages, models, or toolchains. Requires a Windows 10/11
  machine with the WiX v4 CLI, Rust, Node, CMake, Clang, and a prior `npm install` in ui/desktop.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path,
    [string]$OutDir = (Join-Path $PSScriptRoot "out")
)

$ErrorActionPreference = "Stop"

function Assert-LocalTool {
    param([string]$Name)
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "Required local tool '$Name' was not found on PATH."
    }
}

Assert-LocalTool "cargo"
Assert-LocalTool "npm"
Assert-LocalTool "wix"

$scaffold = Join-Path $RepoRoot "starter_scaffold"
$desktop = Join-Path $RepoRoot "ui\desktop"
$ask = Join-Path $RepoRoot "ask"
$wxs = Join-Path $PSScriptRoot "403.wxs"

Write-Host "Building 403d.exe"
Push-Location $scaffold
try {
    cargo build -p service --release --offline
} finally {
    Pop-Location
}

Write-Host "Building 403.exe"
Push-Location $desktop
try {
    if (-not (Test-Path (Join-Path $desktop "node_modules"))) {
        throw "ui/desktop/node_modules is missing. Run npm install offline from a prepared cache."
    }
    npm run build
    cargo build -p desktop-app --features tauri-runtime --release --offline
} finally {
    Pop-Location
}

Write-Host "Building 403-ask.exe"
# Built from its own folder so that cargo reads ask/.cargo/config.toml.
Push-Location $ask
try {
    cargo build --release --offline
} finally {
    Pop-Location
}

$serviceExe = Join-Path $scaffold "target\release\403d.exe"
$uiExe = Join-Path $desktop "target\release\403.exe"
$askExe = Join-Path $ask "target\release\403-ask.exe"
if (-not (Test-Path $serviceExe)) { throw "Missing $serviceExe" }
if (-not (Test-Path $uiExe)) { throw "Missing $uiExe" }
if (-not (Test-Path $askExe)) { throw "Missing $askExe" }

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$msi = Join-Path $OutDir "403.msi"

Write-Host "Running wix build"
# File paths in 403.wxs are relative to the installer folder.
Push-Location $PSScriptRoot
try {
    & wix build $wxs -arch x64 -ext WixToolset.Util.wixext -o $msi
} finally {
    Pop-Location
}
if ($LASTEXITCODE -ne 0) {
    throw "wix build failed with exit code $LASTEXITCODE"
}

Write-Host "Wrote $msi"
