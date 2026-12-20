# One-line installer entry point for Windows.
# From a clone this runs scripts\install.ps1. When invoked remotely it downloads
# that same verified installer.
[CmdletBinding()]
param(
    [string]$Version = "v1.2.0",
    [string]$InstallDir = "",
    [switch]$Force,
    [string]$LocalBinary = "",
    [string]$LocalChecksum = ""
)

$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$local = Join-Path $here "scripts\install.ps1"
$argsList = @{}
if ($PSBoundParameters.ContainsKey("Version")) { $argsList["Version"] = $Version }
if ($InstallDir) { $argsList["InstallDir"] = $InstallDir }
if ($Force) { $argsList["Force"] = $true }
if ($LocalBinary) { $argsList["LocalBinary"] = $LocalBinary }
if ($LocalChecksum) { $argsList["LocalChecksum"] = $LocalChecksum }

if (Test-Path -LiteralPath $local -PathType Leaf) {
    & $local @argsList
    exit $LASTEXITCODE
}

$ref = if ($env:NREA_INSTALL_REF) { $env:NREA_INSTALL_REF } else { "main" }
$url = "https://raw.githubusercontent.com/dolev159/Nrea/$ref/scripts/install.ps1"
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("nrea-install-" + [guid]::NewGuid().ToString("N") + ".ps1")
try {
    Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing
    & $tmp @argsList
    exit $LASTEXITCODE
} finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
}
