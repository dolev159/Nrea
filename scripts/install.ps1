# Installs the NREA CLI on Windows with SHA-256 verification.
# Usage:
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Version v1.0.0 -InstallDir "$env:LOCALAPPDATA\Nrea\bin" -Force
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -LocalBinary .\target\release\nrea.exe
[CmdletBinding()]
param(
    [string]$Version = "latest",
    [string]$InstallDir = "",
    [switch]$Force,
    [string]$LocalBinary = "",
    [string]$LocalChecksum = ""
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

function Fail {
    param([string]$Message)
    throw $Message
}

function Get-ExpectedSha256 {
    param([string]$ChecksumFile)
    if (-not (Test-Path -LiteralPath $ChecksumFile -PathType Leaf)) {
        Fail "Checksum file not found: $ChecksumFile"
    }
    $raw = (Get-Content -LiteralPath $ChecksumFile -Raw -ErrorAction Stop).Trim()
    if (-not $raw) {
        Fail "Checksum file is empty: $ChecksumFile"
    }
    $first = ($raw -split '\s+')[0]
    if ($first -notmatch '^[0-9A-Fa-f]{64}$') {
        Fail "Invalid SHA-256 checksum in ${ChecksumFile}: expected 64 hex characters."
    }
    return $first.ToLowerInvariant()
}

function Get-FileSha256 {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
}

function Assert-Sha256 {
    param([string]$FilePath, [string]$ChecksumFile)
    $expected = Get-ExpectedSha256 -ChecksumFile $ChecksumFile
    $actual = Get-FileSha256 -Path $FilePath
    if ($actual -ne $expected) {
        Fail "SHA-256 mismatch for $(Split-Path -Leaf $FilePath): expected $expected, got $actual. Nothing was installed."
    }
    Write-Host "SHA-256 verified: $actual"
}

if (-not $InstallDir) {
    if ($env:LOCALAPPDATA) {
        $InstallDir = Join-Path $env:LOCALAPPDATA "Nrea\bin"
    } else {
        $InstallDir = Join-Path $HOME "AppData\Local\Nrea\bin"
    }
}
$InstallDir = [IO.Path]::GetFullPath($InstallDir)
$destination = Join-Path $InstallDir "nrea.exe"

if ((Test-Path -LiteralPath $destination) -and -not $Force) {
    Fail "nrea.exe already exists at $destination. Re-run with -Force to replace it."
}
if ($LocalChecksum -and -not $LocalBinary) {
    Fail "-LocalChecksum requires -LocalBinary."
}

if ($LocalBinary) {
    if (-not (Test-Path -LiteralPath $LocalBinary -PathType Leaf)) {
        Fail "Local binary not found: $LocalBinary"
    }
    $LocalBinary = (Resolve-Path -LiteralPath $LocalBinary).Path
    if ($LocalChecksum) {
        if (-not (Test-Path -LiteralPath $LocalChecksum -PathType Leaf)) {
            Fail "Local checksum file not found: $LocalChecksum"
        }
        $LocalChecksum = (Resolve-Path -LiteralPath $LocalChecksum).Path
    }
} else {
    $Version = $Version.Trim()
    if (-not $Version) {
        Fail "-Version must not be empty."
    }
    if ($Version -notmatch '^[0-9A-Za-z._-]+$') {
        Fail "Invalid -Version '$Version'. Use a release tag such as v1.1.0, or latest."
    }
    if ($Version -match '^(latest|LATEST)$') {
        $Version = "latest"
    } elseif ($Version -match '^[vV]') {
        $Version = "v" + $Version.Substring(1)
    } else {
        $Version = "v$Version"
    }
}

$work = Join-Path ([IO.Path]::GetTempPath()) ("nrea-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work -Force | Out-Null
$staged = $null
try {
    $candidate = Join-Path $work "nrea.exe"

    if ($LocalBinary) {
        Copy-Item -LiteralPath $LocalBinary -Destination $candidate -Force
        $checksumToUse = ""
        if ($LocalChecksum) {
            $checksumToUse = $LocalChecksum
        } elseif (Test-Path -LiteralPath ($LocalBinary + ".sha256") -PathType Leaf) {
            $checksumToUse = $LocalBinary + ".sha256"
        }
        if ($checksumToUse) {
            Assert-Sha256 -FilePath $candidate -ChecksumFile $checksumToUse
        } else {
            Write-Warning "No local .sha256 file found next to $LocalBinary; installing without checksum verification."
        }
        Write-Host "Using local binary: $LocalBinary"
    } else {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        if ($Version -eq "latest") {
            $baseUrl = "https://github.com/dolev159/Nrea/releases/latest/download"
        } else {
            $baseUrl = "https://github.com/dolev159/Nrea/releases/download/$Version"
        }
        $asset = "nrea-windows-x86_64.exe"
        $binaryUrl = "$baseUrl/$asset"
        $checksumUrl = "$baseUrl/$asset.sha256"
        $checksumPath = "$candidate.sha256"

        Write-Host "Downloading NREA $Version from GitHub releases..."
        try {
            Invoke-WebRequest -Uri $binaryUrl -OutFile $candidate -UseBasicParsing -ErrorAction Stop
            Invoke-WebRequest -Uri $checksumUrl -OutFile $checksumPath -UseBasicParsing -ErrorAction Stop
        } catch {
            Fail "Download failed for NREA ${Version}: $($_.Exception.Message)"
        }
        Assert-Sha256 -FilePath $candidate -ChecksumFile $checksumPath
    }

    if (-not (Test-Path -LiteralPath $InstallDir -PathType Container)) {
        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    }
    $staged = Join-Path $InstallDir (".nrea-" + [guid]::NewGuid().ToString("N") + ".tmp")
    Copy-Item -LiteralPath $candidate -Destination $staged -Force
    Move-Item -LiteralPath $staged -Destination $destination -Force
    $staged = $null

    Write-Host "Installed: $destination"
    $versionOutput = & $destination --version
    if ($LASTEXITCODE -ne 0) {
        Fail "Installed binary failed to run (--version exit code $LASTEXITCODE)."
    }
    Write-Host "Verified installed binary: $versionOutput"

    $pathEntries = @()
    if ($env:PATH) {
        $pathEntries = $env:PATH.Split(';')
    }
    $inPath = $false
    foreach ($entry in $pathEntries) {
        if (-not $entry) {
            continue
        }
        try {
            $normalized = [IO.Path]::GetFullPath($entry.Trim().Trim('"')).TrimEnd('\')
        } catch {
            continue
        }
        if ($normalized -ieq $InstallDir.TrimEnd('\')) {
            $inPath = $true
            break
        }
    }
    if ($inPath) {
        Write-Host "PATH: $InstallDir is already on PATH."
    } else {
        Write-Host ""
        Write-Host "Add NREA to your user PATH (then open a new terminal):"
        Write-Host "  `$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')"
        Write-Host "  [Environment]::SetEnvironmentVariable('Path', `$userPath + ';$InstallDir', 'User')"
        Write-Host "For this session only:"
        Write-Host "  `$env:PATH = '$InstallDir;' + `$env:PATH"
    }
} finally {
    if ($staged -and (Test-Path -LiteralPath $staged)) {
        Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $work) {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}
