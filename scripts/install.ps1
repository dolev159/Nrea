# Installs the NREA CLI on Windows with SHA-256 verification.
# SHA-256 proves integrity of the downloaded bytes. It does not prove publisher
# authenticity. Optional signed metadata verification uses a caller-supplied
# trust root; see scripts/installer-trust-root.md.
# Usage:
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Version v2.0.0 -InstallDir "$env:LOCALAPPDATA\Nrea\bin" -Force
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -LocalBinary .\target\release\nrea.exe
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Offline -Archive .\nrea-windows-x86_64.exe -Checksum .\nrea-windows-x86_64.exe.sha256
[CmdletBinding()]
param(
    [string]$Version = "v2.0.0",
    [string]$InstallDir = "",
    [switch]$Force,
    [string]$LocalBinary = "",
    [string]$LocalChecksum = "",
    [switch]$Offline,
    [string]$Archive = "",
    [string]$Checksum = "",
    [string]$Metadata = "",
    [string]$MetadataPublicKey = ""
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

function Fail {
    param([string]$Message)
    throw $Message
}

function Normalize-Version {
    param([string]$Value)
    $raw = $Value.Trim()
    if (-not $raw) {
        Fail "-Version must not be empty."
    }
    if ($raw -match '^(latest|LATEST)$') {
        Fail "Invalid -Version '$Value'. Exact requested version required, e.g. v2.0.0."
    }
    if ($raw -notmatch '^[0-9A-Za-z._-]+$') {
        Fail "Invalid -Version '$Value'. Use a release tag such as v2.0.0."
    }
    if ($raw -match '^[vV]') {
        $raw = "v" + $raw.Substring(1)
    } else {
        $raw = "v$raw"
    }
    if ($raw -cnotmatch '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$') {
        Fail "Invalid -Version '$Value'. Expected exact vMAJOR.MINOR.PATCH or prerelease tag."
    }
    return $raw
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

function Get-ReleaseSha256 {
    param([string]$ChecksumFile, [string]$ExpectedFileName)
    if (-not (Test-Path -LiteralPath $ChecksumFile -PathType Leaf)) {
        Fail "Checksum file not found: $ChecksumFile"
    }
    $raw = [System.IO.File]::ReadAllText($ChecksumFile)
    $lines = @($raw -split "`r?`n" | Where-Object { $_ -ne "" })
    if ($lines.Count -ne 1) {
        Fail "Checksum file $(Split-Path -Leaf $ChecksumFile) must contain exactly one non-empty line; found $($lines.Count)."
    }
    $line = $lines[0]
    if ($line -cnotmatch '^([0-9A-Fa-f]{64})  (.+)$') {
        Fail "Checksum file $(Split-Path -Leaf $ChecksumFile) has unexpected format (expected '<sha256>  <filename>')."
    }
    $hash = $Matches[1].ToLowerInvariant()
    $listedName = $Matches[2]
    if ($listedName -cne $ExpectedFileName) {
        Fail "Checksum file $(Split-Path -Leaf $ChecksumFile) lists '$listedName' instead of '$ExpectedFileName'."
    }
    return $hash
}

function Assert-Sha256 {
    param(
        [string]$FilePath,
        [string]$ChecksumFile,
        [string]$ExpectedFileName = ""
    )
    if ($ExpectedFileName) {
        $expected = Get-ReleaseSha256 -ChecksumFile $ChecksumFile -ExpectedFileName $ExpectedFileName
    } else {
        $expected = Get-ExpectedSha256 -ChecksumFile $ChecksumFile
    }
    $actual = Get-FileSha256 -Path $FilePath
    if ($actual -ne $expected) {
        Fail "SHA-256 mismatch for $(Split-Path -Leaf $FilePath): expected $expected, got $actual. Nothing was installed."
    }
    Write-Host "SHA-256 checksum verified: $actual"
    Write-Host "Integrity check only: SHA-256 does not prove publisher authenticity."
    Write-Host "Cryptographic authenticity requires signed release metadata and a trusted public key."
    return $actual
}

function Get-WindowsArchitecture {
    $arch = $env:PROCESSOR_ARCHITEW6432
    if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
    if (-not $arch) { $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() }
    return $arch
}

if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) {
    throw "This installer supports Windows x86_64 only."
}
$windowsArch = Get-WindowsArchitecture
if ($windowsArch -notin @("AMD64", "X64", "x86_64")) {
    throw "unsupported architecture: $windowsArch (supported: Windows x86_64)"
}
Write-Host "Detected platform: windows/x86_64"

function Assert-SignedMetadata {
    param([string]$AssetFile, [string]$AssetName, [string]$Tag)
    $python = Get-Command python3 -ErrorAction SilentlyContinue
    if (-not $python) { $python = Get-Command python -ErrorAction SilentlyContinue }
    if (-not $python) { Fail "Signed metadata verification requires Python 3." }
    $helper = Join-Path $PSScriptRoot "verify_installer_metadata.py"
    if (-not (Test-Path -LiteralPath $helper -PathType Leaf)) {
        Fail "Signed metadata helper not found: $helper"
    }
    $output = & $python.Source -I $helper --metadata $Metadata --public-key $MetadataPublicKey --tag $Tag --asset $AssetName --asset-file $AssetFile 2>&1
    if ($LASTEXITCODE -ne 0) {
        Fail "Signed metadata verification failed: $output"
    }
    Write-Host ($output | Out-String).Trim()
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
if ($Checksum -and -not $Archive) {
    Fail "-Checksum requires -Archive."
}
if ($Archive -and $LocalBinary) {
    Fail "Use either -Archive or -LocalBinary, not both."
}
if ($Metadata -and -not $MetadataPublicKey) {
    Fail "-Metadata requires -MetadataPublicKey (caller-supplied trust root)."
}
if ($MetadataPublicKey -and -not $Metadata) {
    Fail "-MetadataPublicKey requires -Metadata."
}
if ($Offline) {
    if (-not $Archive -and -not $LocalBinary) {
        Fail "-Offline requires -Archive and -Checksum (or -LocalBinary and -LocalChecksum)."
    }
    if ($Archive -and -not $Checksum) {
        Fail "-Offline -Archive requires -Checksum."
    }
}

$versionExplicit = $PSBoundParameters.ContainsKey("Version")
$asset = "nrea-windows-x86_64.exe"
if ($Archive) {
    if (Test-Path -LiteralPath $Archive -PathType Container) {
        $candidateArchive = Join-Path $Archive $asset
        if (-not (Test-Path -LiteralPath $candidateArchive -PathType Leaf)) {
            Fail "Offline archive directory does not contain ${asset}: $Archive"
        }
        $LocalBinary = $candidateArchive
    } elseif (Test-Path -LiteralPath $Archive -PathType Leaf) {
        $LocalBinary = $Archive
    } else {
        Fail "Offline archive not found: $Archive"
    }
    if ($Checksum) { $LocalChecksum = $Checksum }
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
    } elseif ($Offline -and -not (Test-Path -LiteralPath ($LocalBinary + ".sha256") -PathType Leaf)) {
        Fail "Offline installation requires a SHA-256 checksum file."
    }
    if ($versionExplicit) {
        $Version = Normalize-Version -Value $Version
    }
} else {
    if ($Offline) {
        Fail "Offline installation refused network download."
    }
    $Version = Normalize-Version -Value $Version
}

$work = Join-Path ([IO.Path]::GetTempPath()) ("nrea-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work -Force | Out-Null
$staged = $null
$backup = $null
$activated = $false
try {
    $candidate = Join-Path $work "nrea.exe"
    $verifiedDigest = $null

    if ($LocalBinary) {
        Copy-Item -LiteralPath $LocalBinary -Destination $candidate -Force
        $checksumToUse = ""
        if ($LocalChecksum) {
            $checksumToUse = $LocalChecksum
        } elseif (Test-Path -LiteralPath ($LocalBinary + ".sha256") -PathType Leaf) {
            $checksumToUse = $LocalBinary + ".sha256"
        }
        if ($checksumToUse) {
            $verifiedDigest = Assert-Sha256 -FilePath $candidate -ChecksumFile $checksumToUse
        } else {
            Write-Warning "No local .sha256 file found next to $LocalBinary; installing without checksum verification."
            Write-Warning "Integrity and authenticity were not verified."
        }
        if ($Metadata) {
            Assert-SignedMetadata -AssetFile $candidate -AssetName $asset -Tag $Version
        }
        Write-Host "Using local binary: $LocalBinary"
    } else {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $baseUrl = "https://github.com/dolev159/Nrea/releases/download/$Version"
        $binaryUrl = "$baseUrl/$asset"
        $checksumUrl = "$baseUrl/$asset.sha256"
        $checksumPath = "$candidate.sha256"

        Write-Host "Downloading NREA $Version for windows/x86_64 ($asset) from GitHub releases..."
        try {
            Invoke-WebRequest -Uri $binaryUrl -OutFile $candidate -UseBasicParsing -ErrorAction Stop
            Invoke-WebRequest -Uri $checksumUrl -OutFile $checksumPath -UseBasicParsing -ErrorAction Stop
        } catch {
            Fail "Download failed for NREA ${Version}: $($_.Exception.Message)"
        }
        $verifiedDigest = Assert-Sha256 -FilePath $candidate -ChecksumFile $checksumPath -ExpectedFileName $asset
        if ($Metadata) {
            if (-not (Test-Path -LiteralPath $Metadata -PathType Leaf)) {
                Fail "Metadata file not found: $Metadata"
            }
            Assert-SignedMetadata -AssetFile $candidate -AssetName $asset -Tag $Version
        }
    }

    if (-not (Test-Path -LiteralPath $InstallDir -PathType Container)) {
        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    }
    $staged = Join-Path $InstallDir (".nrea-" + [guid]::NewGuid().ToString("N") + ".tmp")
    Copy-Item -LiteralPath $candidate -Destination $staged -Force
    if ($verifiedDigest) {
        $stagedDigest = Get-FileSha256 -Path $staged
        if ($stagedDigest -ne $verifiedDigest) {
            Fail "Staged binary checksum changed. Previous installation was left unchanged."
        }
    }

    $versionOutput = & $staged --version
    if ($LASTEXITCODE -ne 0) {
        Fail "Staged binary failed to run (--version exit code $LASTEXITCODE). Previous installation was left unchanged."
    }
    $versionOutput = ($versionOutput | Out-String).Trim()
    if ((-not $LocalBinary) -or $versionExplicit -or $Archive) {
        $expectedVersion = "nrea " + $Version.TrimStart("v")
        if ($versionOutput -ne $expectedVersion) {
            Fail "Installed binary version mismatch: requested $Version, staged binary reported '$versionOutput'. Previous installation was left unchanged."
        }
    }

    if (Test-Path -LiteralPath $destination -PathType Leaf) {
        $backup = Join-Path $InstallDir (".nrea-previous-" + [guid]::NewGuid().ToString("N"))
        Copy-Item -LiteralPath $destination -Destination $backup -Force
    }

    Move-Item -LiteralPath $staged -Destination $destination -Force
    $staged = $null
    $activated = $true

    $installedOutput = & $destination --version
    if ($LASTEXITCODE -ne 0) {
        Fail "Installed binary failed to run (--version exit code $LASTEXITCODE)."
    }
    if ($verifiedDigest) {
        $installedDigest = Get-FileSha256 -Path $destination
        if ($installedDigest -ne $verifiedDigest) {
            Fail "Installed binary checksum changed after activation."
        }
    }

    Write-Host "Installed: $destination"
    Write-Host "Verified staged binary: $versionOutput"
    if (-not $Metadata) {
        Write-Host "Authenticity: not verified (no signed metadata / trust root supplied)."
    }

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
} catch {
    if ($activated -and $backup -and (Test-Path -LiteralPath $backup -PathType Leaf)) {
        Copy-Item -LiteralPath $backup -Destination $destination -Force
        Write-Host "Previous working binary restored: $destination"
    }
    throw
} finally {
    if ($staged -and (Test-Path -LiteralPath $staged)) {
        Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
    }
    if ($backup -and (Test-Path -LiteralPath $backup)) {
        Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $work) {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}
