# Verifies published NREA GitHub release assets end to end.
# Downloads the Windows, Linux and macOS binaries plus their .sha256 files,
# validates release metadata, checksum format and SHA-256 digests, and runs
# smoke checks on the downloaded Windows binary (version, doctor, scan).
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File scripts\verify-release.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\verify-release.ps1 -Version v2.0.0
#   powershell -ExecutionPolicy Bypass -File scripts\verify-release.ps1 -KeepDownloads
#   powershell -ExecutionPolicy Bypass -File scripts\verify-release.ps1 -SkipSmoke
#   powershell -ExecutionPolicy Bypass -File scripts\verify-release.ps1 -SkipSmoke -Metadata ./release-metadata.json -MetadataPublicKey ./public.pem
#
# Exit codes: 0 all checks passed, 1 any check failed.
[CmdletBinding()]
param(
    [string]$Version = "v2.0.0",
    [string]$WorkDir = "",
    [switch]$KeepDownloads,
    [switch]$SkipSmoke,
    [string]$Repo = "dolev159/Nrea",
    [string]$Metadata = "",
    [string]$MetadataPublicKey = "",
    [string]$MetadataKeyring = "",
    [string]$MetadataNow = "",
    [string]$RevocationList = "",
    [string]$RevocationPublicKey = "",
    [string]$RevocationKeyring = "",
    [string]$MetadataFloor = "",
    [switch]$UpdateMetadataFloor,
    [string]$MetadataLedger = "",
    [string]$MetadataLedgerPublicKey = "",
    [string]$MetadataLedgerKeyring = "",
    [string]$MetadataLedgerExpectedHead = "",
    [switch]$MetadataLedgerRequireLatest
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$Binaries = @(
    "nrea-windows-x86_64.exe",
    "nrea-linux-x86_64",
    "nrea-linux-aarch64",
    "nrea-macos-x86_64",
    "nrea-macos-aarch64"
)
$ExpectedAssets = @(
    "nrea-windows-x86_64.exe",
    "nrea-windows-x86_64.exe.sha256",
    "nrea-linux-x86_64",
    "nrea-linux-x86_64.sha256",
    "nrea-linux-aarch64",
    "nrea-linux-aarch64.sha256",
    "nrea-macos-x86_64",
    "nrea-macos-x86_64.sha256",
    "nrea-macos-aarch64",
    "nrea-macos-aarch64.sha256"
)
$HasGh = $null -ne (Get-Command gh -ErrorAction SilentlyContinue)

function Fail {
    param([string]$Message)
    throw $Message
}

function Get-ReleaseInfo {
    param([string]$Tag)

    if ($HasGh) {
        try {
            $ghArgs = @("release", "view")
            if ($Tag -ne "latest") { $ghArgs += $Tag }
            $ghArgs += @("--repo", $Repo, "--json", "tagName,isDraft,url,assets")
            $raw = & gh @ghArgs 2>$null
            if ($LASTEXITCODE -eq 0 -and $raw) {
                $parsed = ($raw | Out-String) | ConvertFrom-Json
                $assets = @()
                foreach ($a in @($parsed.assets)) {
                    $assets += [PSCustomObject]@{
                        Name   = [string]$a.name
                        Size   = [int64]$a.size
                        Url    = [string]$a.url
                        Digest = [string]$a.digest
                    }
                }
                return [PSCustomObject]@{
                    Tag     = [string]$parsed.tagName
                    IsDraft = [bool]$parsed.isDraft
                    Url     = [string]$parsed.url
                    Assets  = $assets
                    Source  = "gh release view"
                }
            }
        } catch {
            # Fall through to the GitHub REST API.
        }
    }

    $apiUrl = if ($Tag -eq "latest") {
        "https://api.github.com/repos/$Repo/releases/latest"
    } else {
        "https://api.github.com/repos/$Repo/releases/tags/$Tag"
    }
    try {
        $parsed = Invoke-RestMethod -Uri $apiUrl -Headers @{
            "User-Agent" = "nrea-verify-release"
            "Accept"     = "application/vnd.github+json"
        } -UseBasicParsing
    } catch {
        Fail "Could not fetch release metadata for '$Tag' from $apiUrl : $($_.Exception.Message)"
    }
    $assets = @()
    foreach ($a in @($parsed.assets)) {
        $assets += [PSCustomObject]@{
            Name   = [string]$a.name
            Size   = [int64]$a.size
            Url    = [string]$a.browser_download_url
            Digest = [string]$a.digest
        }
    }
    return [PSCustomObject]@{
        Tag     = [string]$parsed.tag_name
        IsDraft = [bool]$parsed.draft
        Url     = [string]$parsed.html_url
        Assets  = $assets
        Source  = "GitHub REST API"
    }
}

function Save-ReleaseAsset {
    param(
        [PSCustomObject]$Asset,
        [string]$Tag,
        [string]$DestinationDir
    )
    $dest = Join-Path $DestinationDir $Asset.Name
    if ($HasGh) {
        & gh release download $Tag --repo $Repo --pattern $Asset.Name --dir $DestinationDir 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $dest -PathType Leaf)) {
            return
        }
        if (Test-Path -LiteralPath $dest) {
            Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
        }
    }
    if (-not $Asset.Url) {
        Fail "No download URL available for asset $($Asset.Name)."
    }
    try {
        Invoke-WebRequest -Uri $Asset.Url -OutFile $dest -UseBasicParsing
    } catch {
        Fail "Failed to download $($Asset.Name) from $($Asset.Url): $($_.Exception.Message)"
    }
}

function Get-FileSha256Lower {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Read-ChecksumFile {
    param(
        [string]$ChecksumPath,
        [string]$ExpectedFileName
    )
    $raw = [System.IO.File]::ReadAllText($ChecksumPath)
    $lines = @($raw -split "`r?`n" | Where-Object { $_ -ne "" })
    if ($lines.Count -ne 1) {
        Fail "Checksum file $(Split-Path -Leaf $ChecksumPath) must contain exactly one non-empty line; found $($lines.Count)."
    }
    $line = $lines[0]
    # Release workflow format: <64 hex chars><two spaces><asset filename>
    if ($line -notmatch '^([0-9A-Fa-f]{64})  (.+)$') {
        Fail "Checksum file $(Split-Path -Leaf $ChecksumPath) has unexpected format (expected '<sha256>  <filename>')."
    }
    $hash = $Matches[1].ToLowerInvariant()
    $listedName = $Matches[2]
    if ($listedName -cne $ExpectedFileName) {
        Fail "Checksum file $(Split-Path -Leaf $ChecksumPath) lists '$listedName' instead of '$ExpectedFileName'."
    }
    return $hash
}

function Invoke-MetadataVerification {
    param([string]$Tag)
    $python = Get-Command python -ErrorAction SilentlyContinue
    if (-not $python) { $python = Get-Command python3 -ErrorAction SilentlyContinue }
    if (-not $python) { Fail "Signed metadata verification requires Python 3 with the cryptography package." }
    $verifiedInput = $Metadata
    if ($MetadataLedger) {
        $ledgerScript = Join-Path $PSScriptRoot "verify_recorded_metadata.py"
        $verifiedInput = Join-Path $workDirPath "recorded.json"
        $ledgerArgs = @($ledgerScript, "--ledger", $MetadataLedger, "--metadata", $Metadata, "--out", $verifiedInput)
        if ($MetadataLedgerPublicKey) { $ledgerArgs += @("--public-key", $MetadataLedgerPublicKey) }
        if ($MetadataLedgerKeyring) { $ledgerArgs += @("--keyring", $MetadataLedgerKeyring) }
        if ($MetadataLedgerRequireLatest) { $ledgerArgs += @("--require-latest") }
        if ($MetadataLedgerExpectedHead) { $ledgerArgs += @("--expected-head", $MetadataLedgerExpectedHead) }
        $ledgerOut = (& $python.Source -I @ledgerArgs 2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -ne 0) {
            Fail "Release transparency ledger verification failed: $ledgerOut"
        }
    }
    $metaScript = Join-Path $PSScriptRoot "release_metadata.py"
    $metaArgs = @($metaScript, "verify", "--metadata", $verifiedInput, "--assets-dir", $downloadDir,
        "--require-tag", $Tag, "--min-tag", $Tag, "--json")
    if ($MetadataPublicKey) { $metaArgs += @("--public-key", $MetadataPublicKey) }
    if ($MetadataKeyring) { $metaArgs += @("--keyring", $MetadataKeyring) }
    if ($MetadataNow) { $metaArgs += @("--now", $MetadataNow) }
    if ($RevocationList) { $metaArgs += @("--revocation-list", $RevocationList) }
    if ($RevocationPublicKey) { $metaArgs += @("--revocation-public-key", $RevocationPublicKey) }
    if ($RevocationKeyring) { $metaArgs += @("--revocation-keyring", $RevocationKeyring) }
    if ($MetadataFloor) { $metaArgs += @("--floor-file", $MetadataFloor) }
    if ($UpdateMetadataFloor) { $metaArgs += @("--update-floor") }
    $metaOut = (& $python.Source -I @metaArgs 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        Fail "Signed release metadata verification failed: $metaOut"
    }
    Write-Host "Signed release metadata verified for $Tag"
    if ($MetadataLedger) { Write-Host "Release metadata recorded in transparency ledger for $Tag" }
}

$exitCode = 0
$workDirPath = $null
$downloadDir = $null

try {
    if ($PSBoundParameters.ContainsKey('MetadataLedgerExpectedHead')) {
        if (-not $MetadataLedger -or $MetadataLedgerExpectedHead -cnotmatch '\A[0-9a-f]{64}\z') {
            Fail "Use -MetadataLedgerExpectedHead with a lowercase SHA-256 digest and -MetadataLedger."
        }
    }
    $metadataRequested = [bool]($Metadata -or $MetadataPublicKey -or $MetadataKeyring -or $MetadataNow -or
        $RevocationList -or $RevocationPublicKey -or $RevocationKeyring -or $MetadataFloor -or $UpdateMetadataFloor -or
        $MetadataLedger -or $MetadataLedgerPublicKey -or $MetadataLedgerKeyring -or $MetadataLedgerRequireLatest)
    if ($metadataRequested) {
        if (-not $Metadata) {
            Fail "Use -Metadata with -MetadataPublicKey or -MetadataKeyring for signed metadata checks."
        }
        if ($MetadataPublicKey -and $MetadataKeyring) {
            Fail "Use either -MetadataPublicKey or -MetadataKeyring, not both."
        }
        if (-not $MetadataPublicKey -and -not $MetadataKeyring) {
            Fail "Use -Metadata with -MetadataPublicKey or -MetadataKeyring for signed metadata checks."
        }
        if ($RevocationPublicKey -and -not $RevocationList) {
            Fail "Use -RevocationPublicKey with -RevocationList."
        }
        if ($RevocationKeyring -and -not $RevocationList) {
            Fail "Use -RevocationKeyring with -RevocationList."
        }
        if ($RevocationPublicKey -and $RevocationKeyring) {
            Fail "Use either -RevocationPublicKey or -RevocationKeyring, not both."
        }
        if ($UpdateMetadataFloor -and -not $MetadataFloor) {
            Fail "Use -UpdateMetadataFloor with -MetadataFloor."
        }
        if ($MetadataLedgerPublicKey -and $MetadataLedgerKeyring) {
            Fail "Use either -MetadataLedgerPublicKey or -MetadataLedgerKeyring, not both."
        }
        if (($MetadataLedgerPublicKey -or $MetadataLedgerKeyring) -and -not $MetadataLedger) {
            Fail "Use metadata ledger trust options with -MetadataLedger."
        }
        if ($MetadataLedgerRequireLatest -and -not $MetadataLedger) {
            Fail "Use -MetadataLedgerRequireLatest with -MetadataLedger."
        }
        if ($MetadataLedger -and -not $MetadataLedgerPublicKey -and -not $MetadataLedgerKeyring) {
            Fail "Use -MetadataLedger with -MetadataLedgerPublicKey or -MetadataLedgerKeyring."
        }
    }
    if ($WorkDir) {
        if (Test-Path -LiteralPath $WorkDir -PathType Leaf) {
            Fail "-WorkDir must be a directory, not a file: $WorkDir"
        }
        if (Test-Path -LiteralPath $WorkDir) {
            $existing = @(Get-ChildItem -LiteralPath $WorkDir -Force -ErrorAction Stop | Select-Object -First 1)
            if ($existing.Count -gt 0) {
                Fail "-WorkDir must be empty or not exist yet (it is cleaned up unless -KeepDownloads): $WorkDir"
            }
        } else {
            New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
        }
        $workDirPath = (Resolve-Path -LiteralPath $WorkDir).Path
    } else {
        $workDirPath = Join-Path $env:TEMP ("nrea-verify-" + [guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Path $workDirPath -Force | Out-Null
    }
    $downloadDir = Join-Path $workDirPath "assets"
    New-Item -ItemType Directory -Path $downloadDir -Force | Out-Null

    Write-Host "Fetching release metadata for '$Version' from $Repo ..."
    $release = Get-ReleaseInfo -Tag $Version
    $tag = $release.Tag
    if (-not $tag) { Fail "Release metadata did not include a tag name." }
    if ($Version -ne "latest" -and $tag -cne $Version) {
        Fail "Release tag mismatch: requested '$Version', got '$tag'."
    }
    if ($release.IsDraft) {
        Fail "Release '$tag' is a draft; refusing to verify unpublished assets."
    }
    if ($release.Assets.Count -eq 0) {
        Fail "Release '$tag' has no published assets yet (url: $($release.Url))."
    }
    Write-Host "Release: $tag (not draft, source: $($release.Source), url: $($release.Url))"

    $assetByName = @{}
    foreach ($a in $release.Assets) { $assetByName[$a.Name] = $a }

    $missing = @()
    foreach ($name in $ExpectedAssets) {
        if (-not $assetByName.ContainsKey($name)) { $missing += $name }
    }
    if ($missing.Count -gt 0) {
        Fail "Release '$tag' is missing expected asset(s): $($missing -join ', ')"
    }
    foreach ($name in $ExpectedAssets) {
        if ($assetByName[$name].Size -le 0) {
            Fail "Release asset '$name' has zero size in release metadata."
        }
    }
    $extra = @($release.Assets | Where-Object { $ExpectedAssets -notcontains $_.Name } | ForEach-Object { $_.Name })
    if ($extra.Count -gt 0) {
        Write-Warning ("Release '$tag' contains unexpected extra asset(s) (not downloaded, not a failure): " + ($extra -join ", "))
    } else {
        Write-Host ("Asset set: {0} expected assets present, no unexpected extras." -f $ExpectedAssets.Count)
    }

    Write-Host ("Downloading {0} assets to a temporary directory ..." -f $ExpectedAssets.Count)
    foreach ($name in $ExpectedAssets) {
        Save-ReleaseAsset -Asset $assetByName[$name] -Tag $tag -DestinationDir $downloadDir
    }

    $failures = @()
    $rows = @()
    $computed = @{}
    $smokeStatus = @{}
    $verifiedBinaries = @{}
    $versionNumber = $tag.TrimStart("v")
    $isWindowsHost = ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)

    foreach ($binary in $Binaries) {
        $binaryPath = Join-Path $downloadDir $binary
        $checksumPath = Join-Path $downloadDir ($binary + ".sha256")
        if (-not (Test-Path -LiteralPath $binaryPath -PathType Leaf)) {
            $failures += "Downloaded binary missing: $binary"
            $rows += [PSCustomObject]@{ Asset = $binary; Bytes = 0; "SHA-256" = "FAIL (missing)"; Smoke = "FAIL" }
            continue
        }
        if (-not (Test-Path -LiteralPath $checksumPath -PathType Leaf)) {
            $failures += "Downloaded checksum file missing: $binary.sha256"
            $rows += [PSCustomObject]@{ Asset = $binary; Bytes = (Get-Item -LiteralPath $binaryPath).Length; "SHA-256" = "FAIL (missing .sha256)"; Smoke = "-" }
            continue
        }
        $bytes = (Get-Item -LiteralPath $binaryPath).Length
        if ($bytes -ne $assetByName[$binary].Size) {
            $failures += "Size mismatch for ${binary}: metadata $($assetByName[$binary].Size), downloaded $bytes"
        }
        $shaStatus = "MISMATCH"
        try {
            $expected = Read-ChecksumFile -ChecksumPath $checksumPath -ExpectedFileName $binary
            $actual = Get-FileSha256Lower -Path $binaryPath
            $computed[$binary] = $actual
            if ($actual -ceq $expected) {
                $shaStatus = "MATCH"
            } else {
                $failures += "SHA-256 mismatch for ${binary}: expected $expected, got $actual"
            }
            $apiDigest = $assetByName[$binary].Digest
            if ($apiDigest -and ($apiDigest -match '^sha256:([0-9A-Fa-f]{64})$')) {
                $digestHash = $Matches[1].ToLowerInvariant()
                if ($digestHash -cne $actual) {
                    $shaStatus = "FAIL (API digest mismatch)"
                    $failures += "GitHub API digest mismatch for ${binary}: API $digestHash, downloaded $actual"
                }
            }
        } catch {
            $shaStatus = "FAIL ($($_.Exception.Message))"
            $failures += "Checksum validation failed for ${binary}: $($_.Exception.Message)"
        }
        $smokeStatus[$binary] = "-"
        $verifiedBinaries[$binary] = ($shaStatus -eq "MATCH" -and $bytes -eq $assetByName[$binary].Size)
        $rows += [PSCustomObject]@{ Asset = $binary; Bytes = $bytes; "SHA-256" = $shaStatus; Smoke = "-" }

        $shaBytes = (Get-Item -LiteralPath $checksumPath).Length
        $shaRowStatus = if ($shaStatus -eq "MATCH") { "checksum file (format checked)" } else { "checksum file (FAIL)" }
        $rows += [PSCustomObject]@{ Asset = ($binary + ".sha256"); Bytes = $shaBytes; "SHA-256" = $shaRowStatus; Smoke = "-" }
    }

    if ($Metadata) {
        Invoke-MetadataVerification -Tag $tag
    }

    # Smoke checks run only on Windows against the downloaded Windows binary.
    $smokeSummary = "SKIPPED"
    if ($SkipSmoke) {
        $smokeSummary = "SKIPPED (-SkipSmoke)"
        Write-Host "Smoke checks skipped by -SkipSmoke; checksums only."
    } elseif (-not $isWindowsHost) {
        $smokeSummary = "SKIPPED (non-Windows host)"
        Write-Host "Smoke checks skipped: host is not Windows, downloaded Windows binary cannot be executed here."
    } elseif (-not (Test-Path -LiteralPath (Join-Path $downloadDir "nrea-windows-x86_64.exe") -PathType Leaf)) {
        $smokeSummary = "FAIL (binary missing)"
        $failures += "Windows smoke test cannot run: downloaded binary missing."
    } elseif (-not $verifiedBinaries.ContainsKey("nrea-windows-x86_64.exe") -or -not $verifiedBinaries["nrea-windows-x86_64.exe"]) {
        $smokeSummary = "SKIPPED (checksum not verified)"
        $failures += "Windows smoke test refused: downloaded binary did not pass SHA-256/size verification."
        Write-Host "Windows smoke checks refused: checksum/size verification did not pass; binary was not executed."
    } else {
        $winExe = Join-Path $downloadDir "nrea-windows-x86_64.exe"
        $smokeDir = Join-Path $workDirPath "smoke"
        New-Item -ItemType Directory -Path $smokeDir -Force | Out-Null
        $smokeResults = @()
        $smokeFailed = $false

        # 1. --version
        $verOut = (& $winExe --version 2>&1 | Out-String).Trim()
        $verCode = $LASTEXITCODE
        $expectedPrefix = "nrea $versionNumber"
        if ($verCode -eq 0 -and $verOut -match ("^" + [regex]::Escape($expectedPrefix) + "(\s|$)")) {
            $smokeResults += [PSCustomObject]@{ Check = "--version"; Result = "PASS"; Detail = $verOut }
        } else {
            $smokeFailed = $true
            $failures += "Windows smoke --version failed: exit $verCode, output '$verOut' (expected prefix '$expectedPrefix')"
            $smokeResults += [PSCustomObject]@{ Check = "--version"; Result = "FAIL"; Detail = "exit $verCode, output '$verOut'" }
        }

        # 2. doctor --json <file>
        $doctorJson = Join-Path $smokeDir "doctor.json"
        $doctorOut = (& $winExe doctor --json $doctorJson 2>&1 | Out-String)
        $doctorCode = $LASTEXITCODE
        $doctorOk = $false
        $doctorDetail = ""
        if ($doctorCode -eq 0 -and (Test-Path -LiteralPath $doctorJson -PathType Leaf)) {
            try {
                $doctor = [System.IO.File]::ReadAllText($doctorJson) | ConvertFrom-Json
                if ($doctor.tool.name -eq "nrea" -and $doctor.tool.version -eq $versionNumber) {
                    $doctorOk = $true
                    $doctorDetail = "tool nrea $($doctor.tool.version), os $($doctor.os)/$($doctor.arch)"
                } else {
                    $doctorDetail = "unexpected tool metadata: $($doctor.tool.name) $($doctor.tool.version)"
                }
            } catch {
                $doctorDetail = "invalid JSON: $($_.Exception.Message)"
            }
        } else {
            $doctorDetail = "exit $doctorCode, JSON not written"
        }
        if ($doctorOk) {
            $smokeResults += [PSCustomObject]@{ Check = "doctor --json"; Result = "PASS"; Detail = $doctorDetail }
        } else {
            $smokeFailed = $true
            $failures += "Windows smoke doctor failed: $doctorDetail"
            $smokeResults += [PSCustomObject]@{ Check = "doctor --json"; Result = "FAIL"; Detail = $doctorDetail }
        }

        # 3. scan a read-only fixture with a temporary JSON report
        $repoRoot = Split-Path -Parent $PSScriptRoot
        $fixture = Join-Path $repoRoot "fixtures\generic-release"
        if (-not (Test-Path -LiteralPath $fixture -PathType Container)) {
            $smokeFailed = $true
            $failures += "Windows smoke scan failed: fixture directory not found: fixtures\generic-release"
            $smokeResults += [PSCustomObject]@{ Check = "scan fixture"; Result = "FAIL"; Detail = "fixture fixtures\generic-release not found" }
        } else {
            $scanJson = Join-Path $smokeDir "scan.json"
            $scanOut = (& $winExe scan $fixture --json $scanJson --fail-on critical 2>&1 | Out-String).Trim()
            $scanCode = $LASTEXITCODE
            $scanOk = $false
            $scanDetail = ""
            if ($scanCode -eq 0 -and (Test-Path -LiteralPath $scanJson -PathType Leaf)) {
                try {
                    $scanRaw = [System.IO.File]::ReadAllText($scanJson)
                    $scan = $scanRaw | ConvertFrom-Json
                    $findingCount = @($scan.findings).Count
                    $normalized = $scanRaw.Replace('\\', '\')
                    $hasWorkPath = ($normalized.IndexOf($workDirPath, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
                    $hasFixturePath = ($normalized.IndexOf($fixture, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
                    $hasProfile = $false
                    if ($env:USERPROFILE) {
                        $hasProfile = ($normalized.IndexOf($env:USERPROFILE, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
                    }
                    if ($scan.tool.name -eq "nrea" -and $scan.tool.version -eq $versionNumber -and $scan.files_scanned -ge 1 -and $findingCount -ge 1) {
                        if ($hasWorkPath -or $hasFixturePath -or $hasProfile) {
                            $scanDetail = "report contains a local absolute path"
                        } else {
                            $scanOk = $true
                            $scanDetail = "$($scan.files_scanned) files, $findingCount findings, exit 0 with --fail-on critical, no local paths"
                        }
                    } else {
                        $scanDetail = "unexpected report: version $($scan.tool.version), files $($scan.files_scanned), findings $findingCount"
                    }
                } catch {
                    $scanDetail = "invalid JSON: $($_.Exception.Message)"
                }
            } else {
                $scanDetail = "exit $scanCode (expected 0), report written: $(Test-Path -LiteralPath $scanJson -PathType Leaf)"
            }
            if ($scanOk) {
                $smokeResults += [PSCustomObject]@{ Check = "scan fixtures/generic-release"; Result = "PASS"; Detail = $scanDetail }
            } else {
                $smokeFailed = $true
                $failures += "Windows smoke scan failed: $scanDetail"
                $smokeResults += [PSCustomObject]@{ Check = "scan fixtures/generic-release"; Result = "FAIL"; Detail = $scanDetail }
            }
        }

        if ($smokeFailed) {
            $smokeSummary = "FAIL"
        } else {
            $smokeSummary = "PASS (version, doctor, scan)"
        }
        foreach ($row in $rows) {
            if ($row.Asset -eq "nrea-windows-x86_64.exe") { $row.Smoke = $smokeSummary }
        }
        Write-Host ""
        Write-Host "Windows smoke checks:"
        foreach ($r in $smokeResults) {
            Write-Host ("  [{0}] {1}: {2}" -f $r.Result, $r.Check, $r.Detail)
        }
    }

    if ($smokeSummary -eq "SKIPPED") {
        foreach ($row in $rows) {
            if ($row.Asset -eq "nrea-windows-x86_64.exe") { $row.Smoke = $smokeSummary }
        }
    } elseif ($smokeSummary -ne "FAIL") {
        foreach ($row in $rows) {
            if ($row.Asset -eq "nrea-windows-x86_64.exe" -and $row.Smoke -eq "-") { $row.Smoke = $smokeSummary }
        }
    }

    Write-Host ""
    Write-Host "Release verification summary ($tag):"
    $rows | Format-Table -AutoSize | Out-String | Write-Host
    Write-Host "Computed SHA-256:"
    foreach ($binary in $Binaries) {
        if ($computed.ContainsKey($binary)) {
            Write-Host ("  {0}  {1}" -f $computed[$binary], $binary)
        }
    }

    if ($failures.Count -gt 0) {
        Write-Host ""
        Write-Host "FAILED checks:"
        foreach ($f in $failures) { Write-Host "  - $f" }
        $exitCode = 1
    } else {
        Write-Host ""
        Write-Host "RESULT: PASS - release $tag assets downloaded, checksums verified, smoke: $smokeSummary"
        $exitCode = 0
    }
} catch {
    Write-Host "RESULT: FAIL - $($_.Exception.Message)"
    $exitCode = 1
} finally {
    if ($workDirPath -and (Test-Path -LiteralPath $workDirPath)) {
        if ($KeepDownloads) {
            Write-Host "Downloads kept in: $workDirPath"
        } else {
            Remove-Item -LiteralPath $workDirPath -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

exit $exitCode
