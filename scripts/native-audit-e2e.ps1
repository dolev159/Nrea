# End-to-end measurement of native binary (PE/ELF) metadata auditing on the
# first-party synthetic fixture in fixtures/native-audit-demo/.
# Runs fixture self-tests, scans baseline/stripped/synthetic trees, stages
# protected copies with nrea protect, verifies manifests, scans protected
# copies (native findings remain by design), compares baseline vs stripped,
# writes sanitized raw evidence under benchmarks/raw/native-audit-demo/ and a
# dashboard under benchmarks/results/native-audit-demo-dashboard.html.
# No paid services or network calls are required.
# Usage (from repo root):
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts/native-audit-e2e.ps1
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$raw = Join-Path $root 'benchmarks\raw\native-audit-demo'
$resultsDir = Join-Path $root 'benchmarks\results'
$dashboard = Join-Path $resultsDir 'native-audit-demo-dashboard.html'
$fixture = Join-Path $root 'fixtures\native-audit-demo'
$fixtureRelease = Join-Path $fixture 'release'
$baselineDir = Join-Path $fixtureRelease 'baseline'
$strippedDir = Join-Path $fixtureRelease 'stripped'
$syntheticDir = Join-Path $fixtureRelease 'synthetic'
$nrea = Join-Path $root 'target\release\nrea.exe'

function Invoke-Capture {
    param([string]$Exe, [string[]]$CmdArgs, [string]$WorkingDirectory = '')
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    Push-Location
    try {
        if ($WorkingDirectory) { Set-Location $WorkingDirectory }
        $lines = & $Exe @CmdArgs 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    }
    finally {
        Pop-Location
        $ErrorActionPreference = $prev
    }
    return @{ ExitCode = $code; Output = (($lines | Out-String).TrimEnd()) }
}

function Invoke-Nrea {
    param([string[]]$NreaArgs, [int[]]$AllowedExitCodes = @(0))
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & $nrea @NreaArgs 2>&1 | ForEach-Object { Write-Host "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($AllowedExitCodes -notcontains $code) {
        throw "nrea $($NreaArgs -join ' ') failed with exit code $code (allowed: $($AllowedExitCodes -join ', '))"
    }
    return $code
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Scrub-Text {
    param([string]$Text)
    $variants = @()
    if ($root) { $variants += $root }
    if ($env:USERPROFILE) { $variants += $env:USERPROFILE }
    if ($env:TEMP) { $variants += $env:TEMP }
    if ($work) { $variants += $work }
    $variants = @($variants | Where-Object { $_ } | Sort-Object -Property Length -Descending -Unique)
    foreach ($v in $variants) {
        foreach ($candidate in @($v, $v.TrimEnd('\', '/'))) {
            if (-not $candidate) { continue }
            $escaped = $candidate -replace '\\', '\\'
            $fwd = $candidate -replace '\\', '/'
            $Text = $Text.Replace($escaped, '<path>')
            $Text = $Text.Replace($candidate, '<path>')
            $Text = $Text.Replace($fwd, '<path>')
        }
    }
    $Text = [regex]::Replace($Text, '[A-Za-z]:\\+Users\\+[^\\/"\s]+', '<user>', 'IgnoreCase')
    $Text = [regex]::Replace($Text, '[A-Za-z]:/+Users/+[^\\/"\s]+', '<user>', 'IgnoreCase')
    return $Text
}

function Assert-NoPersonalPaths {
    param([string]$Path, [string]$Label)
    $text = [System.IO.File]::ReadAllText($Path)
    if ($text -match '[A-Za-z]:\\+Users\\+' -or $text -match '[A-Za-z]:/+Users/+') {
        throw "personal user path leaked in $Label"
    }
    if ($text -match '(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/]') {
        throw "absolute drive path leaked in $Label"
    }
    foreach ($needle in @($root, $work, $env:USERPROFILE, $env:TEMP)) {
        if ($needle -and $text.IndexOf($needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            throw "absolute path '$needle' leaked in $Label"
        }
    }
}

function Get-RuleCounts {
    param($Findings)
    $counts = [ordered]@{}
    foreach ($f in @($Findings)) {
        if ($null -eq $f) { continue }
        $rid = [string]$f.rule_id
        if ($counts.Contains($rid)) { $counts[$rid] = [int]$counts[$rid] + 1 }
        else { $counts[$rid] = 1 }
    }
    return $counts
}

function Get-NativeCapability {
    param($Report)
    $cap = @($Report.capabilities | Where-Object { $_.id -eq 'native-binary-metadata' }) | Select-Object -First 1
    if ($null -eq $cap) { return @{ status = 'missing'; detail = '' } }
    return @{ status = [string]$cap.status; detail = [string]$cap.detail }
}

function Get-NativeFindings {
    param($Report)
    return @(@($Report.findings) | Where-Object { $null -ne $_ -and ([string]$_.rule_id).StartsWith('NREA-NATIVE-') } | ForEach-Object {
        [ordered]@{
            rule_id = [string]$_.rule_id
            severity = [string]$_.severity
            path = [string]$_.path
            evidence = [string]$_.evidence
        }
    })
}

# Ensure a fresh release nrea binary (retry if another build is in progress).
$needBuild = -not (Test-Path $nrea)
if (-not $needBuild) {
    $exeTime = (Get-Item $nrea).LastWriteTimeUtc
    $sourceFiles = @(
        'crates\nrea-scan\src\native.rs',
        'crates\nrea-scan\src\scan.rs',
        'crates\nrea-scan\src\lib.rs',
        'crates\nrea-cli\src\main.rs'
    )
    foreach ($rel in $sourceFiles) {
        $p = Join-Path $root $rel
        if ((Test-Path $p) -and ((Get-Item $p).LastWriteTimeUtc -gt $exeTime)) { $needBuild = $true }
    }
}
if ($needBuild) {
    Write-Host '== building nrea (release) =='
    $built = $false
    for ($attempt = 1; $attempt -le 6; $attempt++) {
        $prev = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & cargo build --release -p nrea-cli 2>&1 | ForEach-Object { Write-Host "$_" }
        $buildCode = $LASTEXITCODE
        $ErrorActionPreference = $prev
        if ($buildCode -eq 0 -and (Test-Path $nrea)) { $built = $true; break }
        Write-Host "cargo build attempt $attempt failed (exit $buildCode); retrying..."
        Start-Sleep -Seconds 5
    }
    if (-not $built) { throw 'cargo build --release -p nrea-cli failed after retries' }
}
if (-not (Test-Path $nrea)) { throw "release nrea binary missing: $nrea" }

New-Item -ItemType Directory -Force -Path $raw, $resultsDir | Out-Null

$work = Join-Path $env:TEMP ('nrea-native-audit-e2e-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $work | Out-Null

try {
    Write-Host '== fixture self-test =='
    $selfTest = Invoke-Capture -Exe 'powershell' -CmdArgs @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $fixture 'self-test.ps1')
    )
    Write-Utf8NoBom -Path (Join-Path $raw 'fixture-self-test.txt') -Text ($selfTest.Output + "`n")
    if ($selfTest.ExitCode -ne 0 -or $selfTest.Output -notmatch 'native-audit-demo self-test: 9/9 checks passed') {
        throw "fixture self-test failed (exit $($selfTest.ExitCode)): $($selfTest.Output)"
    }

    Write-Host '== scan baseline (debug PE + ELF debug/symbols/debuglink) =='
    $scanBaselineCode = Invoke-Nrea -NreaArgs @(
        'scan', $baselineDir, '--json', (Join-Path $raw 'scan-baseline.json')
    ) -AllowedExitCodes @(0, 1)

    Write-Host '== scan stripped (clean PE + stripped ELF) =='
    $scanStrippedCode = Invoke-Nrea -NreaArgs @(
        'scan', $strippedDir, '--json', (Join-Path $raw 'scan-stripped.json')
    ) -AllowedExitCodes @(0, 1)

    Write-Host '== scan synthetic PE (debug sections + COFF symbols + redacted PDB path) =='
    $scanSyntheticCode = Invoke-Nrea -NreaArgs @(
        'scan', $syntheticDir, '--json', (Join-Path $raw 'scan-synthetic.json')
    ) -AllowedExitCodes @(0, 1)

    Write-Host '== protect/verify baseline (native findings remain by design) =='
    $protBaselineDir = Join-Path $work 'protected-baseline'
    $protBaselinePriv = Join-Path $work 'protected-baseline-private'
    $protectBaselineCode = Invoke-Nrea -NreaArgs @(
        'protect', $baselineDir, '--output', $protBaselineDir, '--private-dir', $protBaselinePriv,
        '--json', (Join-Path $raw 'protect-baseline.json')
    ) -AllowedExitCodes @(0, 1)
    $verifyBaselineCode = Invoke-Nrea -NreaArgs @(
        'verify', $protBaselineDir, '--json', (Join-Path $raw 'verify-baseline.json')
    ) -AllowedExitCodes @(0)
    $scanProtectedBaselineCode = Invoke-Nrea -NreaArgs @(
        'scan', $protBaselineDir, '--json', (Join-Path $raw 'scan-protected-baseline.json')
    ) -AllowedExitCodes @(0, 1)

    Write-Host '== protect/verify stripped (clean after manifest) =='
    $protStrippedDir = Join-Path $work 'protected-stripped'
    $protStrippedPriv = Join-Path $work 'protected-stripped-private'
    $protectStrippedCode = Invoke-Nrea -NreaArgs @(
        'protect', $strippedDir, '--output', $protStrippedDir, '--private-dir', $protStrippedPriv,
        '--json', (Join-Path $raw 'protect-stripped.json')
    ) -AllowedExitCodes @(0, 1)
    $verifyStrippedCode = Invoke-Nrea -NreaArgs @(
        'verify', $protStrippedDir, '--json', (Join-Path $raw 'verify-stripped.json')
    ) -AllowedExitCodes @(0)
    $scanProtectedStrippedCode = Invoke-Nrea -NreaArgs @(
        'scan', $protStrippedDir, '--json', (Join-Path $raw 'scan-protected-stripped.json')
    ) -AllowedExitCodes @(0, 1)

    Write-Host '== compare baseline vs stripped =='
    $compareCode = Invoke-Nrea -NreaArgs @(
        'compare', $baselineDir, $strippedDir, '--json', (Join-Path $raw 'compare-baseline-stripped.json')
    ) -AllowedExitCodes @(0)

    $scanBaseline = Get-Content (Join-Path $raw 'scan-baseline.json') -Raw | ConvertFrom-Json
    $scanStripped = Get-Content (Join-Path $raw 'scan-stripped.json') -Raw | ConvertFrom-Json
    $scanSynthetic = Get-Content (Join-Path $raw 'scan-synthetic.json') -Raw | ConvertFrom-Json
    $scanProtBaseline = Get-Content (Join-Path $raw 'scan-protected-baseline.json') -Raw | ConvertFrom-Json
    $scanProtStripped = Get-Content (Join-Path $raw 'scan-protected-stripped.json') -Raw | ConvertFrom-Json
    $protectBaseline = Get-Content (Join-Path $raw 'protect-baseline.json') -Raw | ConvertFrom-Json
    $verifyBaseline = Get-Content (Join-Path $raw 'verify-baseline.json') -Raw | ConvertFrom-Json
    $protectStripped = Get-Content (Join-Path $raw 'protect-stripped.json') -Raw | ConvertFrom-Json
    $verifyStripped = Get-Content (Join-Path $raw 'verify-stripped.json') -Raw | ConvertFrom-Json
    $compare = Get-Content (Join-Path $raw 'compare-baseline-stripped.json') -Raw | ConvertFrom-Json

    # Assertions on measured behavior.
    $baseNative = @(Get-NativeFindings $scanBaseline)
    $stripNative = @(Get-NativeFindings $scanStripped)
    $synthNative = @(Get-NativeFindings $scanSynthetic)
    if ($baseNative.Count -ne 5) { throw "expected 5 native findings in baseline scan, got $($baseNative.Count)" }
    if ($stripNative.Count -ne 0) { throw "expected 0 native findings in stripped scan, got $($stripNative.Count)" }
    if ($synthNative.Count -ne 3) { throw "expected 3 native findings in synthetic scan, got $($synthNative.Count)" }
    if ($scanBaseline.completeness.complete -ne $true) { throw 'baseline scan should be complete' }
    if ($scanStripped.completeness.complete -ne $true) { throw 'stripped scan should be complete' }
    if ($scanSynthetic.completeness.complete -ne $true) { throw 'synthetic scan should be complete' }
    if (-not (Get-NativeCapability $scanBaseline).detail.Contains('5 native metadata finding(s)')) {
        throw 'baseline capability detail did not report 5 findings'
    }
    if (-not (Get-NativeCapability $scanStripped).detail.Contains('0 native metadata finding(s)')) {
        throw 'stripped capability detail did not report 0 findings'
    }
    $baseRules = @($baseNative | ForEach-Object { $_.rule_id } | Sort-Object)
    if ($baseRules -join ',' -ne 'NREA-NATIVE-001,NREA-NATIVE-002,NREA-NATIVE-002,NREA-NATIVE-004,NREA-NATIVE-004') {
        throw "unexpected baseline native rule set: $($baseRules -join ', ')"
    }
    $synthRules = @($synthNative | ForEach-Object { $_.rule_id } | Sort-Object)
    if ($synthRules -join ',' -ne 'NREA-NATIVE-001,NREA-NATIVE-002,NREA-NATIVE-003') {
        throw "unexpected synthetic native rule set: $($synthRules -join ', ')"
    }
    if (@(Get-NativeFindings $scanProtBaseline).Count -ne 5) {
        throw 'protected baseline scan should still report 5 native findings'
    }
    if (@(Get-NativeFindings $scanProtStripped).Count -ne 0) {
        throw 'protected stripped scan should report 0 native findings'
    }
    if ($verifyBaseline.ok -ne $true -or $verifyStripped.ok -ne $true) {
        throw 'manifest verification failed'
    }
    if ($protectBaseline.files_copied -lt 4 -or $protectStripped.files_copied -lt 2) {
        throw 'protect did not copy the fixture binaries'
    }

    # Toolchain info from build-info.json when present.
    $buildInfoPath = Join-Path $raw 'build-info.json'
    $buildInfo = $null
    if (Test-Path $buildInfoPath) { $buildInfo = Get-Content $buildInfoPath -Raw | ConvertFrom-Json }

    $nreaVersion = ((Invoke-Capture -Exe $nrea -CmdArgs @('--version')).Output -split "`r?`n")[0].Trim()

    $baselineOutputs = @()
    if ($buildInfo) {
        $baselineOutputs = @($buildInfo.outputs | Where-Object { $_.path -like '*baseline*' })
    }
    $summary = [ordered]@{
        schema_version = '1.0'
        label = 'MEASURED'
        generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        fixture = 'fixtures/native-audit-demo'
        nrea_version = $nreaVersion
        toolchain = if ($buildInfo) { $buildInfo.toolchain } else { $null }
        variants = [ordered]@{
            baseline = [ordered]@{
                path = 'fixtures/native-audit-demo/release/baseline'
                scan_exit_code = $scanBaselineCode
                files_scanned = $scanBaseline.files_scanned
                total_bytes = $scanBaseline.total_bytes
                completeness_complete = [bool]$scanBaseline.completeness.complete
                findings_total = $scanBaseline.summary.total
                findings_summary = $scanBaseline.summary
                findings_by_rule = (Get-RuleCounts $scanBaseline.findings)
                native_findings = $baseNative
                native_capability = (Get-NativeCapability $scanBaseline)
                protected_scan_findings_total = $scanProtBaseline.summary.total
                protected_native_findings_count = @(Get-NativeFindings $scanProtBaseline).Count
                protect_exit_code = $protectBaselineCode
                verify_exit_code = $verifyBaselineCode
                verify_ok = [bool]$verifyBaseline.ok
                scan_protected_exit_code = $scanProtectedBaselineCode
            }
            stripped = [ordered]@{
                path = 'fixtures/native-audit-demo/release/stripped'
                scan_exit_code = $scanStrippedCode
                files_scanned = $scanStripped.files_scanned
                total_bytes = $scanStripped.total_bytes
                completeness_complete = [bool]$scanStripped.completeness.complete
                findings_total = $scanStripped.summary.total
                findings_summary = $scanStripped.summary
                findings_by_rule = (Get-RuleCounts $scanStripped.findings)
                native_findings = $stripNative
                native_capability = (Get-NativeCapability $scanStripped)
                protected_scan_findings_total = $scanProtStripped.summary.total
                protected_native_findings_count = @(Get-NativeFindings $scanProtStripped).Count
                protect_exit_code = $protectStrippedCode
                verify_exit_code = $verifyStrippedCode
                verify_ok = [bool]$verifyStripped.ok
                scan_protected_exit_code = $scanProtectedStrippedCode
            }
            synthetic = [ordered]@{
                path = 'fixtures/native-audit-demo/release/synthetic'
                scan_exit_code = $scanSyntheticCode
                files_scanned = $scanSynthetic.files_scanned
                total_bytes = $scanSynthetic.total_bytes
                completeness_complete = [bool]$scanSynthetic.completeness.complete
                findings_total = $scanSynthetic.summary.total
                findings_summary = $scanSynthetic.summary
                findings_by_rule = (Get-RuleCounts $scanSynthetic.findings)
                native_findings = $synthNative
                native_capability = (Get-NativeCapability $scanSynthetic)
            }
        }
        compare = [ordered]@{
            exit_code = $compareCode
            left_files = $compare.left_files
            right_files = $compare.right_files
            left_bytes = $compare.left_bytes
            right_bytes = $compare.right_bytes
            bytes_delta = $compare.bytes_delta
            findings_resolved = $compare.findings_resolved
            findings_remaining = $compare.findings_remaining
        }
        baseline_outputs = $baselineOutputs
        dashboard = 'benchmarks/results/native-audit-demo-dashboard.html'
        notes = @(
            'MEASURED on the recorded toolchains and committed fixture binaries; sizes and hashes are from build-info.json.',
            'nrea protect stages binaries byte-identically and writes a manifest; it does not rewrite native code, so NREA-NATIVE-* findings remain in the protected baseline scan.',
            'Stripped PE/ELF binaries produce zero native findings; stripping removes metadata/symbols, not executable code or runtime strings.',
            'The synthetic PE is a parser fixture only and is not executed.',
            'The fixture binaries contain no personal paths; PDB/debuglink directory components are redacted in finding evidence.'
        )
    }
    Write-Utf8NoBom -Path (Join-Path $raw 'summary.json') -Text (($summary | ConvertTo-Json -Depth 16) + "`n")

    # Scrub absolute paths from raw JSON/text evidence before rendering the dashboard.
    foreach ($file in @(Get-ChildItem -Path $raw -File)) {
        if ($file.Extension -in @('.json', '.txt')) {
            $text = [System.IO.File]::ReadAllText($file.FullName)
            $scrubbed = Scrub-Text -Text $text
            if ($scrubbed -ne $text) {
                Write-Utf8NoBom -Path $file.FullName -Text $scrubbed
            }
            if ($file.Extension -eq '.json') {
                try { $null = Get-Content $file.FullName -Raw | ConvertFrom-Json }
                catch { throw "scrubbed JSON is invalid: $($file.Name)" }
            }
        }
    }

    Write-Host '== nrea report: HTML dashboard =='
    $null = Invoke-Nrea -NreaArgs @(
        'report',
        '--input', (Join-Path $raw 'scan-protected-baseline.json'),
        '--format', 'html',
        '--output', $dashboard,
        '--protect', (Join-Path $raw 'protect-baseline.json'),
        '--verify', (Join-Path $raw 'verify-baseline.json'),
        '--compare', (Join-Path $raw 'compare-baseline-stripped.json')
    ) -AllowedExitCodes @(0)

    $html = [System.IO.File]::ReadAllText($dashboard)
    $htmlScrubbed = Scrub-Text -Text $html
    if ($htmlScrubbed -ne $html) {
        Write-Utf8NoBom -Path $dashboard -Text $htmlScrubbed
    }

    Write-Host '== raw evidence path hygiene =='
    foreach ($file in @(Get-ChildItem -Path $raw -File)) {
        if ($file.Extension -in @('.json', '.txt')) {
            Assert-NoPersonalPaths -Path $file.FullName -Label ("raw/" + $file.Name)
        }
    }
    Assert-NoPersonalPaths -Path $dashboard -Label 'dashboard'

    Write-Host '== native audit e2e done =='
    Write-Host ("baseline: findings={0} native={1} protected_native={2} verify_ok={3}" -f $scanBaseline.summary.total, $baseNative.Count, @(Get-NativeFindings $scanProtBaseline).Count, $verifyBaseline.ok)
    Write-Host ("stripped: findings={0} native={1} protected_native={2} verify_ok={3}" -f $scanStripped.summary.total, $stripNative.Count, @(Get-NativeFindings $scanProtStripped).Count, $verifyStripped.ok)
    Write-Host ("synthetic: findings={0} native={1} rules={2}" -f $scanSynthetic.summary.total, $synthNative.Count, ($synthRules -join ','))
    Write-Host ("compare baseline vs stripped: bytes {0} -> {1} (delta {2}), findings {3} -> {4}" -f $compare.left_bytes, $compare.right_bytes, $compare.bytes_delta, $compare.left_findings.total, $compare.right_findings.total)
    Write-Host 'raw: benchmarks/raw/native-audit-demo; dashboard: benchmarks/results/native-audit-demo-dashboard.html'
}
finally {
    if (Test-Path $work) { Remove-Item -Recurse -Force $work }
}
