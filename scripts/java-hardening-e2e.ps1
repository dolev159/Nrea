# End-to-end measurement of Java build hardening on fixtures/java-demo.
# Builds baseline (temp copy of the committed release) and hardened
# (`javac -g:none`) variants, runs functional self-tests, nrea
# scan/protect/verify/compare/benchmark (10 runs), compares JAR size and
# NREA-JAR-002 debug findings, writes raw evidence under
# benchmarks/raw/java-hardening/ and a dashboard under benchmarks/results/.
#
# No paid services or network calls are required. Both release trees and the
# hardened JAR are produced in a temp directory outside the repository.
# Usage (from repo root):
#   powershell -ExecutionPolicy Bypass -File scripts/java-hardening-e2e.ps1
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$raw = Join-Path $root 'benchmarks\raw\java-hardening'
$resultsDir = Join-Path $root 'benchmarks\results'
$dashboard = Join-Path $resultsDir 'java-hardening-dashboard.html'
$fixtureRelease = Join-Path $root 'fixtures\java-demo\release'
$buildHardened = Join-Path $root 'fixtures\java-demo\build-hardened.ps1'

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
    param([string]$NreaExe, [string[]]$NreaArgs, [switch]$AllowGate)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & $NreaExe @NreaArgs 2>&1 | ForEach-Object { Write-Host "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($code -ne 0 -and -not ($AllowGate -and $code -eq 1)) {
        throw "nrea $($NreaArgs -join ' ') failed with exit code $code"
    }
    return $code
}

function Measure-Directory {
    param([string]$Path)
    $files = @(Get-ChildItem -Path $Path -Recurse -File)
    $bytes = 0
    foreach ($f in $files) { $bytes += $f.Length }
    return @{ Files = $files.Count; Bytes = $bytes }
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
    # Generic drive-letter personal paths (including JSON-escaped backslashes).
    $Text = [regex]::Replace($Text, '[A-Za-z]:\\+Users\\+[^\\/"\s]+', '<user>', 'IgnoreCase')
    $Text = [regex]::Replace($Text, '[A-Za-z]:/+Users/+[^\\/"\s]+', '<user>', 'IgnoreCase')
    return $Text
}

function Get-RuleCounts {
    param($Findings)
    $counts = @{}
    foreach ($f in @($Findings)) {
        if ($null -eq $f) { continue }
        $rid = [string]$f.rule_id
        if ($counts.ContainsKey($rid)) { $counts[$rid] = [int]$counts[$rid] + 1 }
        else { $counts[$rid] = 1 }
    }
    return $counts
}

function Get-JarDebugFinding {
    param($Findings)
    $hit = @(@($Findings) | Where-Object { $null -ne $_ -and $_.rule_id -eq 'NREA-JAR-002' })
    if ($hit.Count -eq 0) {
        return @{ present = $false; count = 0; evidence_text = '' }
    }
    return @{
        present = $true
        count = $hit.Count
        evidence_text = [string]$hit[0].evidence
    }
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

# Ensure release nrea binary exists.
$nrea = Join-Path $root 'target\release\nrea.exe'
if (-not (Test-Path $nrea)) {
    Write-Host '== building nrea (release) =='
    & cargo build --release -p nrea-cli
    if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
}

foreach ($tool in @('javac', 'jar', 'java')) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "JDK tool not found on PATH: $tool"
    }
}
if (-not (Test-Path $buildHardened)) { throw 'fixtures/java-demo/build-hardened.ps1 missing' }
if (-not (Test-Path (Join-Path $fixtureRelease 'app.jar'))) { throw 'fixtures/java-demo/release/app.jar missing' }

if (Test-Path $raw) { Remove-Item -Recurse -Force $raw }
New-Item -ItemType Directory -Force -Path $raw, $resultsDir | Out-Null

$work = Join-Path $env:TEMP ('nrea-java-hardening-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $work | Out-Null

try {
    $baselineDir = Join-Path $work 'baseline'
    $hardenedDir = Join-Path $work 'hardened'
    New-Item -ItemType Directory -Force -Path $baselineDir | Out-Null
    Copy-Item -Path (Join-Path $fixtureRelease '*') -Destination $baselineDir -Recurse -Force

    Write-Host '== building hardened variant (javac -g:none) =='
    $buildReportPath = Join-Path $raw 'build-hardened.json'
    & powershell -NoProfile -ExecutionPolicy Bypass -File $buildHardened -OutputDir $hardenedDir -ReportPath $buildReportPath
    if ($LASTEXITCODE -ne 0) { throw 'build-hardened.ps1 failed' }
    if (-not (Test-Path $buildReportPath)) { throw 'hardened build report missing' }

    $variantDefs = @(
        @{
            Name = 'baseline'
            Dir = $baselineDir
            Description = 'Committed fixtures/java-demo/release/app.jar compiled with javac -g (debug attributes present)'
        },
        @{
            Name = 'hardened'
            Dir = $hardenedDir
            Description = 'Same sources recompiled with javac -g:none; same release layout and non-class archive exposures'
        }
    )

    $measurements = @()
    foreach ($vd in $variantDefs) {
        $name = $vd.Name
        $dir = $vd.Dir
        Write-Host "== measuring $name =="
        $jarPath = Join-Path $dir 'app.jar'
        $m = @{
            name = $name
            description = $vd.Description
            output_label = $name
            valid = $false
        }

        # Functional self-test (fresh run).
        $st = Invoke-Capture -Exe 'java' -CmdArgs @('-cp', $jarPath, 'demo.Main', '--self-test')
        $functionalFile = "functional-$name.txt"
        Write-Utf8NoBom -Path (Join-Path $raw $functionalFile) -Text ($st.Output + "`n")
        $selfTestPassed = ($st.ExitCode -eq 0) -and ($st.Output -match 'PASS 17/17 checks')
        $m.self_test = @{
            exit_code = $st.ExitCode
            output = $st.Output
            passed = $selfTestPassed
            evidence = $functionalFile
        }
        if (-not $selfTestPassed) {
            throw "self-test failed for $name (exit $($st.ExitCode)): $($st.Output)"
        }

        # JAR inventory / size.
        $jarTf = Invoke-Capture -Exe 'jar' -CmdArgs @('tf', $jarPath)
        if ($jarTf.ExitCode -ne 0) { throw "jar tf failed for $name" }
        $jarEntries = @($jarTf.Output -split "`r?`n" | Where-Object { $_ -ne '' })
        $classEntries = @($jarEntries | Where-Object { $_ -like '*.class' })
        $jarInventoryFile = "jar-contents-$name.txt"
        Write-Utf8NoBom -Path (Join-Path $raw $jarInventoryFile) -Text (($jarEntries -join "`n") + "`n")
        $jarItem = Get-Item $jarPath
        $dirMeasure = Measure-Directory -Path $dir
        $m.artifact = @{
            files = $dirMeasure.Files
            bytes = $dirMeasure.Bytes
            app_jar_bytes = $jarItem.Length
            app_jar_sha256 = (Get-FileHash -Path $jarPath -Algorithm SHA256).Hash.ToLower()
            jar_entries = $jarEntries.Count
            class_entries = $classEntries.Count
            class_names = $classEntries
            evidence = $jarInventoryFile
        }

        # Runtime + memory benchmark (10 runs).
        $benchOut = Join-Path $raw "benchmark-$name.json"
        $benchCmd = 'java -cp "' + $jarPath + '" demo.Main --self-test'
        $null = Invoke-Nrea -NreaExe $nrea -NreaArgs @('benchmark', $dir, '--command', $benchCmd, '--runs', '10', '--json', $benchOut)
        $bench = Get-Content $benchOut -Raw | ConvertFrom-Json
        $m.benchmark = @{
            runs = $bench.functional.runs
            passed = $bench.functional.passed
            failed = $bench.functional.failed
            min_ms = $bench.functional.min_ms
            median_ms = $bench.functional.median_ms
            max_ms = $bench.functional.max_ms
            raw_run_ms = @($bench.functional.raw_run_ms)
            memory_peak_kb = $bench.memory_peak_kb
            artifact_files_reported = $bench.artifact_files
            artifact_bytes_reported = $bench.artifact_bytes
            evidence = "benchmark-$name.json"
        }

        # Exposure scan on the raw release tree.
        $scanRawOut = Join-Path $raw "scan-$name.json"
        $scanRawCode = Invoke-Nrea -NreaExe $nrea -NreaArgs @('scan', $dir, '--json', $scanRawOut) -AllowGate
        $scanRaw = Get-Content $scanRawOut -Raw | ConvertFrom-Json
        $m.scan_raw = @{
            exit_code = $scanRawCode
            files_scanned = $scanRaw.files_scanned
            total_bytes = $scanRaw.total_bytes
            findings_total = $scanRaw.summary.total
            findings_by_rule = (Get-RuleCounts -Findings $scanRaw.findings)
            jar_debug_finding = (Get-JarDebugFinding -Findings $scanRaw.findings)
            evidence = "scan-$name.json"
        }

        # Stage protected copy (manifest) and verify it.
        $protDir = Join-Path $work "$name-protected"
        $privDir = Join-Path $work "$name-private"
        $protOut = Join-Path $raw "protect-$name.json"
        $protCode = Invoke-Nrea -NreaExe $nrea -NreaArgs @('protect', $dir, '--output', $protDir, '--private-dir', $privDir, '--json', $protOut) -AllowGate
        $prot = Get-Content $protOut -Raw | ConvertFrom-Json
        $verifyOut = Join-Path $raw "verify-$name.json"
        $verifyCode = Invoke-Nrea -NreaExe $nrea -NreaArgs @('verify', $protDir, '--json', $verifyOut)
        $verify = Get-Content $verifyOut -Raw | ConvertFrom-Json
        $m.protect = @{
            exit_code = $protCode
            files_copied = $prot.files_copied
            files_removed = $prot.files_removed
            files_archived = $prot.files_archived
            before_findings = $prot.before_findings
            after_findings = $prot.after_findings
            manifest_written = [bool]$prot.manifest_written
            evidence = "protect-$name.json"
        }
        $m.verify = @{
            exit_code = $verifyCode
            ok = [bool]$verify.ok
            manifest_present = [bool]$verify.manifest_present
            files_expected = $verify.files_expected
            files_verified = $verify.files_verified
            evidence = "verify-$name.json"
        }
        if (-not $m.verify.ok) { throw "verify failed for $name" }

        # Scan of the staged protected copy.
        $scanProtOut = Join-Path $raw "scan-protected-$name.json"
        $scanProtCode = Invoke-Nrea -NreaExe $nrea -NreaArgs @('scan', $protDir, '--json', $scanProtOut) -AllowGate
        $scanProt = Get-Content $scanProtOut -Raw | ConvertFrom-Json
        $m.scan_protected = @{
            exit_code = $scanProtCode
            findings_total = $scanProt.summary.total
            findings_by_rule = (Get-RuleCounts -Findings $scanProt.findings)
            jar_debug_finding = (Get-JarDebugFinding -Findings $scanProt.findings)
            evidence = "scan-protected-$name.json"
        }

        $m.valid = $true
        $measurements += $m
    }

    # Compare baseline release tree vs hardened release tree.
    Write-Host '== comparing baseline vs hardened =='
    $cmpOut = Join-Path $raw 'compare-hardened.json'
    $null = Invoke-Nrea -NreaExe $nrea -NreaArgs @('compare', $baselineDir, $hardenedDir, '--json', $cmpOut)
    $cmp = Get-Content $cmpOut -Raw | ConvertFrom-Json

    $base = @($measurements | Where-Object { $_.name -eq 'baseline' })[0]
    $hard = @($measurements | Where-Object { $_.name -eq 'hardened' })[0]
    if (-not $base.scan_raw.jar_debug_finding.present) {
        throw 'baseline scan did not report NREA-JAR-002; expected debug attributes in javac -g baseline'
    }
    if ($hard.scan_raw.jar_debug_finding.present) {
        throw 'hardened scan still reports NREA-JAR-002; javac -g:none did not clear debug attributes'
    }
    if ($hard.scan_protected.jar_debug_finding.present) {
        throw 'hardened protected scan still reports NREA-JAR-002'
    }

    $jarDelta = [int64]$hard.artifact.app_jar_bytes - [int64]$base.artifact.app_jar_bytes
    $jarDeltaPct = [math]::Round((([double]$jarDelta / [double]$base.artifact.app_jar_bytes) * 100.0), 2)
    $comparison = @{
        baseline_jar_bytes = $base.artifact.app_jar_bytes
        hardened_jar_bytes = $hard.artifact.app_jar_bytes
        jar_bytes_delta = $jarDelta
        jar_bytes_delta_percent = $jarDeltaPct
        baseline_class_entries = $base.artifact.class_entries
        hardened_class_entries = $hard.artifact.class_entries
        baseline_raw_findings_total = $base.scan_raw.findings_total
        hardened_raw_findings_total = $hard.scan_raw.findings_total
        baseline_protected_findings_total = $base.scan_protected.findings_total
        hardened_protected_findings_total = $hard.scan_protected.findings_total
        baseline_jar_debug_finding = $base.scan_raw.jar_debug_finding
        hardened_jar_debug_finding = $hard.scan_raw.jar_debug_finding
        debug_finding_cleared = ($base.scan_raw.jar_debug_finding.present -and -not $hard.scan_raw.jar_debug_finding.present)
        compare_changed_files = @($cmp.changed_files)
        compare_findings_resolved = $cmp.findings_resolved
        compare_findings_remaining = $cmp.findings_remaining
        compare_evidence = 'compare-hardened.json'
    }

    # Toolchain / environment metadata.
    $javaVer = Invoke-Capture -Exe 'java' -CmdArgs @('-version')
    $javacVer = Invoke-Capture -Exe 'javac' -CmdArgs @('-version')
    $jarVer = Invoke-Capture -Exe 'jar' -CmdArgs @('--version')
    $nreaVer = Invoke-Capture -Exe $nrea -CmdArgs @('--version')
    $osDesc = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
    $javaVerLine = @($javaVer.Output -split "`r?`n" | Where-Object { $_ -ne '' })[0]

    $summary = @{
        schema_version = '1.0'
        fixture = 'fixtures/java-demo'
        generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        toolchain = @{
            java_version = $javaVerLine.Trim()
            javac_version = $javacVer.Output.Trim()
            jar_version = $jarVer.Output.Trim()
            nrea_version = $nreaVer.Output.Trim()
            os = $osDesc
            javac_flags = @('-g:none', '-encoding', 'UTF-8')
        }
        variants = $measurements
        comparison = $comparison
        dashboard = 'benchmarks/results/java-hardening-dashboard.html'
        notes = @(
            'MEASURED on the recorded toolchain; wall-clock timings vary with machine load.',
            'Peak memory is sampled peak working set from nrea benchmark (5 ms sampling interval).',
            'Both release trees are temporary copies: baseline is the committed fixtures/java-demo/release; hardened recompiles the same sources with javac -g:none and replaces only the class entries in app.jar.',
            'Intentional non-class archive exposures (source/config/docs) are kept identical so the only JAR delta is debug attributes (NREA-JAR-002).',
            'NREA protect removes loose source/config/docs from the staged output but does not rewrite app.jar; archive findings remain in the after-scan.',
            '-g:none removes debug attributes only; compiled class files and logic remain inspectable. Consider ProGuard/R8 for renaming/shrinking.'
        )
    }
    $measurementsPath = Join-Path $raw 'measurements.json'
    Write-Utf8NoBom -Path $measurementsPath -Text (($summary | ConvertTo-Json -Depth 16) + "`n")

    # Scrub personal/absolute paths from all raw evidence before rendering the dashboard.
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
    foreach ($file in @(Get-ChildItem -Path $raw -File)) {
        if ($file.Extension -in @('.json', '.txt')) {
            Assert-NoPersonalPaths -Path $file.FullName -Label ("raw/" + $file.Name)
        }
    }

    # Dashboard via nrea report (features the hardened variant).
    $reportArgs = @(
        'report',
        '--input', (Join-Path $raw 'scan-protected-hardened.json'),
        '--format', 'html',
        '--output', $dashboard,
        '--protect', (Join-Path $raw 'protect-hardened.json'),
        '--verify', (Join-Path $raw 'verify-hardened.json'),
        '--benchmark', (Join-Path $raw 'benchmark-hardened.json'),
        '--compare', (Join-Path $raw 'compare-hardened.json')
    )
    $null = Invoke-Nrea -NreaExe $nrea -NreaArgs $reportArgs

    # Scrub dashboard too, in case the renderer embedded any absolute path.
    $html = [System.IO.File]::ReadAllText($dashboard)
    $htmlScrubbed = Scrub-Text -Text $html
    if ($htmlScrubbed -ne $html) {
        Write-Utf8NoBom -Path $dashboard -Text $htmlScrubbed
    }
    Assert-NoPersonalPaths -Path $dashboard -Label 'dashboard'

    Write-Host '== java hardening e2e done =='
    Write-Host ("jar bytes: baseline={0} hardened={1} delta={2} ({3}%)" -f $base.artifact.app_jar_bytes, $hard.artifact.app_jar_bytes, $jarDelta, $jarDeltaPct)
    Write-Host ("scan findings: baseline raw={0} protected={1}; hardened raw={2} protected={3}; NREA-JAR-002 baseline={4} hardened={5}" -f $base.scan_raw.findings_total, $base.scan_protected.findings_total, $hard.scan_raw.findings_total, $hard.scan_protected.findings_total, $base.scan_raw.jar_debug_finding.present, $hard.scan_raw.jar_debug_finding.present)
    Write-Host ("benchmark: baseline median={0} ms peak={1} kB; hardened median={2} ms peak={3} kB" -f $base.benchmark.median_ms, $base.benchmark.memory_peak_kb, $hard.benchmark.median_ms, $hard.benchmark.memory_peak_kb)
    Write-Host 'raw: benchmarks/raw/java-hardening; dashboard: benchmarks/results/java-hardening-dashboard.html'
}
finally {
    if (Test-Path $work) { Remove-Item -Recurse -Force $work }
}
