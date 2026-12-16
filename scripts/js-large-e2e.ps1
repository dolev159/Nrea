# End-to-end measurement of NREA executable protection on the larger synthetic
# JavaScript fixture (fixtures/js-protect-demo-large).
# Builds baseline + Terser + default obfuscator + strong2 obfuscator variants in
# temp directories, runs the 23-check functional self-test on each, verifies
# manifests, measures size/runtime/memory with nrea benchmark (10 runs), writes
# raw evidence under benchmarks/raw/js-protect-demo-large/ and a dashboard under
# benchmarks/results/js-protect-demo-large-dashboard.html. No paid LLM calls.
# Usage (from repo root):
#   powershell -ExecutionPolicy Bypass -File scripts/js-large-e2e.ps1
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$raw = Join-Path $root 'benchmarks\raw\js-protect-demo-large'
$resultsDir = Join-Path $root 'benchmarks\results'
$dashboard = Join-Path $resultsDir 'js-protect-demo-large-dashboard.html'
$jsSrc = Join-Path $root 'fixtures\js-protect-demo-large\release'
$jsTest = Join-Path $root 'fixtures\js-protect-demo-large\test.js'
$work = $null

function Invoke-Capture {
    param([string]$Exe, [string[]]$CmdArgs)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $lines = & $Exe @CmdArgs 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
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
    foreach ($v in $variants) {
        $escaped = $v -replace '\\', '\\'
        $fwd = $v -replace '\\', '/'
        $Text = $Text.Replace($escaped, '<path>')
        $Text = $Text.Replace($v, '<path>')
        $Text = $Text.Replace($fwd, '<path>')
    }
    # Generic drive-letter personal paths (including JSON-escaped backslashes).
    $Text = [regex]::Replace($Text, '[A-Za-z]:\\+Users\\+[^\\/"\s]+', '<user>', 'IgnoreCase')
    $Text = [regex]::Replace($Text, '[A-Za-z]:/+Users/+[^\\/"\s]+', '<user>', 'IgnoreCase')
    return $Text
}

function Invoke-SelfTest {
    param([string]$Variant, [string]$AppPath)
    $st = Invoke-Capture -Exe 'node' -CmdArgs @($jsTest, $AppPath)
    $functionalFile = "functional-$Variant.txt"
    $text = $st.Output
    if ($text.Length -gt 0 -and -not $text.EndsWith("`n")) { $text += "`n" }
    Write-Utf8NoBom -Path (Join-Path $raw $functionalFile) -Text $text
    if ($st.ExitCode -ne 0) { throw "$Variant JS self-test failed with exit code $($st.ExitCode)" }
    if ($st.Output -notmatch 'SELF-TEST PASS checks=(\d+)') {
        throw "$Variant JS self-test did not print SELF-TEST PASS checks=N"
    }
    return [ordered]@{
        exit_code = $st.ExitCode
        checks = [int]$Matches[1]
        output = $st.Output
        evidence = $functionalFile
    }
}

# Ensure release nrea binary exists.
$nrea = Join-Path $root 'target\release\nrea.exe'
if (-not (Test-Path $nrea)) {
    Write-Host '== building nrea (release) =='
    & cargo build --release -p nrea-cli
    if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
}
if (-not (Test-Path 'tools\js-hardening\node_modules\javascript-obfuscator\package.json')) {
    throw 'Run npm install in tools/js-hardening first (javascript-obfuscator missing)'
}
if (-not (Test-Path 'tools\js-hardening\node_modules\terser\package.json')) {
    throw 'Run npm install in tools/js-hardening first (terser missing)'
}

if (Test-Path $raw) { Remove-Item -Recurse -Force $raw }
New-Item -ItemType Directory -Force -Path $raw, $resultsDir | Out-Null

$work = Join-Path $env:TEMP ('nrea-js-large-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $work | Out-Null

$results = New-Object System.Collections.ArrayList

try {
    # -------- baseline --------
    Write-Host '== baseline functional test =='
    $baselineFunctional = Invoke-SelfTest -Variant 'baseline' -AppPath (Join-Path $jsSrc 'app.js')
    $null = Invoke-Nrea -NreaExe $nrea -NreaArgs @('scan', $jsSrc, '--json', (Join-Path $raw 'scan-baseline.json')) -AllowGate
    $baseCmd = "node `"$jsTest`" `"$jsSrc\app.js`""
    $null = Invoke-Nrea -NreaExe $nrea -NreaArgs @('benchmark', $jsSrc, '--command', $baseCmd, '--runs', '10', '--json', (Join-Path $raw 'benchmark-baseline.json'))
    $benchBase = Get-Content -Raw (Join-Path $raw 'benchmark-baseline.json') | ConvertFrom-Json
    if ($benchBase.functional.failed -ne 0 -or $benchBase.functional.passed -ne 10) {
        throw "baseline benchmark functional runs failed: passed=$($benchBase.functional.passed) failed=$($benchBase.functional.failed)"
    }
    $baselineHash = (Get-FileHash (Join-Path $jsSrc 'app.js') -Algorithm SHA256).Hash.ToLowerInvariant()
    $null = $results.Add([ordered]@{
        variant = 'baseline'
        profile = $null
        adapter = $null
        app_js_bytes = (Get-Item (Join-Path $jsSrc 'app.js')).Length
        app_js_sha256 = $baselineHash
        artifact_files = $benchBase.artifact_files
        artifact_bytes = $benchBase.artifact_bytes
        self_test_passed = $true
        self_test_checks = $baselineFunctional.checks
        verify_ok = $null
    })

    # -------- hardened variants --------
    $variants = @(
        @{ Name = 'terser'; Adapter = 'js-terser'; Profile = $null },
        @{ Name = 'obfuscated'; Adapter = 'js-obfuscator'; Profile = $null },
        @{ Name = 'strong2'; Adapter = 'js-obfuscator'; Profile = 'strong2' }
    )
    foreach ($variant in $variants) {
        $name = $variant.Name
        Write-Host "== hardening $name ($($variant.Adapter)) =="
        $out = Join-Path $work ("js-large-" + $name)
        try {
            if ($variant.Profile) { $env:NREA_JS_OBFUSCATOR_PROFILE = $variant.Profile }
            else { Remove-Item Env:NREA_JS_OBFUSCATOR_PROFILE -ErrorAction SilentlyContinue }
            $null = Invoke-Nrea -NreaExe $nrea -NreaArgs @(
                'harden', $jsSrc, '--output', $out, '--adapter', $variant.Adapter,
                '--target', 'app.js', '--tool-dir', 'tools\js-hardening',
                '--json', (Join-Path $raw "harden-$name.json")
            )
        } finally {
            Remove-Item Env:NREA_JS_OBFUSCATOR_PROFILE -ErrorAction SilentlyContinue
        }

        $appPath = Join-Path $out 'app.js'
        if (-not (Test-Path $appPath)) { throw "$name hardened app.js missing" }

        Write-Host "== functional test $name =="
        $functional = Invoke-SelfTest -Variant $name -AppPath $appPath

        Write-Host "== verify manifest $name =="
        $null = Invoke-Nrea -NreaExe $nrea -NreaArgs @('verify', $out, '--json', (Join-Path $raw "verify-$name.json"))
        $verify = Get-Content -Raw (Join-Path $raw "verify-$name.json") | ConvertFrom-Json
        if (-not $verify.ok) { throw "$name verify failed" }

        $null = Invoke-Nrea -NreaExe $nrea -NreaArgs @('scan', $out, '--json', (Join-Path $raw "scan-$name.json")) -AllowGate
        $null = Invoke-Nrea -NreaExe $nrea -NreaArgs @('compare', $jsSrc, $out, '--json', (Join-Path $raw "compare-$name.json"))

        Write-Host "== benchmark $name (10 runs) =="
        $cmd = "node `"$jsTest`" `"$appPath`""
        $null = Invoke-Nrea -NreaExe $nrea -NreaArgs @('benchmark', $out, '--command', $cmd, '--runs', '10', '--json', (Join-Path $raw "benchmark-$name.json"))
        $bench = Get-Content -Raw (Join-Path $raw "benchmark-$name.json") | ConvertFrom-Json
        if ($bench.functional.failed -ne 0 -or $bench.functional.passed -ne 10) {
            throw "$name benchmark functional runs failed: passed=$($bench.functional.passed) failed=$($bench.functional.failed)"
        }
        $appHash = (Get-FileHash $appPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $null = $results.Add([ordered]@{
            variant = $name
            profile = $variant.Profile
            adapter = $variant.Adapter
            app_js_bytes = (Get-Item $appPath).Length
            app_js_sha256 = $appHash
            artifact_files = $bench.artifact_files
            artifact_bytes = $bench.artifact_bytes
            self_test_passed = $true
            self_test_checks = $functional.checks
            verify_ok = [bool]$verify.ok
        })
    }

    $benchmarks = [ordered]@{}
    foreach ($r in $results) {
        $bench = Get-Content -Raw (Join-Path $raw ("benchmark-" + $r.variant + ".json")) | ConvertFrom-Json
        $benchmarks[$r.variant] = [ordered]@{
            runs = $bench.functional.runs
            passed = $bench.functional.passed
            failed = $bench.functional.failed
            raw_run_ms = @($bench.functional.raw_run_ms)
            min_ms = $bench.functional.min_ms
            median_ms = $bench.functional.median_ms
            max_ms = $bench.functional.max_ms
            startup_ms = $bench.startup_ms
            memory_peak_kb = $bench.memory_peak_kb
            measurement = $bench.functional.measurement
        }
    }

    $obfVersion = (Get-Content -Raw 'tools\js-hardening\node_modules\javascript-obfuscator\package.json' | ConvertFrom-Json).version
    $terserVersion = (Get-Content -Raw 'tools\js-hardening\node_modules\terser\package.json' | ConvertFrom-Json).version
    $nreaVersion = (& $nrea --version).Trim()
    $nodeVersion = (& node --version).Trim()
    $summary = [ordered]@{
        schema_version = '1.0'
        generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        fixture = 'fixtures/js-protect-demo-large/release'
        task_suite = 'benchmarks/tasks/js-protect-demo-large.json'
        dashboard = 'benchmarks/results/js-protect-demo-large-dashboard.html'
        nrea_version = $nreaVersion
        node_version = $nodeVersion
        terser_version = $terserVersion
        javascript_obfuscator_version = $obfVersion
        measurement = 'MEASURED (nrea benchmark 10 runs; wall clock and peak working set vary by machine load)'
        notes = @(
            'Variants produced via nrea harden --adapter js-terser or js-obfuscator; strong2 sets NREA_JS_OBFUSCATOR_PROFILE=strong2.',
            'Default js-obfuscator profile output is unchanged. Defensive boundaries kept disabled in every profile: debugProtection, selfDefending, deadCodeInjection, disableConsoleOutput.',
            'All hardened variants must pass the 23-check functional self-test and nrea verify before their benchmark numbers are used.',
            'Obfuscation is not an absolute boundary; this measures functional compatibility, size, runtime and memory on one synthetic fixture. No LLM reconstruction calls were made by this script.'
        )
        variants = @($results)
        benchmarks = $benchmarks
    }
    $sizesPath = Join-Path $raw 'sizes.json'
    Write-Utf8NoBom -Path $sizesPath -Text (($summary | ConvertTo-Json -Depth 10) + "`n")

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

    # Dashboard via nrea report (strong2 as the primary hardened variant).
    Write-Host '== rendering dashboard =='
    $primary = 'strong2'
    $reportArgs = @(
        'report',
        '--input', (Join-Path $raw 'scan-baseline.json'),
        '--format', 'html',
        '--output', $dashboard,
        '--compare', (Join-Path $raw "compare-$primary.json"),
        '--verify', (Join-Path $raw "verify-$primary.json"),
        '--benchmark', (Join-Path $raw "benchmark-$primary.json")
    )
    $null = Invoke-Nrea -NreaExe $nrea -NreaArgs $reportArgs

    # Scrub dashboard too, in case the renderer embedded any absolute path.
    $html = [System.IO.File]::ReadAllText($dashboard)
    $htmlScrubbed = Scrub-Text -Text $html
    if ($htmlScrubbed -ne $html) {
        Write-Utf8NoBom -Path $dashboard -Text $htmlScrubbed
    }

    # Verify no personal or absolute local paths remain in raw evidence or dashboard.
    $checkFiles = @(Get-ChildItem -Path $raw -File) + @(Get-Item $dashboard)
    $needles = @($root, $env:USERPROFILE, $env:TEMP, $work) | Where-Object { $_ }
    foreach ($file in $checkFiles) {
        $text = [System.IO.File]::ReadAllText($file.FullName)
        foreach ($needle in $needles) {
            if ($text.Contains($needle)) { throw "unscrubbed path remains in $($file.Name)" }
        }
        if ($file.Extension -in @('.json', '.txt', '.html')) {
            if ([regex]::IsMatch($text, '[A-Za-z]:[\\/]+Users[\\/]+', 'IgnoreCase')) {
                throw "personal user path pattern remains in $($file.Name)"
            }
        }
    }

    Write-Host '== js large e2e done =='
} finally {
    Remove-Item Env:NREA_JS_OBFUSCATOR_PROFILE -ErrorAction SilentlyContinue
    if ($work -and (Test-Path $work)) { Remove-Item -Recurse -Force $work }
}
