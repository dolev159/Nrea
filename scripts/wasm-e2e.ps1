# End-to-end measurement of the first-party WASM-protected fixture
# (fixtures/js-protect-demo-wasm) against its plain JavaScript equivalent.
#
# Steps:
#   1. Build app.wasm deterministically with AssemblyScript (tools/wasm-hardening)
#      and re-check the build hash; emit app.wat with wabt wasm2wat.
#   2. Refresh the text-only LLM artifact dirs under benchmarks/raw/js-protect-demo-wasm/:
#        llm-artifact-wasm/     app.wat + loader.js + package.json + README.md
#        llm-artifact-baseline/ app.js + loader.js + package.json
#   3. Run the 19-check functional self-test on baseline and WASM release.
#   4. Run nrea scan on both; nrea protect + nrea verify on a staged WASM copy.
#   5. Run nrea benchmark (10 runs) on both variants.
#   6. Write sizes.json, scrub personal/absolute paths, render the dashboard
#      benchmarks/results/js-protect-demo-wasm-dashboard.html via nrea report.
#
# No paid LLM calls are made by this script.
# Usage (from repo root, after `npm ci` in tools/wasm-hardening):
#   powershell -ExecutionPolicy Bypass -File scripts/wasm-e2e.ps1
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$raw = Join-Path $root 'benchmarks\raw\js-protect-demo-wasm'
$resultsDir = Join-Path $root 'benchmarks\results'
$dashboard = Join-Path $resultsDir 'js-protect-demo-wasm-dashboard.html'
$fixture = Join-Path $root 'fixtures\js-protect-demo-wasm'
$wasmRelease = Join-Path $fixture 'release'
$baselineRelease = Join-Path $fixture 'baseline'
$jsTest = Join-Path $fixture 'test.js'
$toolsDir = Join-Path $root 'tools\wasm-hardening'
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
    param([string]$Variant, [string]$ReleaseDir)
    $st = Invoke-Capture -Exe 'node' -CmdArgs @($jsTest, $ReleaseDir)
    $functionalFile = "functional-$Variant.txt"
    $text = $st.Output
    if ($text.Length -gt 0 -and -not $text.EndsWith("`n")) { $text += "`n" }
    Write-Utf8NoBom -Path (Join-Path $raw $functionalFile) -Text $text
    if ($st.ExitCode -ne 0) { throw "$Variant self-test failed with exit code $($st.ExitCode): $($st.Output)" }
    if ($st.Output -notmatch 'SELF-TEST PASS checks=(\d+)') {
        throw "$Variant self-test did not print SELF-TEST PASS checks=N"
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
if (-not (Test-Path (Join-Path $toolsDir 'node_modules\assemblyscript\package.json'))) {
    throw 'Run npm ci in tools/wasm-hardening first (assemblyscript missing)'
}
if (-not (Test-Path (Join-Path $toolsDir 'node_modules\wabt\package.json'))) {
    throw 'Run npm ci in tools/wasm-hardening first (wabt missing)'
}

if (Test-Path $raw) { Remove-Item -Recurse -Force $raw }
New-Item -ItemType Directory -Force -Path $raw, $resultsDir | Out-Null
$llmWasm = Join-Path $raw 'llm-artifact-wasm'
$llmBaseline = Join-Path $raw 'llm-artifact-baseline'
New-Item -ItemType Directory -Force -Path $llmWasm, $llmBaseline | Out-Null

$work = Join-Path $env:TEMP ('nrea-wasm-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $work | Out-Null

try {
    # -------- build WASM deterministically + emit WAT --------
    Write-Host '== build app.wasm (AssemblyScript) + app.wat (wasm2wat) =='
    $watOut = Join-Path $llmWasm 'app.wat'
    $build = Invoke-Capture -Exe 'node' -CmdArgs @((Join-Path $toolsDir 'build.mjs'), '--wat-out', $watOut)
    if ($build.ExitCode -ne 0) { throw "WASM build failed: $($build.Output)" }
    Write-Host $build.Output
    $buildInfo = $build.Output | ConvertFrom-Json
    $check = Invoke-Capture -Exe 'node' -CmdArgs @((Join-Path $toolsDir 'build.mjs'), '--check')
    if ($check.ExitCode -ne 0) { throw "WASM determinism check failed: $($check.Output)" }
    Write-Utf8NoBom -Path (Join-Path $raw 'build.json') -Text (($buildInfo | ConvertTo-Json -Depth 6) + "`n")

    # -------- refresh LLM artifact dirs (text-only, no expected answers) --------
    Copy-Item (Join-Path $wasmRelease 'loader.js') (Join-Path $llmWasm 'loader.js') -Force
    Copy-Item (Join-Path $wasmRelease 'package.json') (Join-Path $llmWasm 'package.json') -Force
    Copy-Item (Join-Path $toolsDir 'llm-artifact-readme.md') (Join-Path $llmWasm 'README.md') -Force
    Copy-Item (Join-Path $baselineRelease 'app.js') (Join-Path $llmBaseline 'app.js') -Force
    Copy-Item (Join-Path $baselineRelease 'loader.js') (Join-Path $llmBaseline 'loader.js') -Force
    Copy-Item (Join-Path $baselineRelease 'package.json') (Join-Path $llmBaseline 'package.json') -Force

    $results = New-Object System.Collections.ArrayList

    # -------- baseline JS equivalent --------
    Write-Host '== baseline functional test =='
    $baseFunctional = Invoke-SelfTest -Variant 'baseline' -ReleaseDir $baselineRelease
    $null = Invoke-Nrea -NreaExe $nrea -NreaArgs @('scan', $baselineRelease, '--json', (Join-Path $raw 'scan-baseline.json')) -AllowGate
    $baseCmd = "node `"$jsTest`" `"$baselineRelease`""
    $null = Invoke-Nrea -NreaExe $nrea -NreaArgs @('benchmark', $baselineRelease, '--command', $baseCmd, '--runs', '10', '--json', (Join-Path $raw 'benchmark-baseline.json'))
    $benchBase = Get-Content -Raw (Join-Path $raw 'benchmark-baseline.json') | ConvertFrom-Json
    if ($benchBase.functional.failed -ne 0 -or $benchBase.functional.passed -ne 10) {
        throw "baseline benchmark functional runs failed: passed=$($benchBase.functional.passed) failed=$($benchBase.functional.failed)"
    }
    $baseAppBytes = (Get-Item (Join-Path $baselineRelease 'app.js')).Length
    $baseLoaderBytes = (Get-Item (Join-Path $baselineRelease 'loader.js')).Length
    $baseHash = (Get-FileHash (Join-Path $baselineRelease 'app.js') -Algorithm SHA256).Hash.ToLowerInvariant()
    $null = $results.Add([ordered]@{
        variant = 'baseline-js'
        artifact_dir = 'fixtures/js-protect-demo-wasm/baseline'
        artifact_files = $benchBase.artifact_files
        artifact_bytes = $benchBase.artifact_bytes
        logic_bytes = $baseAppBytes
        logic_sha256 = $baseHash
        loader_bytes = $baseLoaderBytes
        self_test_passed = $true
        self_test_checks = $baseFunctional.checks
        scan_exit_code = 1
        verify_ok = $null
    })

    # -------- WASM release --------
    Write-Host '== wasm functional test =='
    $wasmFunctional = Invoke-SelfTest -Variant 'wasm' -ReleaseDir $wasmRelease
    $null = Invoke-Nrea -NreaExe $nrea -NreaArgs @('scan', $wasmRelease, '--json', (Join-Path $raw 'scan-wasm.json')) -AllowGate

    Write-Host '== protect + verify staged wasm release =='
    $staged = Join-Path $work 'wasm-protected'
    $null = Invoke-Nrea -NreaExe $nrea -NreaArgs @('protect', $wasmRelease, '--output', $staged, '--json', (Join-Path $raw 'protect-wasm.json'))
    $null = Invoke-Nrea -NreaExe $nrea -NreaArgs @('verify', $staged, '--json', (Join-Path $raw 'verify-wasm.json'))
    $verify = Get-Content -Raw (Join-Path $raw 'verify-wasm.json') | ConvertFrom-Json
    if (-not $verify.ok) { throw 'wasm verify failed' }
    # Confirm the protected staged copy still passes the functional self-test.
    $stagedFunctional = Invoke-Capture -Exe 'node' -CmdArgs @($jsTest, $staged)
    if ($stagedFunctional.ExitCode -ne 0 -or $stagedFunctional.Output -notmatch 'SELF-TEST PASS checks=(\d+)') {
        throw "protected staged wasm self-test failed: $($stagedFunctional.Output)"
    }
    $stagedChecks = [int]$Matches[1]

    Write-Host '== benchmark wasm (10 runs) =='
    $wasmCmd = "node `"$jsTest`" `"$wasmRelease`""
    $null = Invoke-Nrea -NreaExe $nrea -NreaArgs @('benchmark', $wasmRelease, '--command', $wasmCmd, '--runs', '10', '--json', (Join-Path $raw 'benchmark-wasm.json'))
    $benchWasm = Get-Content -Raw (Join-Path $raw 'benchmark-wasm.json') | ConvertFrom-Json
    if ($benchWasm.functional.failed -ne 0 -or $benchWasm.functional.passed -ne 10) {
        throw "wasm benchmark functional runs failed: passed=$($benchWasm.functional.passed) failed=$($benchWasm.functional.failed)"
    }
    $wasmHash = (Get-FileHash (Join-Path $wasmRelease 'app.wasm') -Algorithm SHA256).Hash.ToLowerInvariant()
    $wasmLoaderBytes = (Get-Item (Join-Path $wasmRelease 'loader.js')).Length
    $watBytes = (Get-Item $watOut).Length
    $null = $results.Add([ordered]@{
        variant = 'wasm-release'
        artifact_dir = 'fixtures/js-protect-demo-wasm/release'
        artifact_files = $benchWasm.artifact_files
        artifact_bytes = $benchWasm.artifact_bytes
        logic_bytes = $buildInfo.wasm_bytes
        logic_sha256 = $wasmHash
        loader_bytes = $wasmLoaderBytes
        wat_bytes = $watBytes
        self_test_passed = $true
        self_test_checks = $wasmFunctional.checks
        staged_protected_checks = $stagedChecks
        scan_exit_code = 1
        verify_ok = [bool]$verify.ok
    })

    # -------- verify task expected values against both implementations --------
    Write-Host '== verify task expected values (wasm + baseline) =='
    $verifyTasks = Invoke-Capture -Exe 'node' -CmdArgs @((Join-Path $toolsDir 'verify-tasks.mjs'), '--out', (Join-Path $raw 'tasks-verification.json'))
    if ($verifyTasks.ExitCode -ne 0) { throw "task verification failed: $($verifyTasks.Output)" }
    Write-Host $verifyTasks.Output

    # -------- summary --------
    $benchmarks = [ordered]@{}
    foreach ($pair in @(@{ Name = 'baseline-js'; File = 'benchmark-baseline.json' }, @{ Name = 'wasm-release'; File = 'benchmark-wasm.json' })) {
        $bench = Get-Content -Raw (Join-Path $raw $pair.File) | ConvertFrom-Json
        $benchmarks[$pair.Name] = [ordered]@{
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

    $asVersion = (Get-Content -Raw (Join-Path $toolsDir 'node_modules\assemblyscript\package.json') | ConvertFrom-Json).version
    $wabtVersion = (Get-Content -Raw (Join-Path $toolsDir 'node_modules\wabt\package.json') | ConvertFrom-Json).version
    $nreaVersion = (& $nrea --version).Trim()
    $nodeVersion = (& node --version).Trim()
    $summary = [ordered]@{
        schema_version = '1.0'
        generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        fixture = 'fixtures/js-protect-demo-wasm'
        wasm_release = 'fixtures/js-protect-demo-wasm/release'
        js_baseline = 'fixtures/js-protect-demo-wasm/baseline'
        task_suite = 'benchmarks/tasks/js-protect-demo-wasm.json'
        dashboard = 'benchmarks/results/js-protect-demo-wasm-dashboard.html'
        llm_artifacts = [ordered]@{
            wasm = 'benchmarks/raw/js-protect-demo-wasm/llm-artifact-wasm'
            baseline = 'benchmarks/raw/js-protect-demo-wasm/llm-artifact-baseline'
        }
        nrea_version = $nreaVersion
        node_version = $nodeVersion
        assemblyscript_version = $asVersion
        wabt_version = $wabtVersion
        wasm_sha256 = $buildInfo.wasm_sha256
        wasm_bytes = $buildInfo.wasm_bytes
        wat_bytes = $buildInfo.wat_bytes
        measurement = 'MEASURED (nrea benchmark 10 runs; wall clock and peak working set vary by machine load)'
        notes = @(
            'Comparison basis: baseline-js is a plain JavaScript equivalent with the same numeric API (computeQuote(seats,tierIndex,annual,loyaltyMonths), isEntitled(tierIndex,featureIndex)) and the same logic as the WASM release, so only the implementation medium differs.',
            'wasm-release is app.wasm compiled from tools/wasm-hardening/assembly/index.ts by AssemblyScript with a thin loader.js; the rule logic is in the WASM binary, not in JS.',
            'app.wasm is a binary; nrea scan classifies it as binary/unknown rather than parsing WASM instructions, so scan results are not a proof of protection.',
            'All variants must pass the 19-check functional self-test; the WASM release is also staged through nrea protect and verified with nrea verify.',
            'WASM is not obfuscation: app.wat (wasm2wat disassembly) recovers the logic. No LLM reconstruction calls were made by this script.'
        )
        variants = @($results)
        benchmarks = $benchmarks
    }
    $sizesPath = Join-Path $raw 'sizes.json'
    Write-Utf8NoBom -Path $sizesPath -Text (($summary | ConvertTo-Json -Depth 10) + "`n")

    # Scrub personal/absolute paths from all raw evidence before rendering the dashboard.
    foreach ($file in @(Get-ChildItem -Path $raw -Recurse -File)) {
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

    # Dashboard via nrea report (WASM release as the primary variant).
    Write-Host '== rendering dashboard =='
    $reportArgs = @(
        'report',
        '--input', (Join-Path $raw 'scan-wasm.json'),
        '--format', 'html',
        '--output', $dashboard,
        '--protect', (Join-Path $raw 'protect-wasm.json'),
        '--verify', (Join-Path $raw 'verify-wasm.json'),
        '--benchmark', (Join-Path $raw 'benchmark-wasm.json')
    )
    $null = Invoke-Nrea -NreaExe $nrea -NreaArgs $reportArgs

    # Scrub dashboard too, in case the renderer embedded any absolute path.
    $html = [System.IO.File]::ReadAllText($dashboard)
    $htmlScrubbed = Scrub-Text -Text $html
    if ($htmlScrubbed -ne $html) {
        Write-Utf8NoBom -Path $dashboard -Text $htmlScrubbed
    }

    # Verify no personal or absolute local paths remain in raw evidence or dashboard.
    $checkFiles = @(Get-ChildItem -Path $raw -Recurse -File) + @(Get-Item $dashboard)
    $needles = @($root, $env:USERPROFILE, $env:TEMP, $work) | Where-Object { $_ }
    foreach ($file in $checkFiles) {
        if ($file.Extension -notin @('.json', '.txt', '.html', '.md', '.js', '.wat')) { continue }
        $text = [System.IO.File]::ReadAllText($file.FullName)
        foreach ($needle in $needles) {
            if ($text.Contains($needle)) { throw "unscrubbed path remains in $($file.FullName)" }
        }
        if ($file.Extension -in @('.json', '.txt', '.html')) {
            if ([regex]::IsMatch($text, '[A-Za-z]:[\\/]+Users[\\/]+', 'IgnoreCase')) {
                throw "personal user path pattern remains in $($file.Name)"
            }
            if ([regex]::IsMatch($text, '(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/]')) {
                throw "absolute drive path remains in $($file.Name)"
            }
        }
    }

    Write-Host '== wasm e2e done =='
} finally {
    if ($work -and (Test-Path $work)) { Remove-Item -Recurse -Force $work }
}
