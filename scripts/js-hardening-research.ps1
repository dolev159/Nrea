# JavaScript executable-protection research: stronger javascript-obfuscator profiles.
# Runs nrea harden (adapter js-obfuscator) with NREA_JS_OBFUSCATOR_PROFILE=strong1..strong4,
# verifies functional equivalence (test.js 11 checks + CLI output), manifest integrity, and
# measures size/runtime/memory with nrea benchmark (10 runs). Research experiment only: no
# paid LLM calls, no commits. Writes raw evidence under benchmarks/raw/js-hardening-research/.
# Usage (from repo root): powershell -ExecutionPolicy Bypass -File scripts/js-hardening-research.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Invoke-Nrea {
    param([string[]]$NreaArgs, [switch]$AllowGate)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $nrea @NreaArgs 2>&1 | ForEach-Object { Write-Host "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($code -ne 0 -and -not ($AllowGate -and $code -eq 1)) { throw "nrea $($NreaArgs -join ' ') failed with exit code $code" }
    return $code
}

if (-not (Test-Path "target\release\nrea.exe")) {
    Write-Host "== build nrea (release) =="
    & cargo build --release -p nrea-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
}
$nrea = (Resolve-Path "target\release\nrea.exe").Path
if (-not (Test-Path "tools\js-hardening\node_modules\javascript-obfuscator\package.json")) {
    throw "Run npm install in tools/js-hardening first"
}

$raw = Join-Path $root "benchmarks\raw\js-hardening-research"
if (Test-Path $raw) { Remove-Item -Recurse -Force $raw }
New-Item -ItemType Directory -Force $raw | Out-Null

$jsSrc = Join-Path $root "fixtures\js-protect-demo\release"
$jsTest = Join-Path $root "fixtures\js-protect-demo\test.js"
$work = Join-Path $env:TEMP ("nrea-js-research-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force $work | Out-Null

$results = New-Object System.Collections.ArrayList

try {
    # Baseline: readable fixture release folder.
    & node $jsTest (Join-Path $jsSrc "app.js") > (Join-Path $raw "functional-baseline.txt")
    if ($LASTEXITCODE -ne 0) { throw "baseline JS self-test failed" }
    & node (Join-Path $jsSrc "app.js") > (Join-Path $raw "cli-baseline.txt")
    if ($LASTEXITCODE -ne 0) { throw "baseline CLI run failed" }
    $baselineCli = (Get-Content -Raw (Join-Path $raw "cli-baseline.txt")).Trim()
    $null = Invoke-Nrea -NreaArgs @("benchmark", $jsSrc, "--command", "node `"$jsTest`" `"$jsSrc\app.js`"", "--runs", "10", "--json", (Join-Path $raw "benchmark-baseline.json"))
    $benchBase = Get-Content -Raw (Join-Path $raw "benchmark-baseline.json") | ConvertFrom-Json
    $appHash = (Get-FileHash (Join-Path $jsSrc "app.js") -Algorithm SHA256).Hash.ToLowerInvariant()
    $null = $results.Add([ordered]@{
        variant = "baseline"
        profile = $null
        adapter = $null
        app_js_bytes = (Get-Item (Join-Path $jsSrc "app.js")).Length
        app_js_sha256 = $appHash
        artifact_files = $benchBase.artifact_files
        artifact_bytes = $benchBase.artifact_bytes
        self_test_passed = $true
        cli_output_matches_baseline = $true
        verify_ok = $null
    })

    $variants = @(
        @{ Name = "default"; Profile = $null },
        @{ Name = "strong1"; Profile = "strong1" },
        @{ Name = "strong2"; Profile = "strong2" },
        @{ Name = "strong3"; Profile = "strong3" },
        @{ Name = "strong4"; Profile = "strong4" }
    )
    foreach ($variant in $variants) {
        $name = $variant.Name
        $out = Join-Path $work ("js-" + $name)
        try {
            if ($variant.Profile) { $env:NREA_JS_OBFUSCATOR_PROFILE = $variant.Profile }
            else { Remove-Item Env:NREA_JS_OBFUSCATOR_PROFILE -ErrorAction SilentlyContinue }
            $null = Invoke-Nrea -NreaArgs @("harden", $jsSrc, "--output", $out, "--adapter", "js-obfuscator", "--target", "app.js", "--tool-dir", "tools\js-hardening", "--json", (Join-Path $raw "harden-$name.json"))
        } finally {
            Remove-Item Env:NREA_JS_OBFUSCATOR_PROFILE -ErrorAction SilentlyContinue
        }
        & node $jsTest (Join-Path $out "app.js") > (Join-Path $raw "functional-$name.txt")
        if ($LASTEXITCODE -ne 0) { throw "$name JS self-test failed" }
        & node (Join-Path $out "app.js") > (Join-Path $raw "cli-$name.txt")
        if ($LASTEXITCODE -ne 0) { throw "$name CLI run failed" }
        $cli = (Get-Content -Raw (Join-Path $raw "cli-$name.txt")).Trim()
        $cliMatch = ($cli -eq $baselineCli)
        if (-not $cliMatch) { throw "$name CLI output differs from baseline" }
        $null = Invoke-Nrea -NreaArgs @("verify", $out, "--json", (Join-Path $raw "verify-$name.json"))
        $verify = Get-Content -Raw (Join-Path $raw "verify-$name.json") | ConvertFrom-Json
        if (-not $verify.ok) { throw "$name verify failed" }
        $null = Invoke-Nrea -NreaArgs @("benchmark", $out, "--command", "node `"$jsTest`" `"$out\app.js`"", "--runs", "10", "--json", (Join-Path $raw "benchmark-$name.json"))
        $benchObj = Get-Content -Raw (Join-Path $raw "benchmark-$name.json") | ConvertFrom-Json
        $appHash = (Get-FileHash (Join-Path $out "app.js") -Algorithm SHA256).Hash.ToLowerInvariant()
        $null = $results.Add([ordered]@{
            variant = $name
            profile = $variant.Profile
            adapter = "js-obfuscator"
            app_js_bytes = (Get-Item (Join-Path $out "app.js")).Length
            app_js_sha256 = $appHash
            artifact_files = $benchObj.artifact_files
            artifact_bytes = $benchObj.artifact_bytes
            self_test_passed = $true
            cli_output_matches_baseline = $cliMatch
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

    $obfVersion = (Get-Content -Raw "tools\js-hardening\node_modules\javascript-obfuscator\package.json" | ConvertFrom-Json).version
    $summary = [ordered]@{
        schema_version = "1.0"
        generated_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        fixture = "fixtures/js-protect-demo/release"
        node_version = (& node --version)
        javascript_obfuscator_version = $obfVersion
        measurement = "MEASURED (nrea benchmark 10 runs; wall clock and peak working set vary by machine load)"
        notes = @(
            "Research experiment: variants produced via nrea harden --adapter js-obfuscator with env NREA_JS_OBFUSCATOR_PROFILE; default profile output is unchanged.",
            "Defensive boundaries kept disabled in every profile: debugProtection, selfDefending, deadCodeInjection, disableConsoleOutput.",
            "Obfuscation is not an absolute boundary; this measures only functional compatibility, size, runtime and memory on one small synthetic fixture."
        )
        variants = @($results)
        benchmarks = $benchmarks
    }
    $summary | ConvertTo-Json -Depth 8 | Set-Content -Path (Join-Path $raw "sizes.json") -Encoding utf8
    Write-Host "== js hardening research done =="
} finally {
    Remove-Item Env:NREA_JS_OBFUSCATOR_PROFILE -ErrorAction SilentlyContinue
    if (Test-Path $work) { Remove-Item -Recurse -Force $work }
}
