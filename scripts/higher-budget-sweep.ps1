# Higher-budget AI Shield research sweep for the Java functional-reconstruction
# benchmark (source vs javap). Re-runs the existing task suite and existing
# artifact directories at a higher --max-tokens budget to separate reasoning
# budget exhaustion from semantic reconstruction resistance.
#
# Paid provider calls are made ONLY with -ConfirmSpend. The API key is loaded at
# runtime from the OpenCode config provider.'nexus-fireworks'.options.apiKey
# into $env:FIREWORKS_API_KEY and cleared in finally; it is never printed or
# written to disk. Raw outputs are scrubbed/asserted free of the key and
# local/absolute paths. No commit/push is performed by this script.
#
# Usage (from repo root):
#   powershell -ExecutionPolicy Bypass -File scripts/higher-budget-sweep.ps1 -ConfirmSpend
# Optional:
#   -MaxTotalCostUsd 0.60          hard total cost guard (default 0.60)
#   -MaxTokens 32768,65536         token budgets to sweep (default 32768)
#   -Variants source,javap         artifact variants (default both)
#   -RunsPerVariant 3              independent runs per variant/budget (default 3)
#
# Existing raw outputs are reused (resume-friendly); their reported cost counts
# toward the cap. Raw evidence is written under benchmarks/raw/higher-budget-sweep/.
param(
    [switch]$ConfirmSpend,
    [double]$MaxTotalCostUsd = 0.60,
    [int[]]$MaxTokens = @(32768),
    [string[]]$Variants = @('source', 'javap'),
    [int]$RunsPerVariant = 3
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not $ConfirmSpend) {
    throw 'Refusing to run without -ConfirmSpend (may spend API credits).'
}
if ($MaxTotalCostUsd -le 0) {
    throw 'MaxTotalCostUsd must be positive.'
}
if ($RunsPerVariant -lt 1) {
    throw 'RunsPerVariant must be >= 1.'
}
if ($MaxTokens.Count -lt 1) {
    throw 'At least one MaxTokens value is required.'
}
foreach ($t in $MaxTokens) {
    if ($t -lt 1) { throw "Invalid MaxTokens value: $t" }
}
$allowedVariants = @('source', 'javap')
foreach ($v in $Variants) {
    if ($allowedVariants -notcontains $v) {
        throw "Unsupported variant '$v' (expected source or javap)."
    }
}

$raw = Join-Path $root 'benchmarks\raw\higher-budget-sweep'
New-Item -ItemType Directory -Force -Path $raw | Out-Null

$tasksPath = Join-Path $root 'benchmarks\tasks\java-demo-reconstruction.json'
$maxArtifactChars = 60000
# Conservative worst-case per-run estimate at 32768 tokens (observed 16384-token
# runs cost at most ~$0.0363; scaled for a full 32768-token reasoning task plus
# input tokens, with headroom). Scaled linearly for other budgets until measured
# runs at the same variant/budget exist.
$conservativeRunCostAt32768 = 0.085

if (-not (Test-Path $tasksPath)) { throw "Task suite missing: benchmarks/tasks/java-demo-reconstruction.json" }
$releasePaths = @{
    source = (Join-Path $root 'benchmarks\raw\java-reconstruction\source')
    javap = (Join-Path $root 'benchmarks\raw\java-reconstruction\javap')
}
foreach ($v in $Variants) {
    if (-not (Test-Path $releasePaths[$v])) {
        throw "Artifact directory missing for variant ${v}: benchmarks/raw/java-reconstruction/$v"
    }
}
if (-not (Test-Path (Join-Path $root 'scripts\run-ai-benchmark.py'))) {
    throw 'scripts/run-ai-benchmark.py missing.'
}
if (-not (Test-Path (Join-Path $root 'scripts\summarize-ai-runs.py'))) {
    throw 'scripts/summarize-ai-runs.py missing.'
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Scrub-AndAssert {
    param([string]$Path, [string]$ApiKey)
    $text = [System.IO.File]::ReadAllText($Path)
    if ($ApiKey -and $text.Contains($ApiKey)) { throw "API key found in raw output: $Path" }
    $needles = @($root, $env:USERPROFILE, $env:TEMP) | Where-Object { $_ } | Sort-Object Length -Descending
    foreach ($v in $needles) {
        $escaped = $v -replace '\\', '\\'
        $fwd = $v -replace '\\', '/'
        $text = $text.Replace($escaped, '<path>')
        $text = $text.Replace($v, '<path>')
        $text = $text.Replace($fwd, '<path>')
    }
    $text = [regex]::Replace($text, '[A-Za-z]:\\+Users\\+[^\\/"\s]+', '<user>', 'IgnoreCase')
    $text = [regex]::Replace($text, '[A-Za-z]:/+Users/+[^\\/"\s]+', '<user>', 'IgnoreCase')
    if ($text -ne [System.IO.File]::ReadAllText($Path)) {
        Write-Utf8NoBom -Path $Path -Text $text
    }
    $check = [System.IO.File]::ReadAllText($Path)
    if ($ApiKey -and $check.Contains($ApiKey)) { throw "API key remains in raw output: $Path" }
    foreach ($v in $needles) {
        $fwd = $v -replace '\\', '/'
        if ($check.Contains($v)) { throw "Absolute path remains in raw output: $Path" }
        if ($check.Contains($fwd)) { throw "Absolute path (forward slash) remains in raw output: $Path" }
    }
    if ([regex]::IsMatch($check, '[A-Za-z]:[\\/]+Users[\\/]+', 'IgnoreCase')) {
        throw "Personal user path pattern remains in raw output: $Path"
    }
    if ([regex]::IsMatch($check, '[A-Za-z]:[\\/]+Nrea', 'IgnoreCase')) {
        throw "Repo absolute path pattern remains in raw output: $Path"
    }
    $null = $check | ConvertFrom-Json
}

$plan = @()
foreach ($mt in $MaxTokens) {
    foreach ($variant in $Variants) {
        for ($i = 1; $i -le $RunsPerVariant; $i++) {
            $plan += [ordered]@{
                Name = ("java-{0}-mt{1}-run{2}" -f $variant, $mt, $i)
                Variant = $variant
                MaxTokens = $mt
                Run = $i
            }
        }
    }
}

$apiKey = $null
try {
    # Load key from OpenCode config at runtime; never print it.
    $keyPath = Join-Path $env:USERPROFILE '.config\opencode\opencode.json'
    if (-not (Test-Path $keyPath)) { throw 'OpenCode config not found.' }
    $cfg = Get-Content -Raw $keyPath | ConvertFrom-Json
    $apiKey = [string]$cfg.provider.'nexus-fireworks'.options.apiKey
    if (-not $apiKey) { throw 'Missing provider.nexus-fireworks.options.apiKey in OpenCode config; cannot run.' }
    $env:FIREWORKS_API_KEY = $apiKey

    # Existing outputs are reused (resume-friendly); their reported cost counts toward the cap.
    $spent = 0.0
    $observedByKey = @{}
    foreach ($entry in $plan) {
        $outPath = Join-Path $raw ($entry.Name + '.json')
        if (Test-Path $outPath) {
            Scrub-AndAssert -Path $outPath -ApiKey $apiKey
            $obj = Get-Content -Raw $outPath | ConvertFrom-Json
            $c = [double]$obj.reported_cost_usd
            $spent += $c
            $obsKey = "{0}|{1}" -f $entry.Variant, $entry.MaxTokens
            if (-not $observedByKey.ContainsKey($obsKey) -or $c -gt $observedByKey[$obsKey]) {
                $observedByKey[$obsKey] = $c
            }
        }
    }
    Write-Host ("resume: existing reported cost = {0:N6} USD" -f $spent)

    $skipped = @{}
    foreach ($entry in $plan) {
        $name = $entry.Name
        $variant = $entry.Variant
        $mt = $entry.MaxTokens
        $outPath = Join-Path $raw ($name + '.json')
        if (Test-Path $outPath) {
            Write-Host "skip existing $name"
            continue
        }
        $obsKey = "{0}|{1}" -f $variant, $mt
        if ($observedByKey.ContainsKey($obsKey)) {
            $estimate = [double]$observedByKey[$obsKey]
        } else {
            $estimate = $conservativeRunCostAt32768 * ([double]$mt / 32768.0)
        }
        if (($spent + $estimate) -gt ($MaxTotalCostUsd + 0.005)) {
            Write-Host ("skip $name : budget guard (spent={0:N6}, estimate={1:N6}, cap={2:N2})" -f $spent, $estimate, $MaxTotalCostUsd)
            $skipped[$name] = 'budget_guard'
            continue
        }
        Write-Host "== run $name ($variant, max_tokens=$mt) =="
        & python scripts/run-ai-benchmark.py `
            --provider fireworks --model auto `
            --release $releasePaths[$variant] `
            --tasks $tasksPath `
            --confirm-spend `
            --max-tokens $mt `
            --max-artifact-chars $maxArtifactChars `
            --out $outPath | ForEach-Object { Write-Host "$_" }
        if ($LASTEXITCODE -ne 0) { throw "run-ai-benchmark.py failed for $name with exit code $LASTEXITCODE" }
        if (-not (Test-Path $outPath)) { throw "expected raw output missing: $name.json" }
        Scrub-AndAssert -Path $outPath -ApiKey $apiKey
        $obj = Get-Content -Raw $outPath | ConvertFrom-Json
        $c = [double]$obj.reported_cost_usd
        $spent += $c
        if (-not $observedByKey.ContainsKey($obsKey) -or $c -gt $observedByKey[$obsKey]) {
            $observedByKey[$obsKey] = $c
        }
        Write-Host ("{0}: passed={1}/{2} cost={3:N6} USD cumulative={4:N6} USD" -f $name, $obj.passed, $obj.total_tasks, $c, $spent)
    }

    $rawFiles = @(Get-ChildItem -Path $raw -Filter 'java-*.json' -File -ErrorAction SilentlyContinue)
    if ($rawFiles.Count -eq 0) {
        throw 'No raw sweep outputs found; nothing to summarize.'
    }

    # Summarizer writes summary.json and summary.md (CIs, failure classes, costs).
    $summaryJson = Join-Path $raw 'summary.json'
    $summaryMd = Join-Path $raw 'summary.md'
    & python scripts/summarize-ai-runs.py `
        --input $raw `
        --json $summaryJson `
        --markdown $summaryMd | ForEach-Object { Write-Host "$_" }
    if ($LASTEXITCODE -ne 0) { throw "summarize-ai-runs.py failed with exit code $LASTEXITCODE" }

    $summary = Get-Content -Raw $summaryJson | ConvertFrom-Json

    Write-Host ''
    Write-Host '== per-run summary =='
    foreach ($run in $summary.runs) {
        $counts = @()
        foreach ($p in $run.failure_counts.PSObject.Properties) {
            if ([int]$p.Value -gt 0) { $counts += ("{0}={1}" -f $p.Name, $p.Value) }
        }
        Write-Host ("{0}: variant={1} mt={2} tasks={3}/{4} cases={5}/{6} cost={7:N8} USD failures=[{8}]" -f `
            $run.file, $run.variant, $run.max_tokens, $run.passed, $run.total_tasks, `
            $run.cases_passed, $run.cases_total, $run.reported_cost_usd, ($counts -join ', '))
    }
    Write-Host ''
    Write-Host '== per-variant summary =='
    foreach ($p in $summary.variants.PSObject.Properties) {
        $agg = $p.Value
        $taskCi = $agg.confidence_intervals.task_level.two_sided
        $caseCi = $agg.confidence_intervals.case_level.two_sided
        Write-Host ("{0}: runs={1} tasks={2}/{3} task_rate={4} task_CI95=[{5:F4},{6:F4}] cases={7}/{8} case_CI95=[{9:F4},{10:F4}] cost={11:N8} USD" -f `
            $p.Name, $agg.runs, $agg.passed, $agg.total_tasks, $agg.success_rate, `
            $taskCi.lower, $taskCi.upper, $agg.cases_passed, $agg.cases_total, `
            $caseCi.lower, $caseCi.upper, $agg.reported_cost_usd)
    }
    Write-Host ("total reported cost: {0:N8} USD (cap {1:N2} USD)" -f [double]$summary.overall.reported_cost_usd, $MaxTotalCostUsd)
    Write-Host 'raw evidence: benchmarks/raw/higher-budget-sweep/'

    if ($skipped.Count -gt 0) {
        Write-Host ('budget-guard skipped: ' + (($skipped.GetEnumerator() | ForEach-Object { $_.Key }) -join ', '))
    }
    if ([double]$summary.overall.reported_cost_usd -gt ($MaxTotalCostUsd + 0.005)) {
        throw ("Total reported cost {0:N8} USD exceeds cap {1:N2} USD" -f [double]$summary.overall.reported_cost_usd, $MaxTotalCostUsd)
    }
} finally {
    Remove-Item Env:FIREWORKS_API_KEY -ErrorAction SilentlyContinue
    $apiKey = $null
}
