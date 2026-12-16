# LLM reasoning-budget research experiment for the larger synthetic JavaScript fixture.
# Re-runs the js-protect-demo-large functional-reconstruction suite at a higher
# --max-tokens budget (32768) to separate reasoning-budget exhaustion from semantic
# reconstruction resistance. Paid provider calls are made ONLY with -ConfirmSpend.
# Raw evidence is written under benchmarks/raw/llm-budget-research/ (local paths and
# API key are scrubbed/asserted absent). No commit/push is performed by this script.
#
# Usage (from repo root):
#   powershell -ExecutionPolicy Bypass -File scripts/llm-budget-research.ps1 -ConfirmSpend
# Optional: -MaxTotalCostUsd 1.00 (default; stops before a run that would exceed the cap
# using observed per-variant cost, or a conservative worst-case estimate for a new variant).
#
# API key: loaded at runtime from the OpenCode config provider.'nexus-fireworks'.options.apiKey
# into $env:FIREWORKS_API_KEY and cleared in finally. Never printed, never written to disk.
param(
    [switch]$ConfirmSpend,
    [double]$MaxTotalCostUsd = 1.00
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not $ConfirmSpend) {
    throw 'Refusing to run without -ConfirmSpend (may spend API credits).'
}

$raw = Join-Path $root 'benchmarks\raw\llm-budget-research'
New-Item -ItemType Directory -Force -Path $raw | Out-Null

$tasksPath = Join-Path $root 'benchmarks\tasks\js-protect-demo-large.json'
$maxTokens = 32768
$maxArtifactChars = 60000
# Conservative worst-case for one 4-task run at 32768 tokens (measured price: ~$0.37/M
# input, $1.50/M output -> ~$0.0614/task for a full-budget reasoning task + ~33k input).
$conservativeRunCost = 0.247

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Invoke-Nrea {
    param([string]$Exe, [string[]]$NreaArgs)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & $Exe @NreaArgs 2>&1 | ForEach-Object { Write-Host "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($code -ne 0) { throw "nrea $($NreaArgs -join ' ') failed with exit code $code" }
}

function Scrub-AndAssert {
    param([string]$Path, [string]$ApiKey)
    $text = [System.IO.File]::ReadAllText($Path)
    if ($ApiKey -and $text.Contains($ApiKey)) { throw "API key found in raw output: $Path" }
    $needles = @($root, $env:USERPROFILE, $env:TEMP, $work) | Where-Object { $_ } | Sort-Object Length -Descending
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

function Get-TaskClassification {
    param($Result)
    $err = [string]$Result.error
    if ($Result.success) { return 'pass' }
    if ($err -eq 'empty_content_reasoning_budget_exhausted') { return 'budget_exhausted' }
    if ($err -match 'timed out|timeout') { return 'timeout' }
    if ($err -eq 'empty_content') { return 'empty_content' }
    if ($err) { return ('error: ' + $err) }
    $answer = [string]$Result.answer
    if (-not $answer.Trim()) { return 'empty_content' }
    $completion = 0
    if ($Result.usage -and $Result.usage.raw_usage -and $Result.usage.raw_usage.completion_tokens) {
        $completion = [int]$Result.usage.raw_usage.completion_tokens
    }
    if ($completion -ge $maxTokens) { return 'wrong_answer_at_budget_limit' }
    return 'wrong_answer'
}

# Build variants in a temporary directory (never in fixtures/), gate them functionally.
$nrea = Join-Path $root 'target\release\nrea.exe'
if (-not (Test-Path $nrea)) {
    throw 'target\release\nrea.exe missing; run cargo build --release -p nrea-cli first.'
}
if (-not (Test-Path (Join-Path $root 'tools\js-hardening\node_modules\javascript-obfuscator\package.json'))) {
    throw 'Run npm install in tools/js-hardening first (javascript-obfuscator missing).'
}
$jsSrc = Join-Path $root 'fixtures\js-protect-demo-large\release'
$jsTest = Join-Path $root 'fixtures\js-protect-demo-large\test.js'
$work = Join-Path $env:TEMP ('nrea-llm-budget-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $work | Out-Null

$variantPaths = @{}
$variantHashes = [ordered]@{}
$gateChecks = [ordered]@{}
$apiKey = $null

try {
    $variantDefs = @(
        @{ Name = 'baseline'; Path = $jsSrc; Adapter = $null; Profile = $null },
        @{ Name = 'obfuscated'; Path = (Join-Path $work 'js-large-obfuscated'); Adapter = 'js-obfuscator'; Profile = $null },
        @{ Name = 'strong2'; Path = (Join-Path $work 'js-large-strong2'); Adapter = 'js-obfuscator'; Profile = 'strong2' }
    )
    foreach ($v in $variantDefs) {
        $variantPaths[$v.Name] = $v.Path
        if ($v.Adapter) {
            Write-Host "== harden $($v.Name) =="
            try {
                if ($v.Profile) { $env:NREA_JS_OBFUSCATOR_PROFILE = $v.Profile }
                else { Remove-Item Env:NREA_JS_OBFUSCATOR_PROFILE -ErrorAction SilentlyContinue }
                $hardenJson = Join-Path $work ("harden-" + $v.Name + ".json")
                Invoke-Nrea -Exe $nrea -NreaArgs @(
                    'harden', $jsSrc, '--output', $v.Path, '--adapter', $v.Adapter,
                    '--target', 'app.js', '--tool-dir', 'tools\js-hardening', '--json', $hardenJson
                )
            } finally {
                Remove-Item Env:NREA_JS_OBFUSCATOR_PROFILE -ErrorAction SilentlyContinue
            }
        }
        $appPath = Join-Path $v.Path 'app.js'
        if (-not (Test-Path $appPath)) { throw "$($v.Name) app.js missing" }
        $prev = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $testOut = (& node $jsTest $appPath 2>&1 | Out-String)
        $testCode = $LASTEXITCODE
        $ErrorActionPreference = $prev
        if ($testCode -ne 0 -or $testOut -notmatch 'SELF-TEST PASS checks=(\d+)') {
            throw "$($v.Name) failed functional gate: $testOut"
        }
        $gateChecks[$v.Name] = [int]$Matches[1]
        $variantHashes[$v.Name] = (Get-FileHash $appPath -Algorithm SHA256).Hash.ToLowerInvariant()
        Write-Host "gate $($v.Name): checks=$($gateChecks[$v.Name]) app_js_sha256=$($variantHashes[$v.Name])"
    }

    # Load key from OpenCode config at runtime; never print it.
    $keyPath = Join-Path $env:USERPROFILE '.config\opencode\opencode.json'
    if (-not (Test-Path $keyPath)) { throw "OpenCode config not found: $keyPath" }
    $cfg = Get-Content -Raw $keyPath | ConvertFrom-Json
    $apiKey = [string]$cfg.provider.'nexus-fireworks'.options.apiKey
    if (-not $apiKey) { throw 'Missing provider.nexus-fireworks.options.apiKey in OpenCode config; cannot run.' }
    $env:FIREWORKS_API_KEY = $apiKey

    $plan = @(
        @{ Name = 'large-baseline-mt32768-run1'; Variant = 'baseline' },
        @{ Name = 'large-strong2-mt32768-run1'; Variant = 'strong2' },
        @{ Name = 'large-obfuscated-mt32768-run1'; Variant = 'obfuscated' },
        @{ Name = 'large-strong2-mt32768-run2'; Variant = 'strong2' },
        @{ Name = 'large-strong2-mt32768-run3'; Variant = 'strong2' },
        @{ Name = 'large-obfuscated-mt32768-run2'; Variant = 'obfuscated' },
        @{ Name = 'large-obfuscated-mt32768-run3'; Variant = 'obfuscated' }
    )

    # Existing outputs are reused (resume-friendly); their reported cost counts toward the cap.
    $spent = 0.0
    $observedByVariant = @{}
    foreach ($entry in $plan) {
        $outPath = Join-Path $raw ($entry.Name + '.json')
        if (Test-Path $outPath) {
            Scrub-AndAssert -Path $outPath -ApiKey $apiKey
            $obj = Get-Content -Raw $outPath | ConvertFrom-Json
            $c = [double]$obj.reported_cost_usd
            $spent += $c
            if (-not $observedByVariant.ContainsKey($entry.Variant) -or $c -gt $observedByVariant[$entry.Variant]) {
                $observedByVariant[$entry.Variant] = $c
            }
        }
    }
    Write-Host ("resume: existing reported cost = {0:N6} USD" -f $spent)

    $skipped = @{}
    foreach ($entry in $plan) {
        $name = $entry.Name
        $variant = $entry.Variant
        $outPath = Join-Path $raw ($name + '.json')
        if (Test-Path $outPath) {
            Write-Host "skip existing $name"
            continue
        }
        if ($observedByVariant.ContainsKey($variant)) { $estimate = [double]$observedByVariant[$variant] }
        else { $estimate = $conservativeRunCost }
        if (($spent + $estimate) -gt ($MaxTotalCostUsd + 0.005)) {
            Write-Host ("skip $name : budget guard (spent={0:N6}, estimate={1:N6}, cap={2:N2})" -f $spent, $estimate, $MaxTotalCostUsd)
            $skipped[$name] = 'budget_guard'
            continue
        }
        Write-Host "== run $name ($variant, max_tokens=$maxTokens) =="
        & python scripts/run-ai-benchmark.py `
            --provider fireworks --model auto `
            --release $variantPaths[$variant] `
            --tasks $tasksPath `
            --confirm-spend `
            --max-tokens $maxTokens `
            --max-artifact-chars $maxArtifactChars `
            --out $outPath | ForEach-Object { Write-Host "$_" }
        if ($LASTEXITCODE -ne 0) { throw "run-ai-benchmark.py failed for $name with exit code $LASTEXITCODE" }
        if (-not (Test-Path $outPath)) { throw "expected raw output missing: $outPath" }
        Scrub-AndAssert -Path $outPath -ApiKey $apiKey
        $obj = Get-Content -Raw $outPath | ConvertFrom-Json
        $c = [double]$obj.reported_cost_usd
        $spent += $c
        if (-not $observedByVariant.ContainsKey($variant) -or $c -gt $observedByVariant[$variant]) {
            $observedByVariant[$variant] = $c
        }
        Write-Host ("{0}: passed={1}/{2} cost={3:N6} USD cumulative={4:N6} USD" -f $name, $obj.passed, $obj.total_tasks, $c, $spent)
    }

    # Build concise summary JSON and print summary table.
    $runs = @()
    $totalPassed = 0
    $totalTasks = 0
    $totalCost = 0.0
    foreach ($entry in $plan) {
        $outPath = Join-Path $raw ($entry.Name + '.json')
        if (-not (Test-Path $outPath)) {
            $runs += [ordered]@{
                name = $entry.Name
                variant = $entry.Variant
                status = 'skipped_budget_guard'
                raw_file = ($entry.Name + '.json')
            }
            continue
        }
        $obj = Get-Content -Raw $outPath | ConvertFrom-Json
        $tasks = @()
        $counts = [ordered]@{}
        foreach ($r in $obj.results) {
            $cls = Get-TaskClassification -Result $r
            if ($counts.Contains($cls)) { $counts[$cls] = [int]$counts[$cls] + 1 }
            else { $counts[$cls] = 1 }
            $outTok = $null
            $reasonTok = $null
            $taskCost = $null
            if ($r.usage) {
                if ($r.usage.output_tokens -ne $null) { $outTok = [int]$r.usage.output_tokens }
                if ($r.usage.raw_usage) {
                    if ($r.usage.raw_usage.cost -ne $null) { $taskCost = [double]$r.usage.raw_usage.cost }
                    if ($r.usage.raw_usage.completion_tokens_details -and $r.usage.raw_usage.completion_tokens_details.reasoning_tokens -ne $null) {
                        $reasonTok = [int]$r.usage.raw_usage.completion_tokens_details.reasoning_tokens
                    }
                }
            }
            $correctCases = 0
            $totalCases = 0
            if ($r.function_io_cases) {
                $totalCases = @($r.function_io_cases).Count
                $correctCases = @($r.function_io_cases | Where-Object { $_.correct }).Count
            }
            $tasks += [ordered]@{
                id = $r.id
                success = [bool]$r.success
                classification = $cls
                error = $r.error
                parse_mode = $r.parse_mode
                correct_cases = $correctCases
                total_cases = $totalCases
                duration_ms = $r.duration_ms
                output_tokens = $outTok
                reasoning_tokens = $reasonTok
                cost_usd = $taskCost
                answer_chars = ([string]$r.answer).Length
            }
        }
        $totalPassed += [int]$obj.passed
        $totalTasks += [int]$obj.total_tasks
        $totalCost += [double]$obj.reported_cost_usd
        $runs += [ordered]@{
            name = $entry.Name
            variant = $entry.Variant
            status = 'measured'
            raw_file = ($entry.Name + '.json')
            model = $obj.model
            observed_models = @($obj.observed_models)
            suite_name = $obj.suite_name
            budget = $obj.budget
            passed = [int]$obj.passed
            total_tasks = [int]$obj.total_tasks
            success_rate = [double]$obj.success_rate
            reported_cost_usd = [double]$obj.reported_cost_usd
            wall_clock_seconds = [double]$obj.wall_clock_seconds
            artifact_text_sha256 = $obj.artifact_text_sha256
            tasks_file_sha256 = $obj.tasks_file_sha256
            error_counts = $counts
            tasks = $tasks
        }
    }

    $summary = [ordered]@{
        schema_version = '1.0'
        generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        experiment = 'llm-budget-research'
        fixture = 'fixtures/js-protect-demo-large/release'
        task_suite = 'benchmarks/tasks/js-protect-demo-large.json'
        max_tokens = $maxTokens
        max_artifact_chars = $maxArtifactChars
        max_total_cost_usd = $MaxTotalCostUsd
        total_reported_cost_usd = [math]::Round($totalCost, 8)
        measured_tasks_passed = $totalPassed
        measured_tasks_total = $totalTasks
        functional_gate_checks = $gateChecks
        variant_app_js_sha256 = $variantHashes
        runs = $runs
        notes = @(
            'Paid calls made only with -ConfirmSpend. API key loaded from OpenCode config at runtime; not stored in outputs.',
            'Higher max_tokens tests whether failures at 16384 were reasoning-budget exhaustion versus semantic resistance.',
            'Budget guard may skip later runs (e.g. obfuscated run2/run3) to stay under MaxTotalCostUsd; skipped runs are listed.',
            'Reported costs come from provider usage.cost in each raw result JSON; timed-out calls may not report a cost.',
            'Harness scoring is strict: JSON object string values are compared case-sensitively. Inspect function_io_cases in the raw JSON for per-case expected/answer values.'
        )
    }
    Write-Utf8NoBom -Path (Join-Path $raw 'summary.json') -Text (($summary | ConvertTo-Json -Depth 12) + "`n")

    Write-Host ''
    Write-Host '== summary =='
    foreach ($r in $runs) {
        if ($r.status -ne 'measured') {
            Write-Host ("{0}: {1}" -f $r.name, $r.status)
            continue
        }
        $errText = ($r.error_counts.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ', '
        Write-Host ("{0}: {1}/{2} cost={3:N6} USD models={4} errors=[{5}]" -f $r.name, $r.passed, $r.total_tasks, $r.reported_cost_usd, ($r.observed_models -join ';'), $errText)
    }
    Write-Host ("total reported cost: {0:N6} USD" -f $totalCost)
    Write-Host ("raw evidence: benchmarks/raw/llm-budget-research/")
} finally {
    Remove-Item Env:NREA_JS_OBFUSCATOR_PROFILE -ErrorAction SilentlyContinue
    Remove-Item Env:FIREWORKS_API_KEY -ErrorAction SilentlyContinue
    if ($work -and (Test-Path $work)) { Remove-Item -Recurse -Force $work }
}
