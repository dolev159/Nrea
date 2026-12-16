# Multi-model AI Shield functional-reconstruction research experiment.
# Tests whether earlier single-route (Nexus Auto) findings generalize across
# Fireworks models/routes on the small and large synthetic JavaScript fixtures.
# Paid provider calls are made ONLY with -ConfirmSpend.
#
# Raw evidence is written under benchmarks/raw/multi-model-research/ (local paths
# and API key are scrubbed/asserted absent). No commit/push is performed by this script.
#
# Usage (from repo root):
#   powershell -ExecutionPolicy Bypass -File scripts/multi-model-research.ps1 -ConfirmSpend
# Optional: -MaxTotalCostUsd 1.50 (default; stops before a run that would exceed the cap
# using conservative per-run worst-case estimates, or observed cost if higher).
#
# API key: loaded at runtime from the OpenCode config provider.'nexus-fireworks'.options.apiKey
# into $env:FIREWORKS_API_KEY and cleared in finally. Never printed, never written to disk.
# Model list: queried from the Fireworks-compatible /v1/models endpoint at runtime; explicit
# models are used only if they are present in that list.
param(
    [switch]$ConfirmSpend,
    [double]$MaxTotalCostUsd = 1.50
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

$raw = Join-Path $root 'benchmarks\raw\multi-model-research'
New-Item -ItemType Directory -Force -Path $raw | Out-Null

$smallTasks = Join-Path $root 'benchmarks\tasks\js-protect-demo.json'
$largeTasks = Join-Path $root 'benchmarks\tasks\js-protect-demo-large.json'
$smallSrc = Join-Path $root 'fixtures\js-protect-demo\release'
$largeSrc = Join-Path $root 'fixtures\js-protect-demo-large\release'
$smallTest = Join-Path $root 'fixtures\js-protect-demo\test.js'
$largeTest = Join-Path $root 'fixtures\js-protect-demo-large\test.js'
$maxTokens = 16384
$maxArtifactChars = 60000
$modelsEndpoint = 'https://api.fireworks.ai/inference/v1/models'

# Candidate models: auto is the earlier control route; the explicit IDs are distinct
# model families listed by /v1/models (GLM and MiniMax flash tiers, modest published prices).
$models = @(
    @{ Key = 'auto'; Id = 'auto'; Label = 'auto (control route)' },
    @{ Key = 'glm-flash'; Id = 'accounts/fireworks/models/glm-5p3-flash'; Label = 'GLM-5.3 Flash' },
    @{ Key = 'minimax-flash'; Id = 'accounts/fireworks/models/minimax-m3p1-flash'; Label = 'MiniMax M3.1 Flash' }
)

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

function Get-CleanText {
    param([string]$Text, [string]$ApiKey)
    $clean = $Text
    if ($ApiKey) {
        $clean = $clean.Replace($ApiKey, '<redacted>')
    }
    $needles = @($root, $env:USERPROFILE, $env:TEMP, $work) | Where-Object { $_ } | Sort-Object Length -Descending
    foreach ($v in $needles) {
        $escaped = $v -replace '\\', '\\'
        $fwd = $v -replace '\\', '/'
        $clean = $clean.Replace($escaped, '<path>')
        $clean = $clean.Replace($v, '<path>')
        $clean = $clean.Replace($fwd, '<path>')
    }
    $clean = [regex]::Replace($clean, '[A-Za-z]:\\+Users\\+[^\\/"\s]+', '<user>', 'IgnoreCase')
    $clean = [regex]::Replace($clean, '[A-Za-z]:/+Users/+[^\\/"\s]+', '<user>', 'IgnoreCase')
    return $clean
}

function Assert-TextClean {
    param([string]$Path, [string]$ApiKey)
    $check = [System.IO.File]::ReadAllText($Path)
    if ($ApiKey -and $check.Contains($ApiKey)) { throw "API key remains in output: $Path" }
    $needles = @($root, $env:USERPROFILE, $env:TEMP, $work) | Where-Object { $_ } | Sort-Object Length -Descending
    foreach ($v in $needles) {
        $fwd = $v -replace '\\', '/'
        if ($check.Contains($v)) { throw "Absolute path remains in output: $Path" }
        if ($check.Contains($fwd)) { throw "Absolute path (forward slash) remains in output: $Path" }
    }
    if ([regex]::IsMatch($check, '[A-Za-z]:[\\/]+Users[\\/]+', 'IgnoreCase')) {
        throw "Personal user path pattern remains in output: $Path"
    }
    if ([regex]::IsMatch($check, '[A-Za-z]:[\\/]+Nrea', 'IgnoreCase')) {
        throw "Repo absolute path pattern remains in output: $Path"
    }
    if ([regex]::IsMatch($check, '(?<![A-Za-z])[A-Za-z]:[\\/]')) {
        throw "Drive absolute path pattern remains in output: $Path"
    }
}

function Scrub-AndAssert {
    param([string]$Path, [string]$ApiKey, [switch]$NoJson)
    $text = [System.IO.File]::ReadAllText($Path)
    $clean = Get-CleanText -Text $text -ApiKey $ApiKey
    if ($clean -ne $text) {
        Write-Utf8NoBom -Path $Path -Text $clean
    }
    Assert-TextClean -Path $Path -ApiKey $ApiKey
    if (-not $NoJson) {
        $null = [System.IO.File]::ReadAllText($Path) | ConvertFrom-Json
    }
}

function Test-RunModelUnavailable {
    param($Obj)
    $observed = @($Obj.observed_models | Where-Object { $_ })
    if ($observed.Count -gt 0) { return $false }
    $results = @($Obj.results)
    if ($results.Count -eq 0) { return $false }
    foreach ($r in $results) {
        if ([string]$r.failure_class -ne 'provider_error') { return $false }
    }
    return $true
}

function Get-RunEstimate {
    param([string]$SuiteVariant)
    # Conservative worst-case per-run estimates (USD) derived from max_tokens=16384,
    # max_artifact_chars=60000 and the pricier upstream model observed through auto
    # routing (glm-5p3, published ~$4.40/M output); used only by the pre-call budget
    # guard. Actual reported costs come from provider usage.cost.
    $base = @{
        'small-baseline' = 0.25
        'small-strong2' = 0.25
        'large-baseline' = 0.35
        'large-obfuscated' = 0.35
        'large-strong2' = 0.35
    }
    return [double]$base[$SuiteVariant]
}

# Build variants in a temporary directory (never in fixtures/), gate them functionally.
$nrea = Join-Path $root 'target\release\nrea.exe'
if (-not (Test-Path $nrea)) {
    throw 'target\release\nrea.exe missing; run cargo build --release -p nrea-cli first.'
}
if (-not (Test-Path (Join-Path $root 'tools\js-hardening\node_modules\javascript-obfuscator\package.json'))) {
    throw 'Run npm install in tools/js-hardening first (javascript-obfuscator missing).'
}
$work = Join-Path $env:TEMP ('nrea-multi-model-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $work | Out-Null

$variantPaths = @{}
$variantHashes = [ordered]@{}
$variantBytes = [ordered]@{}
$gateChecks = [ordered]@{}
$apiKey = $null

try {
    $variantDefs = @(
        @{ Name = 'small-baseline'; Fixture = 'small'; Path = $smallSrc; Adapter = $null; Profile = $null; Test = $smallTest; ExpectedChecks = 11 },
        @{ Name = 'small-strong2'; Fixture = 'small'; Path = (Join-Path $work 'small-strong2'); Adapter = 'js-obfuscator'; Profile = 'strong2'; Test = $smallTest; ExpectedChecks = 11 },
        @{ Name = 'large-baseline'; Fixture = 'large'; Path = $largeSrc; Adapter = $null; Profile = $null; Test = $largeTest; ExpectedChecks = 23 },
        @{ Name = 'large-obfuscated'; Fixture = 'large'; Path = (Join-Path $work 'large-obfuscated'); Adapter = 'js-obfuscator'; Profile = $null; Test = $largeTest; ExpectedChecks = 23 },
        @{ Name = 'large-strong2'; Fixture = 'large'; Path = (Join-Path $work 'large-strong2'); Adapter = 'js-obfuscator'; Profile = 'strong2'; Test = $largeTest; ExpectedChecks = 23 }
    )
    foreach ($v in $variantDefs) {
        $variantPaths[$v.Name] = $v.Path
        if ($v.Adapter) {
            Write-Host "== harden $($v.Name) =="
            $fixtureSrc = if ($v.Fixture -eq 'small') { $smallSrc } else { $largeSrc }
            try {
                if ($v.Profile) { $env:NREA_JS_OBFUSCATOR_PROFILE = $v.Profile }
                else { Remove-Item Env:NREA_JS_OBFUSCATOR_PROFILE -ErrorAction SilentlyContinue }
                $hardenJson = Join-Path $work ("harden-" + $v.Name + ".json")
                Invoke-Nrea -Exe $nrea -NreaArgs @(
                    'harden', $fixtureSrc, '--output', $v.Path, '--adapter', $v.Adapter,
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
        $testOut = (& node $v.Test $appPath 2>&1 | Out-String)
        $testCode = $LASTEXITCODE
        $ErrorActionPreference = $prev
        if ($testCode -ne 0 -or $testOut -notmatch 'SELF-TEST PASS checks=(\d+)') {
            throw "$($v.Name) failed functional gate: $testOut"
        }
        $checks = [int]$Matches[1]
        if ($checks -ne $v.ExpectedChecks) {
            throw "$($v.Name) functional gate checks=$checks expected=$($v.ExpectedChecks)"
        }
        $gateChecks[$v.Name] = $checks
        $variantHashes[$v.Name] = (Get-FileHash $appPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $variantBytes[$v.Name] = (Get-Item $appPath).Length
        Write-Host "gate $($v.Name): checks=$checks app_js_sha256=$($variantHashes[$v.Name]) bytes=$($variantBytes[$v.Name])"
    }

    # Load key from OpenCode config at runtime; never print it.
    $keyPath = Join-Path $env:USERPROFILE '.config\opencode\opencode.json'
    if (-not (Test-Path $keyPath)) { throw "OpenCode config not found: $keyPath" }
    $cfg = Get-Content -Raw $keyPath | ConvertFrom-Json
    $apiKey = [string]$cfg.provider.'nexus-fireworks'.options.apiKey
    if (-not $apiKey) { throw 'Missing provider.nexus-fireworks.options.apiKey in OpenCode config; cannot run.' }
    $env:FIREWORKS_API_KEY = $apiKey

    # Conservative model discovery via the provider's model-list endpoint.
    $listedModels = @()
    $listedIds = @{}
    $modelListStatus = 'unavailable'
    try {
        $resp = Invoke-RestMethod -Uri $modelsEndpoint -Headers @{ Authorization = "Bearer $apiKey" } -Method Get -TimeoutSec 60
        if ($resp -and $resp.data) {
            foreach ($m in $resp.data) {
                $id = [string]$m.id
                if (-not $id) { continue }
                $listedIds[$id] = $true
                $listedModels += [ordered]@{
                    id = $id
                    owned_by = [string]$m.owned_by
                    kind = [string]$m.kind
                    supports_chat = [bool]$m.supports_chat
                    context_length = $m.context_length
                }
            }
        }
        if ($listedModels.Count -gt 0) { $modelListStatus = 'ok' }
    } catch {
        $modelListStatus = 'unavailable'
        Write-Host "model listing unavailable: $($_.Exception.GetType().Name)"
    }

    $selectedInfo = @()
    foreach ($m in $models) {
        $selectedInfo += [ordered]@{
            key = $m.Key
            requested_model = $m.Id
            label = $m.Label
            listed = [bool]$listedIds.ContainsKey($m.Id)
        }
    }
    $modelListDoc = [ordered]@{
        schema_version = '1.0'
        generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        endpoint = $modelsEndpoint
        status = $modelListStatus
        count = $listedModels.Count
        selected = $selectedInfo
        models = $listedModels
        notes = @(
            'Model IDs are read from the provider-compatible /v1/models endpoint; the API key is never written.',
            'Explicit candidate models are used only when present in this list; auto is always allowed.'
        )
    }
    $modelListPath = Join-Path $raw 'models-available.json'
    Write-Utf8NoBom -Path $modelListPath -Text (($modelListDoc | ConvertTo-Json -Depth 8) + "`n")
    Scrub-AndAssert -Path $modelListPath -ApiKey $apiKey
    Write-Host "model listing status=$modelListStatus count=$($listedModels.Count)"
    foreach ($s in $selectedInfo) {
        Write-Host ("candidate {0} requested={1} listed={2}" -f $s.key, $s.requested_model, $s.listed)
    }

    $modelAllowed = @{}
    foreach ($m in $models) {
        if ($m.Id -eq 'auto') { $modelAllowed[$m.Key] = $true }
        elseif ($modelListStatus -ne 'ok') { $modelAllowed[$m.Key] = $false }
        elseif ($listedIds.ContainsKey($m.Id)) { $modelAllowed[$m.Key] = $true }
        else { $modelAllowed[$m.Key] = $false }
    }

    $taskPaths = @{ small = $smallTasks; large = $largeTasks }
    $plan = @(
        @{ Name = 'small-baseline-auto-run1'; ModelKey = 'auto'; ModelId = 'auto'; Suite = 'small'; Variant = 'baseline' },
        @{ Name = 'small-baseline-glm-flash-run1'; ModelKey = 'glm-flash'; ModelId = 'accounts/fireworks/models/glm-5p3-flash'; Suite = 'small'; Variant = 'baseline' },
        @{ Name = 'small-baseline-minimax-flash-run1'; ModelKey = 'minimax-flash'; ModelId = 'accounts/fireworks/models/minimax-m3p1-flash'; Suite = 'small'; Variant = 'baseline' },

        @{ Name = 'small-strong2-auto-run1'; ModelKey = 'auto'; ModelId = 'auto'; Suite = 'small'; Variant = 'strong2' },
        @{ Name = 'small-strong2-glm-flash-run1'; ModelKey = 'glm-flash'; ModelId = 'accounts/fireworks/models/glm-5p3-flash'; Suite = 'small'; Variant = 'strong2' },
        @{ Name = 'small-strong2-minimax-flash-run1'; ModelKey = 'minimax-flash'; ModelId = 'accounts/fireworks/models/minimax-m3p1-flash'; Suite = 'small'; Variant = 'strong2' },

        @{ Name = 'large-baseline-auto-run1'; ModelKey = 'auto'; ModelId = 'auto'; Suite = 'large'; Variant = 'baseline' },
        @{ Name = 'large-baseline-glm-flash-run1'; ModelKey = 'glm-flash'; ModelId = 'accounts/fireworks/models/glm-5p3-flash'; Suite = 'large'; Variant = 'baseline' },
        @{ Name = 'large-baseline-minimax-flash-run1'; ModelKey = 'minimax-flash'; ModelId = 'accounts/fireworks/models/minimax-m3p1-flash'; Suite = 'large'; Variant = 'baseline' },

        @{ Name = 'large-obfuscated-auto-run1'; ModelKey = 'auto'; ModelId = 'auto'; Suite = 'large'; Variant = 'obfuscated' },
        @{ Name = 'large-obfuscated-glm-flash-run1'; ModelKey = 'glm-flash'; ModelId = 'accounts/fireworks/models/glm-5p3-flash'; Suite = 'large'; Variant = 'obfuscated' },
        @{ Name = 'large-obfuscated-minimax-flash-run1'; ModelKey = 'minimax-flash'; ModelId = 'accounts/fireworks/models/minimax-m3p1-flash'; Suite = 'large'; Variant = 'obfuscated' },

        @{ Name = 'large-strong2-auto-run1'; ModelKey = 'auto'; ModelId = 'auto'; Suite = 'large'; Variant = 'strong2' },
        @{ Name = 'large-strong2-glm-flash-run1'; ModelKey = 'glm-flash'; ModelId = 'accounts/fireworks/models/glm-5p3-flash'; Suite = 'large'; Variant = 'strong2' },
        @{ Name = 'large-strong2-minimax-flash-run1'; ModelKey = 'minimax-flash'; ModelId = 'accounts/fireworks/models/minimax-m3p1-flash'; Suite = 'large'; Variant = 'strong2' },

        # Replication run (auto only): explicit model IDs are rejected with HTTP 403 by
        # this key, so the remaining budget is used to test run-to-run stability of the
        # permitted auto route across the same five suite/variant cells.
        @{ Name = 'small-baseline-auto-run2'; ModelKey = 'auto'; ModelId = 'auto'; Suite = 'small'; Variant = 'baseline' },
        @{ Name = 'small-strong2-auto-run2'; ModelKey = 'auto'; ModelId = 'auto'; Suite = 'small'; Variant = 'strong2' },
        @{ Name = 'large-baseline-auto-run2'; ModelKey = 'auto'; ModelId = 'auto'; Suite = 'large'; Variant = 'baseline' },
        @{ Name = 'large-obfuscated-auto-run2'; ModelKey = 'auto'; ModelId = 'auto'; Suite = 'large'; Variant = 'obfuscated' },
        @{ Name = 'large-strong2-auto-run2'; ModelKey = 'auto'; ModelId = 'auto'; Suite = 'large'; Variant = 'strong2' }
    )

    # Existing outputs are reused (resume-friendly); their reported cost counts toward the cap.
    $spent = 0.0
    $observedMax = @{}
    $unavailable = @{}
    $existingStatus = @{}
    foreach ($entry in $plan) {
        $outPath = Join-Path $raw ($entry.Name + '.json')
        if (Test-Path $outPath) {
            Scrub-AndAssert -Path $outPath -ApiKey $apiKey
            $obj = Get-Content -Raw $outPath | ConvertFrom-Json
            if ([string]$obj.model -ne $entry.ModelId) {
                throw "Existing raw file $($entry.Name).json has model '$($obj.model)', expected '$($entry.ModelId)'"
            }
            $c = [double]$obj.reported_cost_usd
            $spent += $c
            $sv = "$($entry.Suite)-$($entry.Variant)"
            $obsKey = "$($entry.ModelKey)|$sv"
            if (-not $observedMax.ContainsKey($obsKey) -or $c -gt $observedMax[$obsKey]) {
                $observedMax[$obsKey] = $c
            }
            if (Test-RunModelUnavailable -Obj $obj) { $unavailable[$entry.ModelKey] = $true }
            $existingStatus[$entry.Name] = 'measured'
        }
    }
    Write-Host ("resume: existing reported cost = {0:N6} USD" -f $spent)

    $statuses = @{}
    foreach ($entry in $plan) {
        $name = $entry.Name
        $outPath = Join-Path $raw ($name + '.json')
        if (Test-Path $outPath) {
            Write-Host "skip existing $name"
            $statuses[$name] = 'measured'
            continue
        }
        if (-not $modelAllowed[$entry.ModelKey]) {
            if ($modelListStatus -ne 'ok') { $reason = 'skipped_model_listing_unavailable' }
            else { $reason = 'skipped_model_not_listed' }
            $statuses[$name] = $reason
            Write-Host "skip $name : $reason"
            continue
        }
        if ($unavailable.ContainsKey($entry.ModelKey)) {
            $statuses[$name] = 'skipped_model_unavailable'
            Write-Host "skip $name : model marked unavailable by an earlier provider error"
            continue
        }
        $sv = "$($entry.Suite)-$($entry.Variant)"
        $estimate = Get-RunEstimate -SuiteVariant $sv
        $obsKey = "$($entry.ModelKey)|$sv"
        if ($observedMax.ContainsKey($obsKey) -and [double]$observedMax[$obsKey] -gt $estimate) {
            $estimate = [double]$observedMax[$obsKey]
        }
        if (($spent + $estimate) -gt $MaxTotalCostUsd) {
            $statuses[$name] = 'skipped_budget_guard'
            Write-Host ("skip $name : budget guard (spent={0:N6}, estimate={1:N6}, cap={2:N2})" -f $spent, $estimate, $MaxTotalCostUsd)
            continue
        }
        Write-Host "== run $name (model=$($entry.ModelId), suite=$($entry.Suite), variant=$($entry.Variant), max_tokens=$maxTokens) =="
        $releasePath = $variantPaths[$sv]
        $tasksPath = $taskPaths[$entry.Suite]
        & python scripts/run-ai-benchmark.py `
            --provider fireworks --model $entry.ModelId `
            --release $releasePath `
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
        $statuses[$name] = 'measured'
        if (-not $observedMax.ContainsKey($obsKey) -or $c -gt $observedMax[$obsKey]) {
            $observedMax[$obsKey] = $c
        }
        if (Test-RunModelUnavailable -Obj $obj) {
            $unavailable[$entry.ModelKey] = $true
            Write-Host "model $($entry.ModelKey) marked unavailable (all tasks provider_error, no observed model)"
        }
        Write-Host ("{0}: passed={1}/{2} cost={3:N6} USD cumulative={4:N6} USD observed_models={5}" -f $name, $obj.passed, $obj.total_tasks, $c, $spent, (@($obj.observed_models) -join ';'))
    }

    # Build concise experiment summary JSON.
    $runs = @()
    $totalPassed = 0
    $totalTasks = 0
    $totalCost = 0.0
    $measuredRunCount = 0
    $autoRunCount = 0
    $autoPassed = 0
    $autoTasks = 0
    $autoCost = 0.0
    foreach ($entry in $plan) {
        $outPath = Join-Path $raw ($entry.Name + '.json')
        $sv = "$($entry.Suite)-$($entry.Variant)"
        if (-not (Test-Path $outPath)) {
            $status = $statuses[$entry.Name]
            if (-not $status) { $status = 'not_run' }
            $runs += [ordered]@{
                name = $entry.Name
                model_key = $entry.ModelKey
                requested_model = $entry.ModelId
                suite = $entry.Suite
                variant = $entry.Variant
                status = $status
                raw_file = $null
            }
            continue
        }
        $obj = Get-Content -Raw $outPath | ConvertFrom-Json
        $taskRows = @()
        $failureCounts = [ordered]@{}
        foreach ($r in @($obj.results)) {
            $cls = [string]$r.failure_class
            if (-not $cls) { $cls = 'other' }
            if ($failureCounts.Contains($cls)) { $failureCounts[$cls] = [int]$failureCounts[$cls] + 1 }
            else { $failureCounts[$cls] = 1 }
            $outTok = $null
            $reasonTok = $null
            $taskCost = $null
            if ($r.usage) {
                if ($r.usage.output_tokens -ne $null) { $outTok = [int]$r.usage.output_tokens }
                if ($r.usage.reasoning_tokens -ne $null) { $reasonTok = [int]$r.usage.reasoning_tokens }
                if ($r.usage.raw_usage) {
                    if ($r.usage.raw_usage.cost -ne $null) { $taskCost = [double]$r.usage.raw_usage.cost }
                    if ($null -eq $reasonTok -and $r.usage.raw_usage.completion_tokens_details -and $r.usage.raw_usage.completion_tokens_details.reasoning_tokens -ne $null) {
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
            $taskRows += [ordered]@{
                id = $r.id
                success = [bool]$r.success
                failure_class = $cls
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
        $measuredRunCount += 1
        if ($entry.ModelKey -eq 'auto') {
            $autoRunCount += 1
            $autoPassed += [int]$obj.passed
            $autoTasks += [int]$obj.total_tasks
            $autoCost += [double]$obj.reported_cost_usd
        }
        $runs += [ordered]@{
            name = $entry.Name
            model_key = $entry.ModelKey
            requested_model = $entry.ModelId
            suite = $entry.Suite
            variant = $entry.Variant
            status = 'measured'
            raw_file = ($entry.Name + '.json')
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
            failure_counts = $failureCounts
            tasks = $taskRows
        }
    }

    $summary = [ordered]@{
        schema_version = '1.0'
        generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        experiment = 'multi-model-research'
        provider = 'fireworks'
        endpoint = 'https://api.fireworks.ai/inference/v1'
        model_discovery = [ordered]@{
            status = $modelListStatus
            models_listed = $listedModels.Count
            models_file = 'models-available.json'
            candidates = $selectedInfo
        }
        max_tokens = $maxTokens
        max_artifact_chars = $maxArtifactChars
        max_total_cost_usd = $MaxTotalCostUsd
        total_reported_cost_usd = [math]::Round($totalCost, 8)
        measured_runs = $measuredRunCount
        measured_tasks_passed = $totalPassed
        measured_tasks_total = $totalTasks
        auto_only = [ordered]@{
            runs = $autoRunCount
            tasks_passed = $autoPassed
            tasks_total = $autoTasks
            reported_cost_usd = [math]::Round($autoCost, 8)
        }
        functional_gate_checks = $gateChecks
        variant_app_js_sha256 = $variantHashes
        variant_app_js_bytes = $variantBytes
        runs = $runs
        notes = @(
            'Paid calls made only with -ConfirmSpend. API key loaded from OpenCode config at runtime; not stored in outputs.',
            'Explicit model IDs are used only if present in the /v1/models list; auto is always allowed.',
            'If an explicit model call returns provider_error for every task with no observed model, later runs for that model are skipped with status skipped_model_unavailable (zero reported cost in the observed HTTP 403 case).',
            'Two runs per auto suite/variant cell (one run per cell for explicit candidates); small JS suite is 3 tasks/12 cases, large JS suite is 4 tasks/16 cases.',
            'Budget guard uses conservative pre-call estimates; skipped runs are listed with status skipped_budget_guard.',
            'Reported costs come from provider usage.cost in each raw result JSON; timed-out calls may not report a cost.',
            'Harness scoring is strict: JSON object string values are compared case-sensitively. Inspect function_io_cases in the raw JSON for per-case expected/answer values.',
            'Raw JSON is scrubbed and asserted free of the API key and local/absolute paths; models-available.json contains only model metadata.'
        )
    }
    $summaryPath = Join-Path $raw 'summary.json'
    Write-Utf8NoBom -Path $summaryPath -Text (($summary | ConvertTo-Json -Depth 14) + "`n")
    Scrub-AndAssert -Path $summaryPath -ApiKey $apiKey

    # Regenerate deterministic failure-class summary with the existing summarizer.
    $summarizerJson = Join-Path $raw 'summarizer.json'
    $summarizerMd = Join-Path $raw 'summarizer.md'
    & python scripts/summarize-ai-runs.py --input $raw --json $summarizerJson --markdown $summarizerMd | ForEach-Object { Write-Host "$_" }
    if ($LASTEXITCODE -ne 0) { throw "summarize-ai-runs.py failed with exit code $LASTEXITCODE" }
    Scrub-AndAssert -Path $summarizerJson -ApiKey $apiKey
    Assert-TextClean -Path $summarizerMd -ApiKey $apiKey

    Write-Host ''
    Write-Host '== summary =='
    foreach ($r in $runs) {
        if ($r.status -ne 'measured') {
            Write-Host ("{0}: {1}" -f $r.name, $r.status)
            continue
        }
        $errText = ($r.failure_counts.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ', '
        Write-Host ("{0}: {1}/{2} cost={3:N6} USD models={4} errors=[{5}]" -f $r.name, $r.passed, $r.total_tasks, $r.reported_cost_usd, ($r.observed_models -join ';'), $errText)
    }
    Write-Host ("total reported cost: {0:N6} USD (cap {1:N2} USD)" -f $totalCost, $MaxTotalCostUsd)
    Write-Host 'raw evidence: benchmarks/raw/multi-model-research/'
} finally {
    Remove-Item Env:NREA_JS_OBFUSCATOR_PROFILE -ErrorAction SilentlyContinue
    Remove-Item Env:FIREWORKS_API_KEY -ErrorAction SilentlyContinue
    if ($work -and (Test-Path $work)) { Remove-Item -Recurse -Force $work }
}
