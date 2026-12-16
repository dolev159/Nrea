# Unity IL2CPP metadata/layout auditing e2e on the synthetic first-party fixture.
# Experimental adapter: rebuilds the synthetic fixtures under
# fixtures/unity-demo/il2cpp/ (idempotence check), runs the fixture self-test
# and adapter tests, scans the clean/leaky/single-metadata fixtures plus
# temporary fail-closed cases (unsupported version, corrupt magic, truncated),
# runs the real `nrea scan` + `nrea report` on the clean fixture layout, and
# writes raw evidence under benchmarks/raw/unity-demo-il2cpp-audit/ plus
# benchmarks/results/unity-il2cpp-audit-dashboard.html.
# No Unity Editor, Unity runtime, real Unity IL2CPP build, real binary or real
# asset is used. The adapter parses bounded metadata in memory (no extraction,
# decompilation, disassembly, execution or rewriting) and never opens native
# binaries. Temporary fail-closed case files are created under the system temp
# directory and removed before exit.
# Usage (from repo root): powershell -ExecutionPolicy Bypass -File scripts/unity-il2cpp-audit-e2e.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$rawDir = Join-Path $root "benchmarks\raw\unity-demo-il2cpp-audit"
New-Item -ItemType Directory -Force -Path $rawDir | Out-Null
$resultsDir = Join-Path $root "benchmarks\results"
New-Item -ItemType Directory -Force -Path $resultsDir | Out-Null
$dashboard = Join-Path $resultsDir "unity-il2cpp-audit-dashboard.html"
$fixtureDir = Join-Path $root "fixtures\unity-demo\il2cpp"
$tempRoot = $null

$nrea = Join-Path $root "target\release\nrea.exe"
if (-not (Test-Path $nrea)) {
    Write-Host "== build nrea (release) =="
    & cargo build --release -p nrea-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
}

function Invoke-Capture {
    param(
        [string]$FilePath,
        [string[]]$Arguments,
        [string]$OutFile,
        [int[]]$AllowedExitCodes = @(0)
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = (($Arguments | ForEach-Object {
        if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
    }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdoutText = $proc.StandardOutput.ReadToEnd()
    $stderrText = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    $code = $proc.ExitCode
    $output = (($stdoutText + $stderrText) -split "`r?`n") | Where-Object { $_ -ne "" }
    if ($OutFile) {
        $clean = [string]($output | Out-String)
        if ($root) {
            $clean = $clean -replace [regex]::Escape([string]$root), '<REPO>'
        }
        if ($tempRoot) {
            $clean = $clean -replace [regex]::Escape([string]$tempRoot), '<TEMP>'
        }
        [System.IO.File]::WriteAllText($OutFile, $clean, (New-Object System.Text.UTF8Encoding($false)))
    }
    $output | ForEach-Object { Write-Host "$_" }
    if ($AllowedExitCodes -notcontains $code) {
        throw "$FilePath $($Arguments -join ' ') failed with exit code $code"
    }
    return $code
}

function Get-RuleCounts {
    param($Report)
    $counts = [ordered]@{}
    foreach ($finding in @($Report.findings)) {
        if (-not $counts.Contains($finding.rule_id)) { $counts[$finding.rule_id] = 0 }
        $counts[$finding.rule_id] = [int]$counts[$finding.rule_id] + 1
    }
    return $counts
}

Write-Host "== build synthetic IL2CPP fixtures (idempotence check) =="
$buildScript = "fixtures/unity-demo/il2cpp/build-fixtures.mjs"
& node $buildScript
if ($LASTEXITCODE -ne 0) { throw "build-fixtures.mjs failed with exit code $LASTEXITCODE" }
$fixtureFiles = @(Get-ChildItem -Path $fixtureDir -Recurse -File | Where-Object { $_.Extension -ne ".mjs" -and $_.Name -ne ".gitignore" } | Sort-Object FullName)
$hashBefore = @{}
foreach ($file in $fixtureFiles) {
    $hashBefore[$file.FullName] = (Get-FileHash -Algorithm SHA256 -Path $file.FullName).Hash.ToLowerInvariant()
}
& node $buildScript | Out-Null
if ($LASTEXITCODE -ne 0) { throw "second build-fixtures.mjs failed with exit code $LASTEXITCODE" }
$fixtureRecords = @()
foreach ($file in $fixtureFiles) {
    $hashAfter = (Get-FileHash -Algorithm SHA256 -Path $file.FullName).Hash.ToLowerInvariant()
    if ($hashBefore[$file.FullName] -ne $hashAfter) {
        throw "build-fixtures.mjs is not idempotent for $($file.Name): $($hashBefore[$file.FullName]) != $hashAfter"
    }
    $rel = $file.FullName.Substring($fixtureDir.Length + 1).Replace('\', '/')
    $fixtureRecords += [ordered]@{
        file = $rel
        bytes = $file.Length
        sha256 = $hashAfter
        rebuild_idempotent = $true
    }
    Write-Host "$rel ($($file.Length) bytes) sha256 $hashAfter (rebuild idempotent)"
}

Write-Host "== fixture self-test =="
Invoke-Capture -FilePath "node" -Arguments @("--test", "fixtures/unity-demo/il2cpp/test-fixture.mjs") -OutFile (Join-Path $rawDir "fixture-test.txt") | Out-Null

Write-Host "== adapter tests =="
Invoke-Capture -FilePath "node" -Arguments @("--test", "integrations/unity/scan-il2cpp.test.mjs") -OutFile (Join-Path $rawDir "adapter-test.txt") | Out-Null

$tempPath = [System.IO.Path]::GetTempPath()
$leftoverTestTemp = @(Get-ChildItem -Path $tempPath -Directory -Filter "nrea-il2cpp-test-*" -ErrorAction SilentlyContinue)
if ($leftoverTestTemp.Count -gt 0) {
    throw "adapter tests left temp directories behind: $($leftoverTestTemp.Name -join ', ')"
}

Write-Host "== adapter scan: clean fixture directory (default gate high) =="
$cleanJsonRel = "benchmarks/raw/unity-demo-il2cpp-audit/adapter-clean-scan.json"
$cleanJson = Join-Path $rawDir "adapter-clean-scan.json"
$cleanExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/unity/scan-il2cpp.mjs",
    "fixtures/unity-demo/il2cpp/clean",
    "--json", $cleanJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "adapter-clean-scan-output.txt") -AllowedExitCodes @(0)
if ($cleanExit -ne 0) { throw "expected clean fixture scan exit code 0 at --fail-on high, got $cleanExit" }

Write-Host "== adapter scan: clean fixture directory (policy gate info) =="
$cleanInfoJsonRel = "benchmarks/raw/unity-demo-il2cpp-audit/adapter-clean-gate-info-scan.json"
$cleanInfoJson = Join-Path $rawDir "adapter-clean-gate-info-scan.json"
$cleanInfoExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/unity/scan-il2cpp.mjs",
    "fixtures/unity-demo/il2cpp/clean",
    "--json", $cleanInfoJsonRel,
    "--fail-on", "info"
) -OutFile (Join-Path $rawDir "adapter-clean-gate-info-scan-output.txt") -AllowedExitCodes @(1)
if ($cleanInfoExit -ne 1) { throw "expected clean fixture scan exit code 1 at --fail-on info, got $cleanInfoExit" }

Write-Host "== adapter scan: leaky fixture directory (gate high) =="
$leakyJsonRel = "benchmarks/raw/unity-demo-il2cpp-audit/adapter-leaky-scan.json"
$leakyJson = Join-Path $rawDir "adapter-leaky-scan.json"
$leakyExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/unity/scan-il2cpp.mjs",
    "fixtures/unity-demo/il2cpp/leaky",
    "--json", $leakyJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "adapter-leaky-scan-output.txt") -AllowedExitCodes @(1)
if ($leakyExit -ne 1) { throw "expected leaky fixture scan exit code 1 at --fail-on high, got $leakyExit" }

Write-Host "== adapter scan: fixture parent directory (discovery, gate high) =="
$rootScanJsonRel = "benchmarks/raw/unity-demo-il2cpp-audit/adapter-fixture-root-scan.json"
$rootScanJson = Join-Path $rawDir "adapter-fixture-root-scan.json"
$rootScanExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/unity/scan-il2cpp.mjs",
    "fixtures/unity-demo/il2cpp",
    "--json", $rootScanJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "adapter-fixture-root-scan-output.txt") -AllowedExitCodes @(1)
if ($rootScanExit -ne 1) { throw "expected fixture parent scan exit code 1 at --fail-on high, got $rootScanExit" }

Write-Host "== adapter scan: single clean metadata file =="
$singleJsonRel = "benchmarks/raw/unity-demo-il2cpp-audit/adapter-single-metadata-scan.json"
$singleJson = Join-Path $rawDir "adapter-single-metadata-scan.json"
$singleExit = Invoke-Capture -FilePath "node" -Arguments @(
    "integrations/unity/scan-il2cpp.mjs",
    "fixtures/unity-demo/il2cpp/clean/Demo_Data/il2cpp_data/Metadata/global-metadata.dat",
    "--json", $singleJsonRel,
    "--fail-on", "high"
) -OutFile (Join-Path $rawDir "adapter-single-metadata-scan-output.txt") -AllowedExitCodes @(0)
if ($singleExit -ne 0) { throw "expected single metadata scan exit code 0, got $singleExit" }

Write-Host "== adapter scan: temporary fail-closed cases =="
$tempRoot = Join-Path $tempPath ("nrea-il2cpp-e2e-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $tempRoot | Out-Null
$caseScans = @()
try {
    $cases = @(
        @{ name = "unsupported-version"; file = "unsupported.dat"; json = "adapter-unsupported-version-scan.json"; out = "adapter-unsupported-version-scan-output.txt" },
        @{ name = "corrupt-magic"; file = "corrupt.dat"; json = "adapter-corrupt-magic-scan.json"; out = "adapter-corrupt-magic-scan-output.txt" },
        @{ name = "truncated"; file = "truncated.dat"; json = "adapter-truncated-scan.json"; out = "adapter-truncated-scan-output.txt" }
    )
    foreach ($case in $cases) {
        $caseFile = Join-Path $tempRoot $case.file
        & node $buildScript --emit-case $case.name $caseFile
        if ($LASTEXITCODE -ne 0) { throw "build-fixtures.mjs --emit-case $($case.name) failed with exit code $LASTEXITCODE" }
        $caseJsonRel = "benchmarks/raw/unity-demo-il2cpp-audit/$($case.json)"
        $caseJson = Join-Path $rawDir $case.json
        $caseExit = Invoke-Capture -FilePath "node" -Arguments @(
            "integrations/unity/scan-il2cpp.mjs",
            $caseFile,
            "--json", $caseJsonRel,
            "--fail-on", "high"
        ) -OutFile (Join-Path $rawDir $case.out) -AllowedExitCodes @(1)
        if ($caseExit -ne 1) { throw "expected $($case.name) scan exit code 1 at --fail-on high, got $caseExit" }
        $caseScans += @{ name = $case.name; json = $caseJson }
    }
} finally {
    if ($tempRoot -and (Test-Path $tempRoot)) {
        Remove-Item -Path $tempRoot -Recurse -Force
    }
    $tempRoot = $null
}
$leftoverE2eTemp = @(Get-ChildItem -Path $tempPath -Directory -Filter "nrea-il2cpp-e2e-*" -ErrorAction SilentlyContinue)
if ($leftoverE2eTemp.Count -gt 0) {
    throw "e2e left temp directories behind: $($leftoverE2eTemp.Name -join ', ')"
}

Write-Host "== nrea scan: clean fixture directory =="
$coreJsonRel = "benchmarks/raw/unity-demo-il2cpp-audit/scan-fixture.json"
$coreJson = Join-Path $rawDir "scan-fixture.json"
$coreExit = Invoke-Capture -FilePath $nrea -Arguments @(
    "scan", "fixtures/unity-demo/il2cpp/clean", "--json", $coreJsonRel
) -OutFile (Join-Path $rawDir "core-scan-output.txt") -AllowedExitCodes @(0, 1)

Write-Host "== nrea report: HTML dashboard =="
& $nrea report --input $coreJsonRel --format html --output "benchmarks/results/unity-il2cpp-audit-dashboard.html"
if ($LASTEXITCODE -ne 0) { throw "nrea report failed with exit code $LASTEXITCODE" }

Write-Host "== summary evidence =="
$cleanReport = Get-Content $cleanJson -Raw | ConvertFrom-Json
$cleanInfoReport = Get-Content $cleanInfoJson -Raw | ConvertFrom-Json
$leakyReport = Get-Content $leakyJson -Raw | ConvertFrom-Json
$rootScanReport = Get-Content $rootScanJson -Raw | ConvertFrom-Json
$singleReport = Get-Content $singleJson -Raw | ConvertFrom-Json
$coreReport = Get-Content $coreJson -Raw | ConvertFrom-Json

$cleanMeta = @($cleanReport.metadata)[0]
$cleanLayout = @($cleanReport.layouts)[0]
$leakyMeta = @($leakyReport.metadata)[0]
$leakyLayout = @($leakyReport.layouts)[0]
$singleMeta = @($singleReport.metadata)[0]

$caseSummaries = [ordered]@{}
foreach ($case in $caseScans) {
    $caseReport = Get-Content $case.json -Raw | ConvertFrom-Json
    $caseMeta = @($caseReport.metadata)[0]
    $caseSummaries[$case.name] = [ordered]@{
        target_kind = $caseReport.target_kind
        root_label = $caseReport.root_label
        metadata_path = $caseMeta.path
        metadata_version = $caseMeta.metadata_version
        supported_version = $caseMeta.supported_version
        magic_hex = $caseMeta.magic_hex
        complete = $caseMeta.complete
        limited_reasons = @($caseMeta.limited_reasons)
        error = $caseMeta.error
        findings_total = $caseReport.summary.total
        summary = $caseReport.summary
        findings_by_rule = (Get-RuleCounts $caseReport)
        gate = [ordered]@{ fail_on = "high"; exit_code = 1 }
    }
}

$adapterTestText = Get-Content (Join-Path $rawDir "adapter-test.txt") -Raw
$fixtureTestText = Get-Content (Join-Path $rawDir "fixture-test.txt") -Raw
$adapterPass = [int]([regex]::Match($adapterTestText, 'pass\s+(\d+)').Groups[1].Value)
$adapterFail = [int]([regex]::Match($adapterTestText, 'fail\s+(\d+)').Groups[1].Value)
$fixturePass = [int]([regex]::Match($fixtureTestText, 'pass\s+(\d+)').Groups[1].Value)
$fixtureFail = [int]([regex]::Match($fixtureTestText, 'fail\s+(\d+)').Groups[1].Value)
if ($adapterFail -ne 0 -or $fixtureFail -ne 0) {
    throw "test failures recorded: adapter fail=$adapterFail fixture fail=$fixtureFail"
}

$summary = [ordered]@{
    schema_version = "1.0"
    label = "MEASURED"
    note = "Synthetic Unity IL2CPP metadata/layout fixture; adapter is experimental; no real Unity Editor/runtime IL2CPP build, real GameAssembly binary, real debug symbol or real Unity asset was inspected by this adapter. Fixture metadata and placeholder files are first-party synthetic data."
    generated_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    fixture_files = $fixtureRecords
    fixture_self_test = [ordered]@{ passed = $fixturePass; failed = $fixtureFail; file = "fixtures/unity-demo/il2cpp/test-fixture.mjs" }
    adapter_tests = [ordered]@{ passed = $adapterPass; failed = $adapterFail; file = "integrations/unity/scan-il2cpp.test.mjs" }
    adapter_clean_scan = [ordered]@{
        tool = $cleanReport.tool.name
        version = $cleanReport.tool.version
        experimental = $cleanReport.experimental
        root_label = $cleanReport.root_label
        target_kind = $cleanReport.target_kind
        metadata_files_found = $cleanReport.metadata_files_found
        metadata_files_scanned = $cleanReport.metadata_files_scanned
        metadata = [ordered]@{
            path = $cleanMeta.path
            bytes = $cleanMeta.bytes
            sha256 = $cleanMeta.sha256
            magic_hex = $cleanMeta.magic_hex
            metadata_version = $cleanMeta.metadata_version
            complete = $cleanMeta.complete
            string_count = $cleanMeta.string_count
            string_literal_count = $cleanMeta.string_literal_count
            string_literal_total_bytes = $cleanMeta.string_literal_total_bytes
            image_count = $cleanMeta.image_count
            image_type_count_total = $cleanMeta.image_type_count_total
            image_names_sample = @($cleanMeta.image_names_sample)
            identifier_sample = @($cleanMeta.identifier_sample)
            string_literal_sample = @($cleanMeta.string_literal_sample)
            string_literal_sample_redacted = $cleanMeta.string_literal_sample_redacted
            string_literal_sample_truncated = $cleanMeta.string_literal_sample_truncated
        }
        layout = [ordered]@{
            path = $cleanLayout.path
            complete = $cleanLayout.complete
            native_binaries = @($cleanLayout.native_binaries)
            has_game_assembly = $cleanLayout.has_game_assembly
            has_unity_player = $cleanLayout.has_unity_player
            managed_dll_count = $cleanLayout.managed_dll_count
            debug_symbol_count = $cleanLayout.debug_symbol_count
            debug_symbol_dir_count = $cleanLayout.debug_symbol_dir_count
            source_exposure = $cleanLayout.source_exposure
            il2cpp_resources_present = $cleanLayout.il2cpp_resources_present
            il2cpp_resources_file_count = $cleanLayout.il2cpp_resources_file_count
        }
        findings_total = $cleanReport.summary.total
        summary = $cleanReport.summary
        findings_by_rule = (Get-RuleCounts $cleanReport)
        gate = [ordered]@{ fail_on = "high"; exit_code = $cleanExit }
    }
    adapter_clean_gate_info = [ordered]@{
        findings_total = $cleanInfoReport.summary.total
        summary = $cleanInfoReport.summary
        gate = [ordered]@{ fail_on = "info"; exit_code = $cleanInfoExit }
    }
    adapter_leaky_scan = [ordered]@{
        root_label = $leakyReport.root_label
        metadata_version = $leakyMeta.metadata_version
        metadata_complete = $leakyMeta.complete
        layout = [ordered]@{
            path = $leakyLayout.path
            complete = $leakyLayout.complete
            has_game_assembly = $leakyLayout.has_game_assembly
            managed_dll_count = $leakyLayout.managed_dll_count
            managed_dll_sample = @($leakyLayout.managed_dll_sample)
            debug_symbol_count = $leakyLayout.debug_symbol_count
            debug_symbol_sample = @($leakyLayout.debug_symbol_sample)
            backup_folders = @($leakyLayout.backup_folders)
            il2cpp_output_dirs = @($leakyLayout.il2cpp_output_dirs)
            source_file_count = $leakyLayout.source_file_count
            source_file_sample = @($leakyLayout.source_file_sample)
            source_exposure = $leakyLayout.source_exposure
        }
        findings_total = $leakyReport.summary.total
        summary = $leakyReport.summary
        findings_by_rule = (Get-RuleCounts $leakyReport)
        gate = [ordered]@{ fail_on = "high"; exit_code = $leakyExit }
    }
    adapter_fixture_root_scan = [ordered]@{
        root_label = $rootScanReport.root_label
        metadata_files_found = $rootScanReport.metadata_files_found
        metadata_files_scanned = $rootScanReport.metadata_files_scanned
        layouts = @($rootScanReport.layouts | ForEach-Object { $_.path })
        metadata_paths = @($rootScanReport.metadata | ForEach-Object { $_.path })
        findings_total = $rootScanReport.summary.total
        summary = $rootScanReport.summary
        findings_by_rule = (Get-RuleCounts $rootScanReport)
        gate = [ordered]@{ fail_on = "high"; exit_code = $rootScanExit }
    }
    adapter_single_metadata = [ordered]@{
        target_kind = $singleReport.target_kind
        root_label = $singleReport.root_label
        metadata_path = $singleMeta.path
        metadata_version = $singleMeta.metadata_version
        layouts_count = @($singleReport.layouts).Count
        layout_not_inspected_note = [bool](@($singleReport.notes | Where-Object { $_ -match 'release layout .* not inspected' }).Count -gt 0)
        findings_total = $singleReport.summary.total
        summary = $singleReport.summary
        findings_by_rule = (Get-RuleCounts $singleReport)
        gate = [ordered]@{ fail_on = "high"; exit_code = $singleExit }
    }
    adapter_fail_closed_cases = $caseSummaries
    core_scan_fixture_dir = [ordered]@{
        tool = $coreReport.tool.name
        version = $coreReport.tool.version
        profile = $coreReport.profile
        root_label = $coreReport.root_label
        files_scanned = $coreReport.files_scanned
        total_bytes = $coreReport.total_bytes
        findings_total = $coreReport.summary.total
        summary = $coreReport.summary
        findings_by_rule = (Get-RuleCounts $coreReport)
        exit_code = $coreExit
    }
    temp_dirs = "adapter tests remove their nrea-il2cpp-test-* temp dirs; e2e creates one nrea-il2cpp-e2e-* temp dir for fail-closed cases and removes it before exit; leftover nrea-il2cpp-test-* after tests: 0; leftover nrea-il2cpp-e2e-* after cleanup: 0"
}
$summaryPath = Join-Path $rawDir "summary.json"
[System.IO.File]::WriteAllText($summaryPath, (($summary | ConvertTo-Json -Depth 12) + "`n"), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "adapter clean findings: $($cleanReport.summary.total) (high $($cleanReport.summary.high), medium $($cleanReport.summary.medium), low $($cleanReport.summary.low), info $($cleanReport.summary.info))"
Write-Host "adapter leaky findings: $($leakyReport.summary.total) (high $($leakyReport.summary.high), medium $($leakyReport.summary.medium), info $($leakyReport.summary.info))"
Write-Host "adapter fail-closed cases: $($caseScans.Count) (all exit 1 with NREA-IL2CPP-004 high)"
Write-Host "adapter tests passed: $adapterPass (failed $adapterFail); fixture tests passed: $fixturePass (failed $fixtureFail)"
Write-Host "core findings on clean fixture dir: $($coreReport.summary.total) (high $($coreReport.summary.high), medium $($coreReport.summary.medium), low $($coreReport.summary.low), info $($coreReport.summary.info))"

Write-Host "== raw evidence path hygiene =="
$userPathPattern = '(?i)C:[\\/]+Users[\\/]+(?!Public\b)[A-Za-z0-9._-]+[\\/]'
$anyDrivePath = '(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/]'
$evidenceFiles = @(Get-ChildItem -Path $rawDir -File) + @(Get-Item -Path $dashboard)
$badFiles = @()
foreach ($file in $evidenceFiles) {
    $content = Get-Content -Path $file.FullName -Raw
    if ($content -match $userPathPattern) { $badFiles += $file.Name }
    if ($content -match $anyDrivePath) { $badFiles += "$($file.Name) (drive path)" }
    if ($tempRoot -and $content.Contains($tempRoot)) { $badFiles += "$($file.Name) (temp path)" }
    if ($content.Contains($root)) { $badFiles += "$($file.Name) (repo path)" }
    if ([regex]::Matches($content, [regex]::Escape("<TEMP>")).Count -gt 20) { $badFiles += "$($file.Name) (garbled temp scrub)" }
}
if ($badFiles.Count -gt 0) {
    throw "evidence contains local absolute/temp paths: $($badFiles -join ', ')"
}
Write-Host "no absolute/temp/repo paths in evidence ($($evidenceFiles.Count) files)"
Write-Host "== unity il2cpp audit e2e done =="
