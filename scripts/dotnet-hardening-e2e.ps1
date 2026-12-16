# End-to-end measurement of .NET deployment/build hardening on fixtures/dotnet-demo.
# Builds baseline + single-file + trimmed + Native AOT variants via build-hardening.ps1,
# runs functional self-tests, measures size/files/startup/memory/metadata exposure,
# runs nrea scan/compare/protect/verify, writes raw evidence under
# benchmarks/raw/dotnet-demo-hardening/ and a dashboard under benchmarks/results/.
#
# No paid services or network calls are required. Outputs are git-ignored (artifacts/).
# Usage (from repo root):
#   powershell -ExecutionPolicy Bypass -File scripts/dotnet-hardening-e2e.ps1
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$raw = Join-Path $root 'benchmarks\raw\dotnet-demo-hardening'
$resultsDir = Join-Path $root 'benchmarks\results'
$dashboard = Join-Path $resultsDir 'dotnet-demo-hardening-dashboard.html'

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

# Ensure release nrea binary exists.
$nrea = Join-Path $root 'target\release\nrea.exe'
if (-not (Test-Path $nrea)) {
    Write-Host '== building nrea (release) =='
    & cargo build --release -p nrea-cli
    if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
}

if (Test-Path $raw) { Remove-Item -Recurse -Force $raw }
New-Item -ItemType Directory -Force -Path $raw, $resultsDir | Out-Null

$work = Join-Path $env:TEMP ('nrea-dotnet-hardening-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $work | Out-Null

try {
    # -------- baseline build --------
    Write-Host '== building baseline (fixtures/dotnet-demo/build.ps1) =='
    & powershell -NoProfile -ExecutionPolicy Bypass -File 'fixtures\dotnet-demo\build.ps1' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'baseline dotnet fixture build failed' }
    $baselineDir = Join-Path $root 'fixtures\dotnet-demo\artifacts\release'

    # -------- hardening variants build --------
    Write-Host '== building hardening variants =='
    $buildReportPath = Join-Path $root 'fixtures\dotnet-demo\artifacts\hardening-build-report.json'
    & powershell -NoProfile -ExecutionPolicy Bypass -File 'fixtures\dotnet-demo\build-hardening.ps1' -NreaExe $nrea -ReportPath $buildReportPath
    if ($LASTEXITCODE -ne 0) { throw 'build-hardening.ps1 failed' }
    if (-not (Test-Path $buildReportPath)) { throw 'hardening build report missing' }
    $buildReport = Get-Content $buildReportPath -Raw | ConvertFrom-Json
    Copy-Item $buildReportPath (Join-Path $raw 'build-variants.json') -Force

    $nameMap = @{
        'hardened-singlefile' = 'singlefile'
        'hardened-trimmed' = 'trimmed'
        'hardened-aot' = 'aot'
    }
    $variantDefs = @()
    $variantDefs += @{
        Name = 'baseline'
        Dir = $baselineDir
        Exe = Join-Path $baselineDir 'Nrea.Demo.exe'
        Valid = $true
        PublishExit = 0
        PublishError = ''
        Description = 'Default framework-dependent Release publish (PDB kept)'
        PublishArgs = @('dotnet', 'publish', '-c', 'Release', '-o', 'artifacts/release', '--nologo')
    }
    foreach ($bv in $buildReport.variants) {
        $label = $nameMap[$bv.name]
        if (-not $label) { $label = $bv.name }
        $dir = Join-Path $root ($bv.output_dir -replace '/', '\')
        $variantDefs += @{
            Name = $label
            Dir = $dir
            Exe = Join-Path $dir 'Nrea.Demo.exe'
            Valid = [bool]$bv.valid
            PublishExit = [int]$bv.publish_exit_code
            PublishError = [string]$bv.publish_error
            Description = [string]$bv.description
            PublishArgs = @($bv.publish_args)
        }
    }

    $measurements = @()
    foreach ($vd in $variantDefs) {
        $name = $vd.Name
        Write-Host "== measuring $name =="
        $dir = $vd.Dir
        $exe = $vd.Exe
        $m = @{
            name = $name
            description = $vd.Description
            output_dir = ('fixtures/dotnet-demo/artifacts/' + (Split-Path -Leaf $dir))
            publish_args = $vd.PublishArgs
            publish_exit_code = $vd.PublishExit
            publish_error = $vd.PublishError
            valid = $false
        }

        if (-not $vd.Valid -or -not (Test-Path $exe)) {
            $m.valid = $false
            $m.failure_reason = 'publish failed or executable missing; excluded from protection claims'
            $measurements += $m
            continue
        }

        # Functional self-test (fresh run).
        $st = Invoke-Capture -Exe $exe -CmdArgs @('--self-test') -WorkingDirectory $root
        $functionalFile = "functional-$name.txt"
        Write-Utf8NoBom -Path (Join-Path $raw $functionalFile) -Text ($st.Output + "`n")
        $m.self_test = @{
            exit_code = $st.ExitCode
            output = $st.Output
            evidence = $functionalFile
        }
        $m.valid = ($st.ExitCode -eq 0)

        # Artifact file count / bytes.
        $measure = Measure-Directory -Path $dir
        $m.artifact = @{
            files = $measure.Files
            bytes = $measure.Bytes
            exe_bytes = (Get-Item $exe).Length
            evidence = "build-variants.json"
        }

        # Metadata plaintext exposure analysis.
        $dll = Join-Path $dir 'Nrea.Demo.dll'
        if (Test-Path $dll) { $metaSource = $dll } else { $metaSource = $exe }
        $metaOut = Join-Path $raw "metadata-$name.json"
        & python 'scripts\analyze-dotnet-metadata.py' $metaSource --out $metaOut | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "metadata analysis failed for $name" }
        $meta = Get-Content $metaOut -Raw | ConvertFrom-Json
        $m.metadata = @{
            file = $meta.file
            size_bytes = $meta.size_bytes
            printable_strings_ge4 = $meta.printable_strings_ge4
            known_identifiers_found_count = @($meta.known_identifiers_found).Count
            known_identifiers_hits = $meta.known_identifiers_hits
            known_constants_found = @($meta.known_constants_found)
            known_constants_hits = $meta.known_constants_hits
            evidence = "metadata-$name.json"
        }

        if ($m.valid) {
            # Runtime + memory benchmark (10 runs).
            $benchOut = Join-Path $raw "benchmark-$name.json"
            $cmd = "`"$exe`" --self-test"
            $null = Invoke-Nrea -NreaExe $nrea -NreaArgs @('benchmark', $dir, '--command', $cmd, '--runs', '10', '--json', $benchOut)
            $bench = Get-Content $benchOut -Raw | ConvertFrom-Json
            $m.benchmark = @{
                runs = $bench.functional.runs
                passed = $bench.functional.passed
                failed = $bench.functional.failed
                min_ms = $bench.functional.min_ms
                median_ms = $bench.functional.median_ms
                max_ms = $bench.functional.max_ms
                memory_peak_kb = $bench.memory_peak_kb
                artifact_files_reported = $bench.artifact_files
                artifact_bytes_reported = $bench.artifact_bytes
                evidence = "benchmark-$name.json"
            }

            # Exposure scan on the raw publish output.
            $scanRawOut = Join-Path $raw "scan-$name.json"
            $scanRawCode = Invoke-Nrea -NreaExe $nrea -NreaArgs @('scan', $dir, '--json', $scanRawOut) -AllowGate
            $scanRaw = Get-Content $scanRawOut -Raw | ConvertFrom-Json
            $m.scan_raw = @{
                exit_code = $scanRawCode
                files_scanned = $scanRaw.files_scanned
                total_bytes = $scanRaw.total_bytes
                findings_total = $scanRaw.summary.total
                evidence = "scan-$name.json"
            }

            # Stage protected copy (manifest) and verify it.
            $protDir = Join-Path $work "$name-protected"
            $privDir = Join-Path $work "$name-private"
            $protOut = Join-Path $raw "protect-$name.json"
            $protCode = Invoke-Nrea -NreaExe $nrea -NreaArgs @('protect', $dir, '--output', $protDir, '--private-dir', $privDir, '--json', $protOut) -AllowGate
            $verifyOut = Join-Path $raw "verify-$name.json"
            $verifyCode = Invoke-Nrea -NreaExe $nrea -NreaArgs @('verify', $protDir, '--json', $verifyOut)
            $verify = Get-Content $verifyOut -Raw | ConvertFrom-Json
            $m.protect = @{ exit_code = $protCode; evidence = "protect-$name.json" }
            $m.verify = @{
                exit_code = $verifyCode
                ok = [bool]$verify.ok
                manifest_present = [bool]$verify.manifest_present
                files_expected = $verify.files_expected
                files_verified = $verify.files_verified
                evidence = "verify-$name.json"
            }

            # Scan of the staged protected copy (used as dashboard input).
            $scanProtOut = Join-Path $raw "scan-protected-$name.json"
            $scanProtCode = Invoke-Nrea -NreaExe $nrea -NreaArgs @('scan', $protDir, '--json', $scanProtOut) -AllowGate
            $scanProt = Get-Content $scanProtOut -Raw | ConvertFrom-Json
            $m.scan_protected = @{
                exit_code = $scanProtCode
                findings_total = $scanProt.summary.total
                evidence = "scan-protected-$name.json"
            }

            # Compare baseline vs variant.
            if ($name -ne 'baseline') {
                $cmpOut = Join-Path $raw "compare-$name.json"
                $null = Invoke-Nrea -NreaExe $nrea -NreaArgs @('compare', $baselineDir, $dir, '--json', $cmpOut)
                $m.compare = @{ evidence = "compare-$name.json" }
            }
        }
        else {
            $m.failure_reason = 'self-test failed; excluded from protection claims'
        }
        $measurements += $m
    }

    # Toolchain / environment metadata.
    $dotnetVer = Invoke-Capture -Exe 'dotnet' -CmdArgs @('--version')
    $nreaVer = Invoke-Capture -Exe $nrea -CmdArgs @('--version')
    $clOnPath = (Get-Command cl.exe -ErrorAction SilentlyContinue) -ne $null
    $osDesc = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription

    $validNames = @($measurements | Where-Object { $_.valid } | ForEach-Object { $_.name })
    $primary = 'baseline'
    foreach ($pref in @('aot', 'trimmed', 'singlefile')) {
        if ($validNames -contains $pref) { $primary = $pref; break }
    }

    $obfCompat = @()
    foreach ($oc in $buildReport.obfuscar_compat) {
        $obfCompat += @{
            source_dir = $oc.source_dir
            target = $oc.target
            exit_code = $oc.exit_code
            compatible = $oc.compatible
            output = $oc.output
        }
    }

    $summary = @{
        schema_version = '1.0'
        fixture = 'fixtures/dotnet-demo'
        generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        toolchain = @{
            dotnet_version = $dotnetVer.Output.Trim()
            nrea_version = $nreaVer.Output.Trim()
            os = $osDesc
            cl_exe_on_path = $clOnPath
        }
        primary_variant = $primary
        dashboard = 'benchmarks/results/dotnet-demo-hardening-dashboard.html'
        variants = $measurements
        obfuscar_compat = $obfCompat
        notes = @(
            'MEASURED on the recorded toolchain; wall-clock timings vary with machine load.',
            'Peak memory is sampled peak working set from nrea benchmark.',
            'Plaintext identifier/constant counts come from scripts/analyze-dotnet-metadata.py (ASCII string scan; not a decompiler).',
            'Only variants whose publish succeeded and whose --self-test exited 0 are marked valid and used for protection claims.',
            'Single-file/trimmed/Native AOT are deployment and compilation hardening, not obfuscation; managed logic remains inspectable where IL remains.'
        )
    }
    $measurementsPath = Join-Path $raw 'measurements.json'
    Write-Utf8NoBom -Path $measurementsPath -Text (($summary | ConvertTo-Json -Depth 14) + "`n")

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

    # Dashboard via nrea report (primary hardened variant if available).
    $reportArgs = @(
        'report',
        '--input', (Join-Path $raw "scan-protected-$primary.json"),
        '--format', 'html',
        '--output', $dashboard,
        '--protect', (Join-Path $raw "protect-$primary.json"),
        '--verify', (Join-Path $raw "verify-$primary.json"),
        '--benchmark', (Join-Path $raw "benchmark-$primary.json")
    )
    if ($primary -ne 'baseline') {
        $reportArgs += @('--compare', (Join-Path $raw "compare-$primary.json"))
    }
    $null = Invoke-Nrea -NreaExe $nrea -NreaArgs $reportArgs

    # Scrub dashboard too, in case the renderer embedded any absolute path.
    $html = [System.IO.File]::ReadAllText($dashboard)
    $htmlScrubbed = Scrub-Text -Text $html
    if ($htmlScrubbed -ne $html) {
        Write-Utf8NoBom -Path $dashboard -Text $htmlScrubbed
    }

    Write-Host "== dotnet hardening e2e done: primary=$primary =="
}
finally {
    if (Test-Path $work) { Remove-Item -Recurse -Force $work }
}
