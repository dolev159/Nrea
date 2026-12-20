# NREA verification harness (Windows PowerShell 5+ / PowerShell 7).
#
# Runs the mandatory quality gates plus deterministic Python/Node adapter and
# fixture tests, collects every failure instead of stopping at the first one,
# and prints a summary table. Exit code is 0 only when no step failed.
#
# Usage (from the repository root):
#   powershell -ExecutionPolicy Bypass -File scripts/verify-all.ps1
#   powershell -ExecutionPolicy Bypass -File scripts/verify-all.ps1 -SkipBuild
#   powershell -ExecutionPolicy Bypass -File scripts/verify-all.ps1 -RunE2E
#
# Behaviour:
#   - Mandatory core gates fail if a required tool, script, or test file is missing.
#   - Node adapter/fixture tests are skipped with a clear SKIP note when node is
#     absent or an optional test/fixture path is not present in the checkout.
#   - E2E scripts are opt-in (-RunE2E); they write evidence under benchmarks/raw
#     and benchmarks/results, so they are not run by default.
#   - Native commands are captured with System.Diagnostics.Process so their exact
#     exit code is authoritative. (Windows PowerShell 5 turns redirected native
#     stderr into ErrorRecords; that must never turn a successful cargo/clippy run
#     into a failure.) $ErrorActionPreference stays 'Continue' around commands.
#   - Each step's output is written to a temporary log under $env:TEMP; only a
#     tail is printed on failure. The temporary log directory is removed at exit.
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [switch]$RunE2E
)

$ErrorActionPreference = 'Continue'

$script:RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$script:Results = New-Object System.Collections.ArrayList
$script:StepCounter = 0

if ($env:TEMP) {
    $tempBase = $env:TEMP
} elseif ($env:TMPDIR) {
    $tempBase = $env:TMPDIR
} else {
    $tempBase = [System.IO.Path]::GetTempPath()
}
$script:LogDir = Join-Path $tempBase ('nrea-verify-all-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $script:LogDir | Out-Null

Set-Location -LiteralPath $script:RepoRoot

function ConvertTo-ProcessArgument {
    param([string]$Value)
    if ($null -eq $Value -or $Value.Length -eq 0) { return '""' }
    if ($Value -notmatch '[\s"]') { return $Value }
    $bs = [char]92
    $quote = [char]34
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append($quote)
    $backslashes = 0
    for ($i = 0; $i -lt $Value.Length; $i++) {
        $ch = $Value[$i]
        if ($ch -eq $bs) {
            $backslashes += 1
        } elseif ($ch -eq $quote) {
            if ($backslashes -gt 0) {
                [void]$sb.Append($bs, ($backslashes * 2 + 1))
            } else {
                [void]$sb.Append($bs)
            }
            [void]$sb.Append($quote)
            $backslashes = 0
        } else {
            if ($backslashes -gt 0) {
                [void]$sb.Append($bs, $backslashes)
                $backslashes = 0
            }
            [void]$sb.Append($ch)
        }
    }
    if ($backslashes -gt 0) {
        [void]$sb.Append($bs, ($backslashes * 2))
    }
    [void]$sb.Append($quote)
    return $sb.ToString()
}

function Invoke-Captured {
    param(
        [string]$FilePath,
        [string[]]$Arguments,
        [string]$WorkingDirectory
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $quoted = @()
    if ($Arguments) {
        foreach ($a in $Arguments) {
            $quoted += (ConvertTo-ProcessArgument $a)
        }
    }
    $psi.Arguments = ($quoted -join ' ')
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    try {
        [void]$proc.Start()
    } catch {
        $msg = $_.Exception.Message
        try { $proc.Dispose() } catch { }
        return [pscustomobject]@{
            ExitCode = 127
            StdOut = ''
            StdErr = ('failed to start ' + $FilePath + ': ' + $msg)
        }
    }
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $stdout = ''
    $stderr = ''
    try { $stdout = [string]$outTask.Result } catch { $stdout = '' }
    try { $stderr = [string]$errTask.Result } catch { $stderr = '' }
    $code = $proc.ExitCode
    $proc.Dispose()
    return [pscustomobject]@{
        ExitCode = $code
        StdOut = $stdout
        StdErr = $stderr
    }
}

function Find-Executable {
    param([string[]]$Candidates)
    foreach ($c in $Candidates) {
        $cmd = Get-Command $c -ErrorAction SilentlyContinue
        if ($cmd) {
            if ($cmd.Path) { return [string]$cmd.Path }
            if ($cmd.Source) { return [string]$cmd.Source }
        }
    }
    return $null
}

function Add-Section {
    param([string]$Title)
    Write-Host ''
    Write-Host ('=== ' + $Title + ' ===') -ForegroundColor White
}

function Add-Skip {
    param(
        [string]$Name,
        [string]$Reason
    )
    $script:StepCounter += 1
    $idx = $script:StepCounter
    Write-Host ''
    Write-Host ("[$idx] $Name") -ForegroundColor DarkGray
    Write-Host ("    SKIP: $Reason") -ForegroundColor Yellow
    [void]$script:Results.Add([pscustomobject]@{
        Index = $idx
        Name = $Name
        Status = 'SKIP'
        Seconds = 0.0
        Note = $Reason
    })
}

function Add-Fail {
    param(
        [string]$Name,
        [string]$Reason
    )
    $script:StepCounter += 1
    $idx = $script:StepCounter
    Write-Host ''
    Write-Host ("[$idx] $Name") -ForegroundColor Red
    Write-Host ("    FAIL: $Reason") -ForegroundColor Red
    [void]$script:Results.Add([pscustomobject]@{
        Index = $idx
        Name = $Name
        Status = 'FAIL'
        Seconds = 0.0
        Note = $Reason
    })
}

function Show-LogTail {
    param(
        [string]$LogPath,
        [int]$Lines = 40
    )
    if (-not (Test-Path -LiteralPath $LogPath)) { return }
    $all = @(Get-Content -LiteralPath $LogPath -ErrorAction SilentlyContinue)
    if ($all.Count -eq 0) {
        Write-Host '    (no output captured)' -ForegroundColor DarkYellow
        return
    }
    $start = [Math]::Max(0, $all.Count - $Lines)
    if ($all.Count -gt $Lines) {
        Write-Host ("    --- last {0} of {1} lines ---" -f ($all.Count - $start), $all.Count) -ForegroundColor DarkYellow
    } else {
        Write-Host ("    --- output ({0} lines) ---" -f $all.Count) -ForegroundColor DarkYellow
    }
    for ($i = $start; $i -lt $all.Count; $i++) {
        Write-Host ('    | ' + [string]$all[$i])
    }
}

function Invoke-Step {
    param(
        [string]$Name,
        [string]$FilePath,
        [string[]]$Arguments = @(),
        [string]$Display
    )
    $script:StepCounter += 1
    $idx = $script:StepCounter
    $logPath = Join-Path $script:LogDir ('{0:00}.log' -f $idx)

    Write-Host ''
    Write-Host ("[$idx] $Name") -ForegroundColor Cyan
    Write-Host ("    `$ $Display")

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $res = $null
    try {
        $res = Invoke-Captured -FilePath $FilePath -Arguments $Arguments -WorkingDirectory $script:RepoRoot
    } catch {
        $res = [pscustomobject]@{
            ExitCode = 127
            StdOut = ''
            StdErr = $_.Exception.Message
        }
    } finally {
        $ErrorActionPreference = $prevEap
    }
    $sw.Stop()
    $secs = [math]::Round($sw.Elapsed.TotalSeconds, 1)

    $logText = ''
    if ($res.StdOut) { $logText += [string]$res.StdOut }
    if ($res.StdErr) {
        if ($logText.Length -gt 0 -and -not $logText.EndsWith("`n")) { $logText += "`n" }
        $logText += [string]$res.StdErr
    }
    try {
        [System.IO.File]::WriteAllText($logPath, $logText, (New-Object System.Text.UTF8Encoding($false)))
    } catch { }

    if ($res.ExitCode -eq 0) {
        Write-Host ("    PASS ({0}s)" -f $secs) -ForegroundColor Green
        [void]$script:Results.Add([pscustomobject]@{
            Index = $idx
            Name = $Name
            Status = 'PASS'
            Seconds = $secs
            Note = ''
        })
    } else {
        Write-Host ("    FAIL (exit code {0}, {1}s)" -f $res.ExitCode, $secs) -ForegroundColor Red
        Show-LogTail -LogPath $logPath -Lines 40
        [void]$script:Results.Add([pscustomobject]@{
            Index = $idx
            Name = $Name
            Status = 'FAIL'
            Seconds = $secs
            Note = ('exit code ' + $res.ExitCode)
        })
    }
}

$totalWatch = [System.Diagnostics.Stopwatch]::StartNew()
$exitCode = 1

try {
    $cargoExe = Find-Executable @('cargo')
    $pythonExe = Find-Executable @('python', 'python3')
    $nodeExe = Find-Executable @('node')
    $pythonLabel = 'python'
    if ($pythonExe) {
        $pythonLabel = [System.IO.Path]::GetFileNameWithoutExtension($pythonExe)
        if (-not $pythonLabel) { $pythonLabel = 'python' }
    }

    # ------------------------------------------------------------------
    # 1-4) Rust quality gates and release build (mandatory)
    # ------------------------------------------------------------------
    Add-Section 'Core quality gates (mandatory)'
    if (-not $cargoExe) {
        Add-Fail 'cargo fmt --all -- --check' 'cargo not found on PATH'
        Add-Fail 'cargo clippy --workspace --all-targets -- -D warnings' 'cargo not found on PATH'
        Add-Fail 'cargo test --workspace' 'cargo not found on PATH'
        if ($SkipBuild) {
            Add-Skip 'cargo build --release -p nrea-cli' 'skipped by -SkipBuild'
        } else {
            Add-Fail 'cargo build --release -p nrea-cli' 'cargo not found on PATH'
        }
    } else {
        Invoke-Step -Name 'cargo fmt --all -- --check' -FilePath $cargoExe `
            -Arguments @('fmt', '--all', '--', '--check') `
            -Display 'cargo fmt --all -- --check'
        Invoke-Step -Name 'cargo clippy --workspace --all-targets -- -D warnings' -FilePath $cargoExe `
            -Arguments @('clippy', '--workspace', '--all-targets', '--', '-D', 'warnings') `
            -Display 'cargo clippy --workspace --all-targets -- -D warnings'
        Invoke-Step -Name 'cargo test --workspace' -FilePath $cargoExe `
            -Arguments @('test', '--workspace') `
            -Display 'cargo test --workspace'
        if ($SkipBuild) {
            Add-Skip 'cargo build --release -p nrea-cli' 'skipped by -SkipBuild'
        } else {
            Invoke-Step -Name 'cargo build --release -p nrea-cli' -FilePath $cargoExe `
                -Arguments @('build', '--release', '-p', 'nrea-cli') `
                -Display 'cargo build --release -p nrea-cli'
        }
    }

    # ------------------------------------------------------------------
    # 5-7) Secret scan, schema validation and docs link check (mandatory)
    # ------------------------------------------------------------------
    Add-Section 'Repository hygiene, schema validation and docs links (mandatory)'
    $secretScript = Join-Path $script:RepoRoot 'tools/secret_scan.py'
    $schemaScript = Join-Path $script:RepoRoot 'scripts/validate-schemas.py'
    $linksScript = Join-Path $script:RepoRoot 'scripts/check-docs-links.py'
    if (-not $pythonExe) {
        Add-Fail 'secret scan (tools/secret_scan.py --worktree)' 'python not found on PATH'
        Add-Fail 'schema validation (scripts/validate-schemas.py)' 'python not found on PATH'
        Add-Fail 'docs link check (scripts/check-docs-links.py)' 'python not found on PATH'
    } else {
        if (Test-Path -LiteralPath $secretScript) {
            Invoke-Step -Name 'secret scan (tools/secret_scan.py --worktree)' -FilePath $pythonExe `
                -Arguments @('tools/secret_scan.py', '--worktree') `
                -Display ($pythonLabel + ' tools/secret_scan.py --worktree')
            Invoke-Step -Name 'secret scan (tools/secret_scan.py --rev HEAD)' -FilePath $pythonExe `
                -Arguments @('tools/secret_scan.py', '--rev', 'HEAD') `
                -Display ($pythonLabel + ' tools/secret_scan.py --rev HEAD')
        } else {
            Add-Fail 'secret scan (tools/secret_scan.py --worktree)' 'missing tools/secret_scan.py'
        }
        if (Test-Path -LiteralPath $schemaScript) {
            Invoke-Step -Name 'schema validation (scripts/validate-schemas.py)' -FilePath $pythonExe `
                -Arguments @('scripts/validate-schemas.py') `
                -Display ($pythonLabel + ' scripts/validate-schemas.py')
        } else {
            Add-Fail 'schema validation (scripts/validate-schemas.py)' 'missing scripts/validate-schemas.py'
        }
        if (Test-Path -LiteralPath $linksScript) {
            Invoke-Step -Name 'docs link check (scripts/check-docs-links.py)' -FilePath $pythonExe `
                -Arguments @('scripts/check-docs-links.py') `
                -Display ($pythonLabel + ' scripts/check-docs-links.py')
        } else {
            Add-Fail 'docs link check (scripts/check-docs-links.py)' 'missing scripts/check-docs-links.py'
        }
    }

    # ------------------------------------------------------------------
    # 7) Python test suites
    # ------------------------------------------------------------------
    Add-Section 'Python test suites'
    $pythonSteps = @(
        @{ Name = 'python test: integrations/electron/test_verify_asar.py'; Script = 'integrations/electron/test_verify_asar.py'; Args = @('integrations/electron/test_verify_asar.py'); Optional = $false },
        @{ Name = 'python test: scripts/test_run_ai_benchmark.py'; Script = 'scripts/test_run_ai_benchmark.py'; Args = @('scripts/test_run_ai_benchmark.py'); Optional = $false },
        @{ Name = 'python test: scripts/test_summarize_ai_runs.py'; Script = 'scripts/test_summarize_ai_runs.py'; Args = @('scripts/test_summarize_ai_runs.py'); Optional = $true },
        @{ Name = 'python test: scripts/test_offline_eval.py'; Script = 'scripts/test_offline_eval.py'; Args = @('scripts/test_offline_eval.py'); Optional = $true },
        @{ Name = 'python test: scripts/test_detection_metrics.py'; Script = 'scripts/test_detection_metrics.py'; Args = @('scripts/test_detection_metrics.py'); Optional = $true },
        @{ Name = 'python test: scripts/test_release_metadata.py'; Script = 'scripts/test_release_metadata.py'; Args = @('scripts/test_release_metadata.py'); Optional = $true },
        @{ Name = 'version consistency guard'; Script = 'scripts/check-version-consistency.py'; Args = @('scripts/check-version-consistency.py'); Optional = $false },
        @{ Name = 'python test: scripts/test_version_consistency.py'; Script = 'scripts/test_version_consistency.py'; Args = @('scripts/test_version_consistency.py'); Optional = $false },
        @{ Name = 'python test: scripts/test_installer_lifecycle.py'; Script = 'scripts/test_installer_lifecycle.py'; Args = @('scripts/test_installer_lifecycle.py'); Optional = $false },
        @{ Name = 'workflow hardening'; Script = 'scripts/check-workflow-hardening.py'; Args = @('scripts/check-workflow-hardening.py'); Optional = $false },
        @{ Name = 'license compatibility'; Script = 'scripts/check-license-compat.py'; Args = @('scripts/check-license-compat.py'); Optional = $false },
        @{ Name = 'python test: scripts/test_release_provenance.py'; Script = 'scripts/test_release_provenance.py'; Args = @('scripts/test_release_provenance.py'); Optional = $false },
@{ Name = 'python test: scripts/test_release_ledger.py'; Script = 'scripts/test_release_ledger.py'; Args = @('scripts/test_release_ledger.py'); Optional = $true },
@{ Name = 'python test: scripts/test_release_workflow.py'; Script = 'scripts/test_release_workflow.py'; Args = @('scripts/test_release_workflow.py'); Optional = $true },
        @{ Name = 'python test: scripts/test_signed_desktop.py'; Script = 'scripts/test_signed_desktop.py'; Args = @('scripts/test_signed_desktop.py'); Optional = $true },
        @{ Name = 'python test: scripts/test_install_signed.py'; Script = 'scripts/test_install_signed.py'; Args = @('scripts/test_install_signed.py'); Optional = $true },
        @{ Name = 'README evidence card check'; Script = 'scripts/render-readme-card.py'; Args = @('scripts/render-readme-card.py', '--check'); Optional = $true },
        @{ Name = 'python test: integrations/react-native/test_check_hermes.py'; Script = 'integrations/react-native/test_check_hermes.py'; Args = @('integrations/react-native/test_check_hermes.py'); Optional = $false },
        @{ Name = 'python test: scripts/test_check_docs_links.py'; Script = 'scripts/test_check_docs_links.py'; Args = @('scripts/test_check_docs_links.py'); Optional = $true },
        @{ Name = 'python test: scripts/test_dotnet_reconstruct_prep.py'; Script = 'scripts/test_dotnet_reconstruct_prep.py'; Args = @('scripts/test_dotnet_reconstruct_prep.py'); Optional = $false },
        @{ Name = 'python test: scripts/test_java_reconstruct_prep.py'; Script = 'scripts/test_java_reconstruct_prep.py'; Args = @('scripts/test_java_reconstruct_prep.py'); Optional = $true },
        @{ Name = 'python test: integrations/python/test_verify_wheel.py'; Script = 'integrations/python/test_verify_wheel.py'; Args = @('integrations/python/test_verify_wheel.py'); Optional = $false },
        @{ Name = 'python test: integrations/python/test_verify_zipapp.py'; Script = 'integrations/python/test_verify_zipapp.py'; Args = @('integrations/python/test_verify_zipapp.py'); Optional = $false },
        @{ Name = 'python test: benchmarks/human/test_human_harness.py'; Script = 'benchmarks/human/test_human_harness.py'; Args = @('benchmarks/human/test_human_harness.py'); Optional = $false },
        @{ Name = 'python test: integrations/npm/test_check_pack.py'; Script = 'integrations/npm/test_check_pack.py'; Args = @('integrations/npm/test_check_pack.py'); Optional = $false },
        @{ Name = 'python test: scripts/human-benchmark.py --self-test'; Script = 'scripts/human-benchmark.py'; Args = @('scripts/human-benchmark.py', '--self-test'); Optional = $false }
    )
    foreach ($pt in $pythonSteps) {
        $full = Join-Path $script:RepoRoot $pt.Script
        if (-not (Test-Path -LiteralPath $full)) {
            if ($pt.Optional) {
                Add-Skip $pt.Name ('missing ' + $pt.Script + ' (optional)')
            } else {
                Add-Fail $pt.Name ('missing ' + $pt.Script)
            }
            continue
        }
        if (-not $pythonExe) {
            Add-Fail $pt.Name 'python not found on PATH'
            continue
        }
        Invoke-Step -Name $pt.Name -FilePath $pythonExe -Arguments $pt.Args `
            -Display ($pythonLabel + ' ' + ($pt.Args -join ' '))
    }

    # ------------------------------------------------------------------
    # 8) Node adapter/fixture tests (optional toolchain/paths)
    # ------------------------------------------------------------------
    Add-Section 'Node adapter and fixture tests (optional toolchain)'
    if (-not $nodeExe) {
        Add-Skip 'node test suites' 'node not found on PATH (optional; skipped)'
    } else {
        $nodeTests = @(
            @{ Name = 'node test: integrations/electron/scan-asar.test.mjs'; Args = @('--test', 'integrations/electron/scan-asar.test.mjs') },
            @{ Name = 'node test: integrations/electron/scan-fuses.test.mjs'; Args = @('--test', 'integrations/electron/scan-fuses.test.mjs') },
            @{ Name = 'node test: fixtures/electron-demo/test-fixture.mjs'; Args = @('--test', 'fixtures/electron-demo/test-fixture.mjs') },
            @{ Name = 'node test: fixtures/server-isolation-demo/test.mjs'; Args = @('--test', 'fixtures/server-isolation-demo/test.mjs') },
            @{ Name = 'node test: integrations/unreal/scan-unreal.test.mjs'; Args = @('--test', 'integrations/unreal/scan-unreal.test.mjs') },
            @{ Name = 'node test: fixtures/unreal-demo/test-fixture.mjs'; Args = @('--test', 'fixtures/unreal-demo/test-fixture.mjs') },
            @{ Name = 'node test: integrations/android/scan-apk.test.mjs'; Args = @('--test', 'integrations/android/scan-apk.test.mjs') },
            @{ Name = 'node test: integrations/android/scan-dex.test.mjs'; Args = @('--test', 'integrations/android/scan-dex.test.mjs') },
            @{ Name = 'node test: fixtures/android-demo/test-fixture.mjs'; Args = @('--test', 'fixtures/android-demo/test-fixture.mjs') },
            @{ Name = 'node test: integrations/python/scan-python.test.mjs'; Args = @('--test', 'integrations/python/scan-python.test.mjs') },
            @{ Name = 'node test: integrations/ios/scan-ipa.test.mjs'; Args = @('--test', 'integrations/ios/scan-ipa.test.mjs') },
            @{ Name = 'node test: fixtures/ios-demo/test-fixture.mjs'; Args = @('--test', 'fixtures/ios-demo/test-fixture.mjs') },
            @{ Name = 'node test: integrations/web/scan-web.test.mjs'; Args = @('--test', 'integrations/web/scan-web.test.mjs') },
            @{ Name = 'node test: integrations/unity/scan-unityfs.test.mjs'; Args = @('--test', 'integrations/unity/scan-unityfs.test.mjs') },
            @{ Name = 'node test: integrations/unity/scan-il2cpp.test.mjs'; Args = @('--test', 'integrations/unity/scan-il2cpp.test.mjs') },
            @{ Name = 'node test: integrations/unity/scan-addressables.test.mjs'; Args = @('--test', 'integrations/unity/scan-addressables.test.mjs') },
            @{ Name = 'node test: fixtures/unity-demo/assetbundles/test-fixture.mjs'; Args = @('fixtures/unity-demo/assetbundles/test-fixture.mjs') },
            @{ Name = 'node test: fixtures/unity-demo/il2cpp/test-fixture.mjs'; Args = @('fixtures/unity-demo/il2cpp/test-fixture.mjs') },
            @{ Name = 'node test: integrations/tauri/scan-tauri.test.mjs'; Args = @('--test', 'integrations/tauri/scan-tauri.test.mjs') },
            @{ Name = 'node test: fixtures/tauri-demo/test-fixture.mjs'; Args = @('fixtures/tauri-demo/test-fixture.mjs') },
            @{ Name = 'node test: integrations/architecture/scan-architecture.test.mjs'; Args = @('--test', 'integrations/architecture/scan-architecture.test.mjs') },
            @{ Name = 'node test: integrations/javascript/verify-manifest.test.mjs'; Args = @('--test', 'integrations/javascript/verify-manifest.test.mjs') },
            @{ Name = 'node test: integrations/mcp/nrea-mcp.test.mjs'; Args = @('--test', 'integrations/mcp/nrea-mcp.test.mjs') },
            @{ Name = 'node test: integrations/pq/nrea-pq.test.mjs'; Args = @('--test', 'integrations/pq/nrea-pq.test.mjs') },
            @{ Name = 'node test: integrations/pq-envelope/nrea-pq-envelope.test.mjs'; Args = @('--test', 'integrations/pq-envelope/nrea-pq-envelope.test.mjs') },
            @{ Name = 'node test: fixtures/web-demo/fixture-self-test.mjs'; Args = @('fixtures/web-demo/fixture-self-test.mjs') },
            @{ Name = 'node test: fixtures/architecture-demo/fixture-self-test.mjs'; Args = @('fixtures/architecture-demo/fixture-self-test.mjs') }
        )
        foreach ($nt in $nodeTests) {
            $rel = $nt.Args[1]
            $full = Join-Path $script:RepoRoot $rel
            if (-not (Test-Path -LiteralPath $full)) {
                Add-Skip $nt.Name ('missing ' + $rel + ' (optional)')
                continue
            }
            Invoke-Step -Name $nt.Name -FilePath $nodeExe -Arguments $nt.Args `
                -Display ('node ' + ($nt.Args -join ' '))
        }

        foreach ($variant in @('release', 'baseline')) {
            $testRel = 'fixtures/js-protect-demo-wasm/test.js'
            $loaderRel = 'fixtures/js-protect-demo-wasm/' + $variant + '/loader.js'
            $stepName = 'node test: fixtures/js-protect-demo-wasm/test.js ' + $variant
            if (-not (Test-Path -LiteralPath (Join-Path $script:RepoRoot $testRel)) -or `
                -not (Test-Path -LiteralPath (Join-Path $script:RepoRoot $loaderRel))) {
                Add-Skip $stepName ('missing fixtures/js-protect-demo-wasm ' + $variant + ' fixture (optional)')
                continue
            }
            $variantDir = 'fixtures/js-protect-demo-wasm/' + $variant
            Invoke-Step -Name $stepName -FilePath $nodeExe `
                -Arguments @('fixtures/js-protect-demo-wasm/test.js', $variantDir) `
                -Display ('node fixtures/js-protect-demo-wasm/test.js ' + $variantDir)
        }

        $godotTest = Join-Path $script:RepoRoot 'fixtures/godot-demo/self-test.mjs'
        if (Test-Path -LiteralPath $godotTest) {
            Invoke-Step -Name 'node test: fixtures/godot-demo/self-test.mjs' -FilePath $nodeExe `
                -Arguments @('fixtures/godot-demo/self-test.mjs') `
                -Display 'node fixtures/godot-demo/self-test.mjs'
        } else {
            Add-Skip 'node test: fixtures/godot-demo/self-test.mjs' 'missing fixtures/godot-demo/self-test.mjs (optional)'
        }
    }

    $nativeSelfTest = Join-Path $script:RepoRoot 'fixtures/native-audit-demo/self-test.ps1'
    if (Test-Path -LiteralPath $nativeSelfTest) {
        $psHost = Find-Executable @('powershell', 'pwsh')
        if ($psHost) {
            Invoke-Step -Name 'fixture self-test: native-audit-demo' -FilePath $psHost `
                -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $nativeSelfTest) `
                -Display 'powershell fixtures/native-audit-demo/self-test.ps1'
        } else {
            Add-Skip 'fixture self-test: native-audit-demo' 'PowerShell host not found'
        }
    } else {
        Add-Skip 'fixture self-test: native-audit-demo' 'missing fixtures/native-audit-demo/self-test.ps1 (optional)'
    }
    $nativeExportsSelfTest = Join-Path $script:RepoRoot 'fixtures/native-exports-demo/self-test.py'
    if (Test-Path -LiteralPath $nativeExportsSelfTest) {
        if ($pythonExe) {
            Invoke-Step -Name 'fixture self-test: native-exports-demo' -FilePath $pythonExe `
                -Arguments @('fixtures/native-exports-demo/self-test.py') `
                -Display ($pythonLabel + ' fixtures/native-exports-demo/self-test.py')
        } else {
            Add-Skip 'fixture self-test: native-exports-demo' 'python not found on PATH'
        }
    } else {
        Add-Skip 'fixture self-test: native-exports-demo' 'missing fixtures/native-exports-demo/self-test.py (optional)'
    }

    # ------------------------------------------------------------------
    # 9) Optional end-to-end suites
    # ------------------------------------------------------------------
    Add-Section 'End-to-end suites (optional, opt-in)'
    $e2eScripts = @(
        'scripts/electron-e2e.ps1',
        'scripts/unreal-e2e.ps1',
        'scripts/android-e2e.ps1',
        'scripts/python-e2e.ps1',
        'scripts/godot-e2e.ps1',
        'scripts/server-isolation-e2e.ps1',
        'scripts/ios-e2e.ps1',
        'scripts/web-e2e.ps1',
        'scripts/architecture-e2e.ps1',
        'scripts/native-audit-e2e.ps1',
        'scripts/macho-audit-e2e.ps1',
        'scripts/native-exports-e2e.ps1',
        'scripts/unity-assetbundle-e2e.ps1',
        'scripts/unity-il2cpp-audit-e2e.ps1',
        'scripts/tauri-e2e.ps1',
        'scripts/verifier-sdk-tests.ps1'
    )
    if (-not $RunE2E) {
        Add-Skip 'e2e suites' ('not run by default; pass -RunE2E to run sequentially: ' + ($e2eScripts -join ', '))
    } else {
        $hostExe = $null
        try { $hostExe = [string](Get-Process -Id $PID).Path } catch { $hostExe = $null }
        if (-not $hostExe) { $hostExe = Find-Executable @('powershell', 'pwsh') }
        $isWin = ($env:OS -eq 'Windows_NT')
        foreach ($rel in $e2eScripts) {
            $full = Join-Path $script:RepoRoot $rel
            if (-not (Test-Path -LiteralPath $full)) {
                Add-Skip ('e2e: ' + $rel) 'script not present (optional)'
                continue
            }
            if (-not $hostExe) {
                Add-Fail ('e2e: ' + $rel) 'PowerShell host not found'
                continue
            }
            $e2eArgs = @()
            if ($isWin) {
                $e2eArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $rel)
            } else {
                $e2eArgs = @('-NoProfile', '-File', $rel)
            }
            Invoke-Step -Name ('e2e: ' + $rel) -FilePath $hostExe -Arguments $e2eArgs `
                -Display ('powershell ' + ($e2eArgs -join ' '))
        }
    }

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------
    $totalWatch.Stop()
    $totalSeconds = [math]::Round($totalWatch.Elapsed.TotalSeconds, 1)
    $total = $script:Results.Count
    $passed = @($script:Results | Where-Object { $_.Status -eq 'PASS' }).Count
    $failed = @($script:Results | Where-Object { $_.Status -eq 'FAIL' }).Count
    $skipped = @($script:Results | Where-Object { $_.Status -eq 'SKIP' }).Count

    Write-Host ''
    Write-Host '================ SUMMARY ================' -ForegroundColor White
    Write-Host ("{0,-3} {1,-58} {2,-6} {3,8}  {4}" -f '#', 'Step', 'Status', 'Time(s)', 'Note')
    Write-Host ('-' * 110)
    foreach ($r in ($script:Results | Sort-Object Index)) {
        $color = 'Gray'
        if ($r.Status -eq 'PASS') { $color = 'Green' }
        elseif ($r.Status -eq 'FAIL') { $color = 'Red' }
        elseif ($r.Status -eq 'SKIP') { $color = 'Yellow' }
        $name = [string]$r.Name
        if ($name.Length -gt 58) { $name = $name.Substring(0, 55) + '...' }
        $note = [string]$r.Note
        if ($note.Length -gt 80) { $note = $note.Substring(0, 77) + '...' }
        $line = "{0,-3} {1,-58} {2,-6} {3,8:0.0}  {4}" -f $r.Index, $name, $r.Status, $r.Seconds, $note
        Write-Host $line -ForegroundColor $color
    }
    Write-Host ('-' * 110)
    Write-Host ("TOTAL: {0} steps, {1} passed, {2} failed, {3} skipped in {4}s" -f $total, $passed, $failed, $skipped, $totalSeconds)
    if ($failed -gt 0) {
        Write-Host ("VERIFY-ALL: FAIL ({0} failed)" -f $failed) -ForegroundColor Red
        $exitCode = 1
    } else {
        Write-Host 'VERIFY-ALL: PASS' -ForegroundColor Green
        $exitCode = 0
    }
} finally {
    if (Test-Path -LiteralPath $script:LogDir) {
        try {
            Remove-Item -LiteralPath $script:LogDir -Recurse -Force -ErrorAction Stop
        } catch {
            Write-Host ('WARN: could not remove temp log directory: ' + $script:LogDir) -ForegroundColor DarkYellow
        }
    }
}

exit $exitCode
