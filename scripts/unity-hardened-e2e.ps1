# End-to-end NREA pipeline comparing a baseline Unity Windows Standalone build
# with a build-level hardened variant (managed stripping High, stripEngineCode,
# release BuildOptions.None, and IL2CPP when the player module is installed).
#
# Both players are built in a temporary copy of fixtures/unity-demo so the
# existing baseline build and evidence in fixtures/unity-demo/Builds/Windows64
# are never overwritten and tracked ProjectSettings are not modified.
#
# Usage (from repo root):
#   powershell -ExecutionPolicy Bypass -File scripts/unity-hardened-e2e.ps1
# Optional environment variables:
#   $env:NREA_UNITY_PATH = full path to Unity.exe (default: 6000.7.0f1, then 6000.6.11f1)
#   $env:NREA_UNITY_KEEP_TEMP = "1" keeps the temporary project/work folder
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$evidenceName = "unity-demo-hardened"
$rawRel = "benchmarks\raw\$evidenceName"
$raw = Join-Path $root $rawRel
$dashboardRel = "benchmarks\results\$evidenceName-dashboard.html"
$dashboard = Join-Path $root $dashboardRel
$resultsDir = Join-Path $root "benchmarks\results"
New-Item -ItemType Directory -Force -Path $raw, $resultsDir | Out-Null

$tempProject = $null
$tempRoot = $null
$exitCode = 1

function Find-Unity {
    if ($env:NREA_UNITY_PATH -and (Test-Path $env:NREA_UNITY_PATH)) {
        return (Resolve-Path $env:NREA_UNITY_PATH).Path
    }
    $candidates = @(
        "C:\Program Files\Unity\Hub\Editor\6000.7.0f1\Editor\Unity.exe",
        "C:\Program Files\Unity\Hub\Editor\6000.6.11f1\Editor\Unity.exe"
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    throw "Unity Editor not found. Set NREA_UNITY_PATH to Unity.exe."
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Get-Scrubbed {
    param([string]$Text)
    if ($null -eq $Text) { return $Text }
    $out = $Text
    if ($tempProject) {
        $out = $out.Replace($tempProject, "<project>")
        $out = $out.Replace(($tempProject -replace '\\', '/'), "<project>")
    }
    $out = [regex]::Replace($out, '(?i)C:[\\/]+Users[\\/]+[^"''\s,;<>]+', '<user-home>')
    return $out
}

function Get-SelfTestMarker {
    param([string]$LogPath)
    if (-not (Test-Path $LogPath)) { return $null }
    $line = Get-Content $LogPath | Select-String -Pattern "NREA-UNITY-DEMO SELF-TEST" | Select-Object -First 1
    if ($null -eq $line) { return $null }
    return $line.Line.Trim()
}

function Copy-MetadataScrubbed {
    param(
        [string]$SourcePath,
        [string]$DestPath,
        [string]$RelOutput,
        [string]$RelFolder
    )
    $text = Get-Content -Raw -LiteralPath $SourcePath
    $text = [regex]::Replace($text, '"outputPath":\s*"(?:[^"\\]|\\.)*"', '"outputPath": "' + $RelOutput + '"')
    $text = [regex]::Replace($text, '"buildFolder":\s*"(?:[^"\\]|\\.)*"', '"buildFolder": "' + $RelFolder + '"')
    $text = Get-Scrubbed -Text $text
    Write-Utf8NoBom -Path $DestPath -Text $text
}

function Invoke-Nrea {
    param([string[]]$NreaArgs, [switch]$AllowGate)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $nrea @NreaArgs 2>&1 | ForEach-Object { Write-Host "  nrea: $_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($code -ne 0 -and -not ($AllowGate -and $code -eq 1)) {
        throw "nrea $($NreaArgs -join ' ') failed with exit code $code"
    }
    return $code
}

function Format-Bytes {
    param([object]$Value)
    if ($null -eq $Value) { return "n/a" }
    $n = [int64]$Value
    if ([Math]::Abs($n) -lt 1MB) { return ("{0:N0} B" -f $n) }
    return ("{0:N0} B ({1:N2} MiB)" -f $n, ($n / 1MB))
}

function Html-Encode {
    param([object]$Value)
    if ($null -eq $Value) { return "" }
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Scrub-EvidenceFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $text = Get-Content -Raw -LiteralPath $Path
    $scrubbed = Get-Scrubbed -Text $text
    if ($scrubbed -ne $text) {
        Write-Utf8NoBom -Path $Path -Text $scrubbed
    }
}

function Scrub-AllEvidence {
    if (Test-Path -LiteralPath $raw) {
        Get-ChildItem -LiteralPath $raw -Filter *.json -File | ForEach-Object {
            Scrub-EvidenceFile -Path $_.FullName
        }
    }
    Scrub-EvidenceFile -Path $dashboard
}

function Get-ArtifactMap {
    param([string]$Dir)
    $map = @{}
    $base = (Resolve-Path -LiteralPath $Dir).Path
    foreach ($f in @(Get-ChildItem -LiteralPath $Dir -Recurse -File)) {
        $rel = $f.FullName.Substring($base.Length).TrimStart('\', '/') -replace '\\', '/'
        if (($rel -notmatch '/') -and ($f.Name -like 'nrea-*')) { continue }
        $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $map[$rel] = [ordered]@{ size = [int64]$f.Length; sha256 = $hash }
    }
    return $map
}

function Get-MapBytes {
    param([hashtable]$Map)
    [int64]$total = 0
    foreach ($v in $Map.Values) { $total += [int64]$v.size }
    return $total
}

function New-KeyFileEntry {
    param([string]$Rel, [hashtable]$BaseMap, [hashtable]$HardMap)
    $b = $null
    $h = $null
    if ($BaseMap.ContainsKey($Rel)) { $b = $BaseMap[$Rel] }
    if ($HardMap.ContainsKey($Rel)) { $h = $HardMap[$Rel] }
    $changed = $true
    if ($null -ne $b -and $null -ne $h) {
        $changed = (($b.size -ne $h.size) -or ($b.sha256 -ne $h.sha256))
    } elseif ($null -eq $b -and $null -eq $h) {
        $changed = $false
    }
    return [ordered]@{
        path = $Rel
        baseline = $(if ($null -ne $b) { [ordered]@{ size = $b.size; sha256 = $b.sha256 } } else { $null })
        hardened = $(if ($null -ne $h) { [ordered]@{ size = $h.size; sha256 = $h.sha256 } } else { $null })
        changed = $changed
    }
}

$unity = Find-Unity
$unityVersion = Split-Path (Split-Path (Split-Path $unity -Parent) -Parent) -Leaf
Write-Host "== Unity Editor: $unity (version dir: $unityVersion) =="

$nrea = Join-Path $root "target\release\nrea.exe"
$nreaRebuilt = $false
$needsBuild = -not (Test-Path $nrea)
if (-not $needsBuild) {
    $exeTime = (Get-Item $nrea).LastWriteTimeUtc
    $inputs = @()
    $inputs += @(Get-ChildItem (Join-Path $root "crates") -Recurse -File | Where-Object { $_.Extension -in ".rs", ".toml" })
    $inputs += @(Get-Item (Join-Path $root "Cargo.toml"), (Join-Path $root "Cargo.lock"))
    foreach ($inputFile in $inputs) {
        if ($inputFile.LastWriteTimeUtc -gt $exeTime) { $needsBuild = $true; break }
    }
}
if ($needsBuild) {
    Write-Host "== build nrea (release) =="
    cargo build --release -p nrea-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
    $nreaRebuilt = $true
}
$nrea = (Resolve-Path $nrea).Path
$nreaVersion = (& $nrea --version | Select-Object -First 1).Trim()
Write-Host "== nrea CLI: $nreaVersion (cargo build invoked this run: $nreaRebuilt) =="

$fixture = Join-Path $root "fixtures\unity-demo"
$tempRoot = Join-Path $env:TEMP ("nrea-unity-hardened-" + [guid]::NewGuid().ToString("N"))
$tempProject = Join-Path $tempRoot "project"
$work = Join-Path $tempRoot "work"
$logDir = Join-Path $tempRoot "logs"
New-Item -ItemType Directory -Force -Path $tempProject, $work, $logDir | Out-Null

try {
    # Build both variants in a temporary copy of the fixture.
    foreach ($item in @("Assets", "Packages", "ProjectSettings", "nrea.policy.json", ".gitignore")) {
        $src = Join-Path $fixture $item
        if (Test-Path $src) { Copy-Item -Recurse -Force $src (Join-Path $tempProject $item) }
    }

    $packagePath = ((Join-Path $root "integrations\unity") -replace '\\', '/')
    $manifestPath = Join-Path $tempProject "Packages\manifest.json"
    $manifest = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json
    $manifest.dependencies.'com.nrea.shield' = "file:$packagePath"
    $builtInDir = Join-Path (Split-Path (Split-Path $unity -Parent) -Parent) "Editor\Data\Resources\PackageManager\BuiltInPackages"
    $removedModules = @()
    if (Test-Path $builtInDir) {
        $available = @(Get-ChildItem -Directory $builtInDir | Select-Object -ExpandProperty Name)
        foreach ($dep in @($manifest.dependencies.PSObject.Properties | ForEach-Object { $_.Name })) {
            if ($dep -like "com.unity.modules.*" -and ($available -notcontains $dep)) {
                $manifest.dependencies.PSObject.Properties.Remove($dep)
                $removedModules += $dep
            }
        }
    }
    Write-Utf8NoBom -Path $manifestPath -Text ($manifest | ConvertTo-Json -Depth 10)
    $lockPath = Join-Path $tempProject "Packages\packages-lock.json"
    if (Test-Path $lockPath) { Remove-Item -Force $lockPath }

    $editorDir = Split-Path $unity -Parent
    $selectedVersion = Split-Path (Split-Path $editorDir -Parent) -Leaf
    if ($selectedVersion -match '^\d+\.\d+\.\d+[a-z]\d+$') {
        $projectVersionPath = Join-Path $tempProject "ProjectSettings\ProjectVersion.txt"
        $currentVersion = ""
        if (Test-Path $projectVersionPath) {
            $line = Get-Content $projectVersionPath | Select-String -Pattern '^m_EditorVersion:\s*(\S+)' | Select-Object -First 1
            if ($line) { $currentVersion = $line.Matches[0].Groups[1].Value }
        }
        if ($currentVersion -ne $selectedVersion) {
            Write-Utf8NoBom -Path $projectVersionPath -Text ("m_EditorVersion: $selectedVersion`n")
        }
    }
    Write-Host "== temporary fixture copy prepared (removed built-in modules: $($removedModules.Count)) =="

    function Invoke-UnityBuild {
        param(
            [string]$Label,
            [string]$Method,
            [string]$ExePath,
            [string]$LogPath
        )
        $outDir = Split-Path -Parent $ExePath
        if (Test-Path $outDir) { Remove-Item -Recurse -Force $outDir }

        Write-Host "== Unity build ($Label): $Method =="
        $env:NREA_BIN = $nrea
        $env:NREA_UNITY_OUTPUT = $ExePath
        $env:NREA_UNITY_SCAN_ON_BUILD = "0"
        & $unity -batchmode -nographics -quit -projectPath $tempProject `
            -executeMethod $Method -logFile $LogPath | Out-Null
        $unityExit = $LASTEXITCODE

        $logLines = @()
        if (Test-Path $LogPath) { $logLines = @(Get-Content -LiteralPath $LogPath) }
        $resultLines = @($logLines | Select-String -Pattern "\[NreaDemo\] Build result:" | ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() })
        $compileErrors = @($logLines | Select-String -Pattern "error CS\d+" | ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() } | Select-Object -Unique)
        $compileWarnings = @($logLines | Select-String -Pattern "warning CS\d+" | ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() } | Select-Object -Unique)
        $nreaLogLines = @($logLines | Select-String -Pattern "\[NREA Shield\]|\[NreaDemo\]" | ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() } | Select-Object -Unique)

        $trimChars = [char[]]@('\', '/')
        $relOutput = (($ExePath.Substring($tempProject.Length)).TrimStart($trimChars)) -replace '\\', '/'
        $relFolder = (($outDir.Substring($tempProject.Length)).TrimStart($trimChars)) -replace '\\', '/'

        $resultOk = ($resultLines.Count -gt 0) -and (($resultLines -join "`n") -match 'Build result: Succeeded')
        $buildSummary = [ordered]@{
            schema = "nrea.unity.hardened.buildlog.v1"
            evidenceName = $evidenceName
            label = $Label
            buildMethod = $Method
            unityExeVersionDir = $unityVersion
            unityExitCode = $unityExit
            outputLabel = $relOutput
            buildFolderLabel = $relFolder
            buildResultOk = $resultOk
            buildResultLines = @($resultLines)
            compileErrorCount = $compileErrors.Count
            compileErrors = @($compileErrors)
            compileWarningCount = $compileWarnings.Count
            compileWarnings = @($compileWarnings)
            nreaLogLines = @($nreaLogLines)
            removedBuiltInModules = @($removedModules)
            builtFromTempCopy = $true
            hookScanOnBuild = $false
        }
        Write-Utf8NoBom -Path (Join-Path $raw "unity-build-log-summary-$Label.json") -Text ($buildSummary | ConvertTo-Json -Depth 8)

        foreach ($l in $resultLines) { Write-Host "  $l" }
        Write-Host "  Unity exit: $unityExit; compile errors: $($compileErrors.Count); compile warnings: $($compileWarnings.Count)"

        $failed = ($unityExit -ne 0) -or (-not (Test-Path $ExePath)) -or (-not $resultOk) -or ($compileErrors.Count -gt 0) -or ($compileWarnings.Count -gt 0)
        if ($failed) {
            $excerpt = @($logLines | Select-String -Pattern "error CS|error:|Exception|An error occurred|Build failed|Aborting batchmode|License|warning CS" |
                Select-Object -First 80 | ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() })
            $failure = [ordered]@{
                schema = "nrea.unity.hardened.buildfailure.v1"
                label = $Label
                buildMethod = $Method
                unityExitCode = $unityExit
                outputExists = [bool](Test-Path $ExePath)
                buildResultLines = @($resultLines)
                compileErrorCount = $compileErrors.Count
                compileErrors = @($compileErrors)
                compileWarningCount = $compileWarnings.Count
                compileWarnings = @($compileWarnings)
                errorExcerpt = @($excerpt)
            }
            Write-Utf8NoBom -Path (Join-Path $raw "unity-build-failure-$Label.json") -Text ($failure | ConvertTo-Json -Depth 8)
            foreach ($line in $excerpt) { Write-Host "  $line" }
            throw "Unity build ($Label) failed verification (exit=$unityExit, resultOk=$resultOk, compileErrors=$($compileErrors.Count), compileWarnings=$($compileWarnings.Count))"
        }

        $hookMetaSource = Join-Path $outDir "nrea-build-metadata.json"
        if (-not (Test-Path $hookMetaSource)) { throw "NreaBuildHook did not write nrea-build-metadata.json for $Label" }
        Copy-MetadataScrubbed -SourcePath $hookMetaSource -DestPath (Join-Path $raw "unity-build-metadata-$Label.json") -RelOutput $relOutput -RelFolder $relFolder

        if ($Label -eq "hardened") {
            $hardMetaSource = Join-Path $outDir "nrea-hardened-build-metadata.json"
            if (-not (Test-Path $hardMetaSource)) { throw "BuildWindows64Hardened did not write nrea-hardened-build-metadata.json" }
            Copy-MetadataScrubbed -SourcePath $hardMetaSource -DestPath (Join-Path $raw "hardening-metadata-hardened.json") -RelOutput $relOutput -RelFolder $relFolder
        }

        return [pscustomobject]@{
            Label = $Label
            Method = $Method
            Exe = $ExePath
            Folder = $outDir
            RelExe = $relOutput
            RelFolder = $relFolder
            LogSummary = $buildSummary
        }
    }

    function Invoke-SelfTest {
        param([string]$Label, [string]$ExePath, [string]$LogPath)
        Write-Host "== player self-test ($Label) =="
        $p = Start-Process -FilePath $ExePath -ArgumentList @("-batchmode", "-nographics", "--self-test", "-logFile", $LogPath) -PassThru -Wait
        $marker = Get-SelfTestMarker -LogPath $LogPath
        Write-Host "  exit code: $($p.ExitCode); marker: $marker"
        return [pscustomobject]@{
            exitCode = $p.ExitCode
            marker = $marker
            passed = ($p.ExitCode -eq 0 -and $marker -like "NREA-UNITY-DEMO SELF-TEST PASS*")
        }
    }

    $baseExe = Join-Path $tempProject "Builds\Windows64\NreaUnityDemo.exe"
    $hardExe = Join-Path $tempProject "Builds\Windows64-Hardened\NreaUnityDemo.exe"
    $baseLog = Join-Path $logDir "unity-build-baseline.log"
    $hardLog = Join-Path $logDir "unity-build-hardened.log"

    $baseBuild = Invoke-UnityBuild -Label "baseline" -Method "Nrea.DemoEditor.NreaDemoBuild.BuildWindows64" -ExePath $baseExe -LogPath $baseLog
    $hardBuild = Invoke-UnityBuild -Label "hardened" -Method "Nrea.DemoEditor.NreaDemoBuild.BuildWindows64Hardened" -ExePath $hardExe -LogPath $hardLog

    $baseHookMeta = Get-Content -Raw (Join-Path $raw "unity-build-metadata-baseline.json") | ConvertFrom-Json
    $hardHookMeta = Get-Content -Raw (Join-Path $raw "unity-build-metadata-hardened.json") | ConvertFrom-Json
    $hardMeta = Get-Content -Raw (Join-Path $raw "hardening-metadata-hardened.json") | ConvertFrom-Json

    $baseSelf = Invoke-SelfTest -Label "baseline" -ExePath $baseBuild.Exe -LogPath (Join-Path $logDir "player-selftest-baseline.log")
    $hardSelf = Invoke-SelfTest -Label "hardened" -ExePath $hardBuild.Exe -LogPath (Join-Path $logDir "player-selftest-hardened.log")
    $markersEqual = ($null -ne $baseSelf.marker) -and ($baseSelf.marker -eq $hardSelf.marker)
    $selfTest = [ordered]@{
        schema = "nrea.unity.hardened.selftest.v1"
        evidenceName = $evidenceName
        baseline = [ordered]@{ exitCode = $baseSelf.exitCode; marker = $baseSelf.marker; passed = $baseSelf.passed }
        hardened = [ordered]@{ exitCode = $hardSelf.exitCode; marker = $hardSelf.marker; passed = $hardSelf.passed }
        markersEqual = $markersEqual
        measurement = "MEASURED"
    }
    Write-Utf8NoBom -Path (Join-Path $raw "self-test.json") -Text ($selfTest | ConvertTo-Json -Depth 8)
    if (-not ($baseSelf.passed -and $hardSelf.passed -and $markersEqual)) {
        throw "Self-test failed or markers differ (baseline=$($baseSelf.marker); hardened=$($hardSelf.marker))"
    }

    $baseMap = Get-ArtifactMap -Dir $baseBuild.Folder
    $hardMap = Get-ArtifactMap -Dir $hardBuild.Folder
    $baseBytes = Get-MapBytes -Map $baseMap
    $hardBytes = Get-MapBytes -Map $hardMap

    $changed = @()
    $removed = @()
    $added = @()
    foreach ($p in @($baseMap.Keys | Sort-Object)) {
        if ($hardMap.ContainsKey($p)) {
            $b = $baseMap[$p]
            $h = $hardMap[$p]
            if (($b.size -ne $h.size) -or ($b.sha256 -ne $h.sha256)) {
                $changed += [ordered]@{
                    path = $p
                    baselineBytes = $b.size
                    hardenedBytes = $h.size
                    deltaBytes = ($h.size - $b.size)
                    baselineSha256 = $b.sha256
                    hardenedSha256 = $h.sha256
                }
            }
        } else {
            $removed += $p
        }
    }
    foreach ($p in @($hardMap.Keys | Sort-Object)) {
        if (-not $baseMap.ContainsKey($p)) { $added += $p }
    }

    $keyPaths = @(
        "NreaUnityDemo.exe",
        "UnityPlayer.dll",
        "UnityCrashHandler64.exe",
        "NreaUnityDemo_Data/Managed/Assembly-CSharp.dll",
        "NreaUnityDemo_Data/globalgamemanagers",
        "NreaUnityDemo_Data/globalgamemanagers.assets",
        "NreaUnityDemo_Data/boot.config"
    )
    $keyEntries = @()
    foreach ($kp in $keyPaths) { $keyEntries += New-KeyFileEntry -Rel $kp -BaseMap $baseMap -HardMap $hardMap }

    $managedKeys = @()
    foreach ($p in @($baseMap.Keys) + @($hardMap.Keys)) {
        if ($p -match '^NreaUnityDemo_Data/Managed/.*\.dll$') { $managedKeys += $p }
    }
    $managedKeys = @($managedKeys | Sort-Object -Unique)
    $managedEntries = @()
    foreach ($p in $managedKeys) { $managedEntries += New-KeyFileEntry -Rel $p -BaseMap $baseMap -HardMap $hardMap }

    $policy = Join-Path $tempProject "nrea.policy.json"
    Write-Host "== nrea compare (baseline vs hardened) =="
    $null = Invoke-Nrea -NreaArgs @("compare", $baseBuild.Folder, $hardBuild.Folder, "--policy", $policy, "--json", (Join-Path $raw "compare-baseline-vs-hardened.json"))

    foreach ($label in @("baseline", "hardened")) {
        $build = if ($label -eq "baseline") { $baseBuild } else { $hardBuild }
        $protDir = Join-Path $work "$label-protected"
        Write-Host "== nrea scan ($label) =="
        $null = Invoke-Nrea -AllowGate -NreaArgs @("scan", $build.Folder, "--policy", $policy, "--json", (Join-Path $raw "scan-$label.json"))
        Write-Host "== nrea protect ($label) =="
        $null = Invoke-Nrea -AllowGate -NreaArgs @("protect", $build.Folder, "--output", $protDir, "--policy", $policy, "--json", (Join-Path $raw "protect-$label.json"))
        Write-Host "== nrea verify ($label protected) =="
        $null = Invoke-Nrea -NreaArgs @("verify", $protDir, "--json", (Join-Path $raw "verify-$label.json"))
        Write-Host "== nrea scan ($label protected) =="
        $null = Invoke-Nrea -AllowGate -NreaArgs @("scan", $protDir, "--policy", $policy, "--json", (Join-Path $raw "scan-$label-protected.json"))
        Write-Host "== nrea benchmark ($label, 5 runs) =="
        $cmd = "`"$($build.Exe)`" -batchmode -nographics --self-test"
        $null = Invoke-Nrea -AllowGate -NreaArgs @("benchmark", $build.Folder, "--command", $cmd, "--runs", "5", "--json", (Join-Path $raw "benchmark-$label.json"))
    }

    $scanBase = Get-Content -Raw (Join-Path $raw "scan-baseline.json") | ConvertFrom-Json
    $scanHard = Get-Content -Raw (Join-Path $raw "scan-hardened.json") | ConvertFrom-Json
    $scanBaseProt = Get-Content -Raw (Join-Path $raw "scan-baseline-protected.json") | ConvertFrom-Json
    $scanHardProt = Get-Content -Raw (Join-Path $raw "scan-hardened-protected.json") | ConvertFrom-Json
    $protectBase = Get-Content -Raw (Join-Path $raw "protect-baseline.json") | ConvertFrom-Json
    $protectHard = Get-Content -Raw (Join-Path $raw "protect-hardened.json") | ConvertFrom-Json
    $verifyBase = Get-Content -Raw (Join-Path $raw "verify-baseline.json") | ConvertFrom-Json
    $verifyHard = Get-Content -Raw (Join-Path $raw "verify-hardened.json") | ConvertFrom-Json
    $benchBase = Get-Content -Raw (Join-Path $raw "benchmark-baseline.json") | ConvertFrom-Json
    $benchHard = Get-Content -Raw (Join-Path $raw "benchmark-hardened.json") | ConvertFrom-Json

    if (-not $verifyBase.ok) { throw "nrea verify failed on baseline protected output" }
    if (-not $verifyHard.ok) { throw "nrea verify failed on hardened protected output" }
    foreach ($entry in @(@("baseline", $benchBase), @("hardened", $benchHard))) {
        $lbl = $entry[0]
        $bm = $entry[1]
        if ($null -eq $bm.functional) { throw "benchmark ($lbl) has no functional result" }
        if (($bm.functional.runs -ne 5) -or ($bm.functional.passed -ne 5) -or ($bm.functional.failed -ne 0)) {
            throw "benchmark ($lbl) functional gate failed: runs=$($bm.functional.runs) passed=$($bm.functional.passed) failed=$($bm.functional.failed)"
        }
        if ($null -eq $bm.memory_peak_kb) { throw "benchmark ($lbl) did not measure memory_peak_kb" }
    }

    $artifactComparison = [ordered]@{
        schema = "nrea.unity.hardened.artifacts.v1"
        evidenceName = $evidenceName
        measurement = "MEASURED"
        excludesRootMetadata = "Root files matching nrea-* are excluded, matching nrea benchmark/compare/protect semantics."
        baselineFiles = $baseMap.Count
        hardenedFiles = $hardMap.Count
        baselineBytes = $baseBytes
        hardenedBytes = $hardBytes
        bytesDelta = ($hardBytes - $baseBytes)
        baselineCompositeSha256 = $benchBase.artifact_sha256
        hardenedCompositeSha256 = $benchHard.artifact_sha256
        changedFileCount = $changed.Count
        addedFileCount = $added.Count
        removedFileCount = $removed.Count
        changedFiles = @($changed)
        addedFiles = @($added)
        removedFiles = @($removed)
        keyFiles = @($keyEntries)
        managedDlls = @($managedEntries)
    }
    Write-Utf8NoBom -Path (Join-Path $raw "artifact-comparison.json") -Text ($artifactComparison | ConvertTo-Json -Depth 12)

    function Get-BenchSummary {
        param($B)
        return [ordered]@{
            artifactFiles = $B.artifact_files
            artifactBytes = $B.artifact_bytes
            artifactSha256 = $B.artifact_sha256
            functionalCommand = $B.functional.command
            functionalRuns = $B.functional.runs
            functionalPassed = $B.functional.passed
            functionalFailed = $B.functional.failed
            functionalExitCodes = @($B.functional.exit_codes)
            rawRunMs = @($B.functional.raw_run_ms)
            minMs = $B.functional.min_ms
            medianMs = $B.functional.median_ms
            maxMs = $B.functional.max_ms
            startupMs = $B.startup_ms
            memoryPeakKb = $B.memory_peak_kb
            memoryMeasurement = $B.memory_measurement
            measurement = "MEASURED"
        }
    }

    $summary = [ordered]@{
        schema = "nrea.unity.hardened.summary.v1"
        evidenceName = $evidenceName
        generatedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        measurement = "MEASURED"
        nreaVersion = $nreaVersion
        nreaCargoBuildInvoked = $nreaRebuilt
        unityVersion = $unityVersion
        targetPlatform = $hardMeta.targetPlatform
        hardening = $hardMeta
        baselineBuild = [ordered]@{
            method = $baseBuild.Method
            unityExitCode = $baseBuild.LogSummary.unityExitCode
            compileErrorCount = $baseBuild.LogSummary.compileErrorCount
            compileWarningCount = $baseBuild.LogSummary.compileWarningCount
            buildResultLines = $baseBuild.LogSummary.buildResultLines
            hookMetadata = $baseHookMeta
        }
        hardenedBuild = [ordered]@{
            method = $hardBuild.Method
            unityExitCode = $hardBuild.LogSummary.unityExitCode
            compileErrorCount = $hardBuild.LogSummary.compileErrorCount
            compileWarningCount = $hardBuild.LogSummary.compileWarningCount
            buildResultLines = $hardBuild.LogSummary.buildResultLines
            hookMetadata = $hardHookMeta
        }
        selfTest = $selfTest
        artifacts = [ordered]@{
            baselineFiles = $artifactComparison.baselineFiles
            hardenedFiles = $artifactComparison.hardenedFiles
            baselineBytes = $artifactComparison.baselineBytes
            hardenedBytes = $artifactComparison.hardenedBytes
            bytesDelta = $artifactComparison.bytesDelta
            baselineCompositeSha256 = $artifactComparison.baselineCompositeSha256
            hardenedCompositeSha256 = $artifactComparison.hardenedCompositeSha256
            changedFileCount = $artifactComparison.changedFileCount
            addedFileCount = $artifactComparison.addedFileCount
            removedFileCount = $artifactComparison.removedFileCount
        }
        scans = [ordered]@{
            baseline = [ordered]@{ filesScanned = $scanBase.files_scanned; totalBytes = $scanBase.total_bytes; summary = $scanBase.summary }
            hardened = [ordered]@{ filesScanned = $scanHard.files_scanned; totalBytes = $scanHard.total_bytes; summary = $scanHard.summary }
            baselineProtected = [ordered]@{ filesScanned = $scanBaseProt.files_scanned; totalBytes = $scanBaseProt.total_bytes; summary = $scanBaseProt.summary }
            hardenedProtected = [ordered]@{ filesScanned = $scanHardProt.files_scanned; totalBytes = $scanHardProt.total_bytes; summary = $scanHardProt.summary }
        }
        protect = [ordered]@{
            baseline = [ordered]@{ filesCopied = $protectBase.files_copied; filesRemoved = $protectBase.files_removed; filesArchived = $protectBase.files_archived; bytesCopied = $protectBase.bytes_copied; beforeFindingsTotal = $protectBase.before_findings.total; afterFindingsTotal = $protectBase.after_findings.total }
            hardened = [ordered]@{ filesCopied = $protectHard.files_copied; filesRemoved = $protectHard.files_removed; filesArchived = $protectHard.files_archived; bytesCopied = $protectHard.bytes_copied; beforeFindingsTotal = $protectHard.before_findings.total; afterFindingsTotal = $protectHard.after_findings.total }
        }
        verify = [ordered]@{
            baseline = [ordered]@{ ok = $verifyBase.ok; filesExpected = $verifyBase.files_expected; filesVerified = $verifyBase.files_verified; filesMissing = $verifyBase.files_missing; filesModified = $verifyBase.files_modified; filesUnexpected = $verifyBase.files_unexpected }
            hardened = [ordered]@{ ok = $verifyHard.ok; filesExpected = $verifyHard.files_expected; filesVerified = $verifyHard.files_verified; filesMissing = $verifyHard.files_missing; filesModified = $verifyHard.files_modified; filesUnexpected = $verifyHard.files_unexpected }
        }
        benchmarks = [ordered]@{
            baseline = Get-BenchSummary -B $benchBase
            hardened = Get-BenchSummary -B $benchHard
        }
    }
    $summary.schema = "nrea.unity.hardened.summary.v1"
    Write-Utf8NoBom -Path (Join-Path $raw "hardening-summary.json") -Text ($summary | ConvertTo-Json -Depth 14)

    # Build the HTML dashboard from measured JSON values.
    $optionsText = "None"
    if ($hardMeta.buildOptions -and @($hardMeta.buildOptions).Count -gt 0) {
        $optionsText = (@($hardMeta.buildOptions) -join ", ")
    }
    $changedRows = ""
    if ($changed.Count -eq 0) {
        $changedRows = '<tr><td colspan="5">No runtime artifact file changed between baseline and hardened.</td></tr>'
    } else {
        foreach ($c in $changed) {
            $changedRows += "<tr><td><code>$(Html-Encode $c.path)</code></td><td>$(Html-Encode $c.baselineBytes)</td><td>$(Html-Encode $c.hardenedBytes)</td><td>$(Html-Encode $c.deltaBytes)</td><td><code>$(Html-Encode $c.baselineSha256.Substring(0, 16))</code> &rarr; <code>$(Html-Encode $c.hardenedSha256.Substring(0, 16))</code></td></tr>`n"
        }
    }
    $keyRows = ""
    foreach ($k in $keyEntries) {
        $bSize = if ($k.baseline) { Format-Bytes $k.baseline.size } else { "absent" }
        $hSize = if ($k.hardened) { Format-Bytes $k.hardened.size } else { "absent" }
        $bHash = if ($k.baseline) { $k.baseline.sha256 } else { "n/a" }
        $hHash = if ($k.hardened) { $k.hardened.sha256 } else { "n/a" }
        $badge = if ($k.changed) { '<span class="badge changed">changed</span>' } else { '<span class="badge same">same</span>' }
        $keyRows += "<tr><td><code>$(Html-Encode $k.path)</code></td><td>$bSize</td><td>$hSize</td><td><code>$(Html-Encode $bHash)</code></td><td><code>$(Html-Encode $hHash)</code></td><td>$badge</td></tr>`n"
    }
    $managedRows = ""
    foreach ($m in $managedEntries) {
        $bSize = if ($m.baseline) { Format-Bytes $m.baseline.size } else { "absent" }
        $hSize = if ($m.hardened) { Format-Bytes $m.hardened.size } else { "absent" }
        $bHash = if ($m.baseline) { $m.baseline.sha256.Substring(0, 16) } else { "n/a" }
        $hHash = if ($m.hardened) { $m.hardened.sha256.Substring(0, 16) } else { "n/a" }
        $badge = if ($m.changed) { '<span class="badge changed">changed</span>' } else { '<span class="badge same">same</span>' }
        $managedRows += "<tr><td><code>$(Html-Encode $m.path)</code></td><td>$bSize</td><td>$hSize</td><td><code>$(Html-Encode $bHash)</code></td><td><code>$(Html-Encode $hHash)</code></td><td>$badge</td></tr>`n"
    }
    $benchRows = ""
    foreach ($row in @(@("baseline", $summary.benchmarks.baseline), @("hardened", $summary.benchmarks.hardened))) {
        $lbl = $row[0]
        $b = $row[1]
        $memMiB = "{0:N2}" -f ([double]$b.memoryPeakKb / 1024.0)
        $benchRows += "<tr><td>$(Html-Encode $lbl)</td><td>$($b.functionalPassed)/$($b.functionalRuns) (failed $($b.functionalFailed))</td><td>$($b.minMs) ms</td><td>$($b.medianMs) ms</td><td>$($b.maxMs) ms</td><td>$($b.startupMs) ms</td><td>$($b.memoryPeakKb) KiB ($memMiB MiB)</td><td>$(Html-Encode ($b.rawRunMs -join ', '))</td></tr>`n"
    }
    $scanRows = ""
    foreach ($row in @(
        @("baseline", $summary.scans.baseline, $summary.protect.baseline, $summary.verify.baseline, $summary.scans.baselineProtected),
        @("hardened", $summary.scans.hardened, $summary.protect.hardened, $summary.verify.hardened, $summary.scans.hardenedProtected)
    )) {
        $lbl = $row[0]; $sc = $row[1]; $pr = $row[2]; $vf = $row[3]; $sp = $row[4]
        $scanRows += "<tr><td>$(Html-Encode $lbl)</td><td>$($sc.summary.total) (C:$($sc.summary.critical) H:$($sc.summary.high) M:$($sc.summary.medium) L:$($sc.summary.low) I:$($sc.summary.info))</td><td>$($pr.filesCopied) files / $(Format-Bytes $pr.bytesCopied); findings $($pr.beforeFindingsTotal) &rarr; $($pr.afterFindingsTotal)</td><td>$($vf.ok) ($($vf.filesVerified)/$($vf.filesExpected) verified, modified $($vf.filesModified))</td><td>$($sp.summary.total)</td></tr>`n"
    }
    $il2cppNote = Html-Encode $hardMeta.il2cppNote
    $genTime = Html-Encode $summary.generatedUtc
    $html = @"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>NREA Unity build hardening - baseline vs hardened</title>
<style>
:root{--bg:#070b16;--panel:#111a2e;--panel2:#162139;--line:#253250;--text:#e9eef9;--muted:#95a3bf;--accent:#5b8cff;--ok:#3ddc97;--warn:#ffd166;--changed:#ff8a4c;--radius:14px}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(1100px 520px at 12% -12%,rgba(91,140,255,.16),transparent 62%),var(--bg);color:var(--text);font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
header{padding:34px 28px 24px;border-bottom:1px solid var(--line);background:linear-gradient(135deg,rgba(20,32,66,.75),rgba(7,11,22,.2) 65%)}
.wrap{max-width:1280px;margin:0 auto}main{padding:8px 28px 56px}.eyebrow{margin:0 0 8px;color:var(--accent);font-size:12px;font-weight:800;letter-spacing:.14em;text-transform:uppercase}
h1{margin:0 0 10px;font-size:clamp(24px,4vw,34px);line-height:1.15}.sub{margin:0;color:var(--muted)}h2{font-size:19px;margin:30px 0 12px;padding-left:12px;border-left:3px solid var(--accent)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin:20px 0}
.card{background:linear-gradient(180deg,var(--panel),rgba(17,26,46,.72));border:1px solid var(--line);border-radius:var(--radius);padding:14px 16px}
.card .k{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.08em}.card .v{font-size:20px;font-weight:750;margin-top:4px;overflow-wrap:anywhere}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);overflow:hidden;margin:10px 0 18px}
th,td{padding:9px 11px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:var(--panel2);color:var(--muted);font-size:11.5px;text-transform:uppercase;letter-spacing:.06em}tr:last-child td{border-bottom:0}
code,pre{font-family:ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace;font-size:12px}code{color:#cfe0ff;overflow-wrap:anywhere}
pre{background:#0a1020;border:1px solid var(--line);border-radius:10px;padding:13px 15px;overflow-x:auto;white-space:pre-wrap}
.badge{display:inline-block;border-radius:999px;padding:2px 8px;font-size:11px;font-weight:700}.badge.changed{background:rgba(255,138,76,.18);color:var(--changed);border:1px solid rgba(255,138,76,.45)}.badge.same{background:rgba(61,220,151,.14);color:var(--ok);border:1px solid rgba(61,220,151,.35)}
ul{color:var(--muted);padding-left:22px}li{margin:5px 0}.note{color:var(--muted);font-size:12.5px}footer{border-top:1px solid var(--line);padding:18px 28px;color:var(--muted);font-size:12px}
</style></head>
<body>
<header><div class="wrap"><p class="eyebrow">NREA / Unity build hardening</p><h1>Unity $(Html-Encode $hardMeta.unityVersion) baseline vs hardened player</h1><p class="sub">Measured end-to-end on $(Html-Encode $hardMeta.targetPlatform). Generated $genTime. All numbers are MEASURED from the real Unity build and NREA runs.</p></div></header>
<main class="wrap">
<div class="cards">
<div class="card"><div class="k">Unity version</div><div class="v">$(Html-Encode $hardMeta.unityVersion)</div></div>
<div class="card"><div class="k">Scripting backend</div><div class="v">$(Html-Encode $hardMeta.scriptingBackend)</div></div>
<div class="card"><div class="k">Managed stripping</div><div class="v">$(Html-Encode $hardMeta.managedStrippingLevel)</div></div>
<div class="card"><div class="k">Strip engine code</div><div class="v">$(Html-Encode $hardMeta.stripEngineCode)</div></div>
<div class="card"><div class="k">Development build</div><div class="v">$(Html-Encode $hardMeta.development)</div></div>
<div class="card"><div class="k">Runtime bytes delta</div><div class="v">$(Html-Encode $summary.artifacts.bytesDelta)</div></div>
<div class="card"><div class="k">Changed runtime files</div><div class="v">$(Html-Encode $summary.artifacts.changedFileCount)</div></div>
<div class="card"><div class="k">Self-test</div><div class="v">$(Html-Encode $(if ($baseSelf.passed -and $hardSelf.passed -and $markersEqual) { "PASS both" } else { "FAIL" }))</div></div>
</div>

<section><h2>Build hardening settings (read back after build)</h2>
<table><thead><tr><th>Setting</th><th>Value</th></tr></thead><tbody>
<tr><td>Target platform / NamedBuildTarget</td><td>$(Html-Encode $hardMeta.targetPlatform) / $(Html-Encode $hardMeta.namedBuildTarget)</td></tr>
<tr><td>Scripting backend</td><td>$(Html-Encode $hardMeta.scriptingBackend)</td></tr>
<tr><td>IL2CPP module detected</td><td>$(Html-Encode $hardMeta.il2cppModuleDetected) &mdash; $(Html-Encode $hardMeta.il2cppNote)</td></tr>
<tr><td>IL2CPP compiler configuration</td><td>$(Html-Encode $hardMeta.il2cppCompilerConfiguration)</td></tr>
<tr><td>Managed stripping level</td><td>$(Html-Encode $hardMeta.managedStrippingLevel) (requested $(Html-Encode $hardMeta.requestedManagedStrippingLevel))</td></tr>
<tr><td>stripEngineCode</td><td>$(Html-Encode $hardMeta.stripEngineCode) (requested $(Html-Encode $hardMeta.requestedStripEngineCode))</td></tr>
<tr><td>Build options</td><td>$(Html-Encode $optionsText); Development=$(Html-Encode $hardMeta.development)</td></tr>
<tr><td>Build result / errors / warnings</td><td>$(Html-Encode $hardMeta.buildResult); errors=$(Html-Encode $hardMeta.totalErrors), warnings=$(Html-Encode $hardMeta.totalWarnings)</td></tr>
<tr><td>Build size (runtime files)</td><td>$(Format-Bytes $hardMeta.runtimeBytes) across $(Html-Encode $hardMeta.runtimeFiles) files; summary.totalSize=$(Format-Bytes $hardMeta.summaryTotalSizeBytes)</td></tr>
</tbody></table></section>

<section><h2>Build results and artifact comparison</h2>
<table><thead><tr><th>Metric</th><th>Baseline</th><th>Hardened</th><th>Delta</th></tr></thead><tbody>
<tr><td>Unity batchmode exit / compile errors / compile warnings</td><td>$($baseBuild.LogSummary.unityExitCode) / $($baseBuild.LogSummary.compileErrorCount) / $($baseBuild.LogSummary.compileWarningCount)</td><td>$($hardBuild.LogSummary.unityExitCode) / $($hardBuild.LogSummary.compileErrorCount) / $($hardBuild.LogSummary.compileWarningCount)</td><td>&mdash;</td></tr>
<tr><td>Hook metadata size</td><td>$(Format-Bytes $baseHookMeta.totalSizeBytes)</td><td>$(Format-Bytes $hardHookMeta.totalSizeBytes)</td><td>$(Format-Bytes ($summary.artifacts.bytesDelta)) runtime delta</td></tr>
<tr><td>Runtime files (excluding root nrea-* metadata)</td><td>$($summary.artifacts.baselineFiles)</td><td>$($summary.artifacts.hardenedFiles)</td><td>$($summary.artifacts.hardenedFiles - $summary.artifacts.baselineFiles)</td></tr>
<tr><td>Runtime bytes</td><td>$(Format-Bytes $summary.artifacts.baselineBytes)</td><td>$(Format-Bytes $summary.artifacts.hardenedBytes)</td><td>$(Format-Bytes $summary.artifacts.bytesDelta)</td></tr>
<tr><td>Composite artifact SHA-256</td><td><code>$(Html-Encode $summary.artifacts.baselineCompositeSha256)</code></td><td><code>$(Html-Encode $summary.artifacts.hardenedCompositeSha256)</code></td><td>&mdash;</td></tr>
<tr><td>Changed / added / removed files</td><td colspan="3">$($summary.artifacts.changedFileCount) changed, $($summary.artifacts.addedFileCount) added, $($summary.artifacts.removedFileCount) removed</td></tr>
</tbody></table></section>

<section><h2>Player self-test</h2>
<table><thead><tr><th>Build</th><th>Exit code</th><th>Marker</th><th>Passed</th></tr></thead><tbody>
<tr><td>baseline</td><td>$($baseSelf.exitCode)</td><td><code>$(Html-Encode $baseSelf.marker)</code></td><td>$(Html-Encode $baseSelf.passed)</td></tr>
<tr><td>hardened</td><td>$($hardSelf.exitCode)</td><td><code>$(Html-Encode $hardSelf.marker)</code></td><td>$(Html-Encode $hardSelf.passed)</td></tr>
<tr><td colspan="4">Markers equal: <strong>$(Html-Encode $markersEqual)</strong></td></tr>
</tbody></table></section>

<section><h2>Benchmark: 5 functional runs with memory sampling</h2>
<table><thead><tr><th>Build</th><th>Functional</th><th>Min</th><th>Median</th><th>Max</th><th>Startup</th><th>Peak working set</th><th>Raw run ms</th></tr></thead><tbody>
$benchRows</tbody></table>
<p class="note">Memory is the peak working set sampled every 5 ms during the functional runs by NREA. Timings vary with machine load; raw per-run values are included.</p></section>

<section><h2>Changed runtime artifact files</h2>
<table><thead><tr><th>Path</th><th>Baseline bytes</th><th>Hardened bytes</th><th>Delta bytes</th><th>SHA-256 (prefix)</th></tr></thead><tbody>
$changedRows</tbody></table></section>

<section><h2>Key files</h2>
<table><thead><tr><th>Path</th><th>Baseline size</th><th>Hardened size</th><th>Baseline SHA-256</th><th>Hardened SHA-256</th><th>Status</th></tr></thead><tbody>
$keyRows</tbody></table></section>

<section><h2>Managed assemblies</h2>
<table><thead><tr><th>Path</th><th>Baseline size</th><th>Hardened size</th><th>Baseline SHA-256 (prefix)</th><th>Hardened SHA-256 (prefix)</th><th>Status</th></tr></thead><tbody>
$managedRows</tbody></table></section>

<section><h2>Scan, protect and verify</h2>
<table><thead><tr><th>Build</th><th>Original scan findings</th><th>Protect (standard)</th><th>Verify protected</th><th>Protected scan findings</th></tr></thead><tbody>
$scanRows</tbody></table></section>

<section><h2>Honest limitations</h2>
<ul>
<li>IL2CPP module availability: $(Html-Encode $hardMeta.il2cppNote)</li>
<li>Managed stripping reduces metadata/code and engine code but does not obfuscate business logic; client-side checks remain inspectable and tamper-evident at best, not tamper-proof.</li>
<li>NREA <code>protect</code> here writes a deterministic integrity manifest and archives/removes policy findings; it is separate from Unity build-level hardening.</li>
<li>Unity build summaries on this editor version can report zero total time in hook metadata; measured folder sizes and NREA benchmark numbers are used instead.</li>
</ul></section>

<section><h2>Reproduce</h2>
<pre>powershell -ExecutionPolicy Bypass -File scripts/unity-hardened-e2e.ps1</pre>
<p class="note">Raw evidence: <code>benchmarks/raw/unity-demo-hardened/</code>. Dashboard: <code>benchmarks/results/unity-demo-hardened-dashboard.html</code>.</p></section>
</main>
<footer>NREA - Protect. Verify. Prove. Measurement labels: MEASURED. Generated from real Unity batchmode and NREA CLI runs.</footer>
</body></html>
"@
    Write-Utf8NoBom -Path $dashboard -Text $html

    Scrub-AllEvidence
    $leftover = @(Get-ChildItem -LiteralPath $raw -Filter *.json -File | Where-Object {
        (Get-Content -Raw -LiteralPath $_.FullName) -match '(?i)C:[\\/]+Users[\\/]+'
    })
    if ($leftover.Count -gt 0) { throw "Personal path remained in evidence: $($leftover[0].Name)" }
    if ((Get-Content -Raw -LiteralPath $dashboard) -match '(?i)C:[\\/]+Users[\\/]+') {
        throw "Personal path remained in dashboard"
    }

    $exitCode = 0
    Write-Host "== done. Evidence: $rawRel\, dashboard: $dashboardRel =="
} finally {
    Scrub-AllEvidence
    if ($tempRoot -and (Test-Path $tempRoot)) {
        if ($env:NREA_UNITY_KEEP_TEMP -eq "1" -or $exitCode -ne 0) {
            Write-Host "== keeping temporary build/log folder: $tempRoot =="
        } else {
            Remove-Item -Recurse -Force $tempRoot
        }
    }
}
