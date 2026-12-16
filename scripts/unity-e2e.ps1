# End-to-end NREA pipeline on the first-party synthetic Unity fixture.
# Builds the Unity player in batchmode, lets the NREA build hook write metadata
# (and run its post-build scan), then runs scan / protect / verify / benchmark
# and writes raw JSON evidence under benchmarks/raw/<EvidenceName>/ and the
# HTML dashboard under benchmarks/results/<EvidenceName>-dashboard.html.
#
# Usage (from repo root):
#   powershell -ExecutionPolicy Bypass -File scripts/unity-e2e.ps1
# Optional:
#   -EvidenceName <name>   evidence folder/file prefix (default: unity-demo,
#                          or the NREA_UNITY_EVIDENCE environment variable)
#   -CopyToTemp            build from a temporary copy of the fixture instead of
#                          fixtures/unity-demo in place; the copy's
#                          Packages/manifest.json points at the absolute local
#                          package path and its ProjectVersion.txt is set to the
#                          selected Unity editor version.
#   $env:NREA_UNITY_PATH = full path to Unity.exe (default: 6000.7.0f1, then 6000.6.11f1)
#   $env:NREA_UNITY_KEEP_TEMP = "1" keeps the temporary project copy for debugging.
param(
    [string]$EvidenceName = $(if ($env:NREA_UNITY_EVIDENCE) { $env:NREA_UNITY_EVIDENCE } else { "unity-demo" }),
    [switch]$CopyToTemp
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if ($EvidenceName -notmatch '^[A-Za-z0-9._-]+$') {
    throw "Invalid -EvidenceName '$EvidenceName': use only letters, digits, dot, dash, underscore."
}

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
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Get-UserNameScrubbed {
    param([string]$Text, [string]$ProjectPath)
    if ($null -eq $Text) { return $Text }
    $out = $Text
    if ($ProjectPath) {
        $out = $out.Replace($ProjectPath, "<project>")
        $out = $out.Replace(($ProjectPath -replace '\\', '/'), "<project>")
    }
    $out = [regex]::Replace($out, '(?i)C:[\\/]+Users[\\/]+[^\\/"\s]+', '<user-home>')
    return $out
}

function Get-SelfTestMarker {
    param([string]$LogPath)
    if (-not (Test-Path $LogPath)) { return $null }
    $line = Get-Content $LogPath | Select-String -Pattern "NREA-UNITY-DEMO SELF-TEST" | Select-Object -First 1
    if ($null -eq $line) { return $null }
    return $line.Line.Trim()
}

$unity = Find-Unity
Write-Host "== Unity Editor: $unity =="

$nrea = Join-Path $root "target\release\nrea.exe"
if (-not (Test-Path $nrea)) {
    Write-Host "== build nrea (release) =="
    cargo build --release -p nrea-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
}
$nrea = (Resolve-Path $nrea).Path

$fixture = Join-Path $root "fixtures\unity-demo"
$project = $fixture
$tempProject = $null
$removedModules = @()
if ($CopyToTemp) {
    $tempProject = Join-Path $env:TEMP ("nrea-unity-project-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tempProject | Out-Null
    foreach ($item in @("Assets", "Packages", "ProjectSettings", "nrea.policy.json", ".gitignore")) {
        $src = Join-Path $fixture $item
        if (Test-Path $src) {
            Copy-Item -Recurse -Force $src (Join-Path $tempProject $item)
        }
    }
    # Point the package manifest at the absolute local package path so the copy
    # works outside the repository tree. Drop the stale lock file so Unity
    # re-resolves the local package.
    $packagePath = ((Join-Path $root "integrations\unity") -replace '\\', '/')
    $manifestPath = Join-Path $tempProject "Packages\manifest.json"
    $manifest = Get-Content -Raw $manifestPath | ConvertFrom-Json
    $manifest.dependencies.'com.nrea.shield' = "file:$packagePath"
    # Drop built-in module dependencies that this Unity editor does not ship
    # (for example 6000.6.11f1 lacks localizationruntime/smartstrings/spritemask).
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
    if ($removedModules.Count -gt 0) {
        Write-Host ("== temp copy manifest: removed built-in modules not shipped by this editor: " + ($removedModules -join ", ") + " ==")
    }
    Write-Utf8NoBom -Path $manifestPath -Text ($manifest | ConvertTo-Json -Depth 10)
    $lockPath = Join-Path $tempProject "Packages\packages-lock.json"
    if (Test-Path $lockPath) { Remove-Item -Force $lockPath }

    # A project saved by a different Unity editor version gets its
    # ProjectVersion.txt set to the selected editor version in the copy only.
    $editorDir = Split-Path $unity -Parent
    $versionDir = Split-Path $editorDir -Parent
    $selectedVersion = Split-Path $versionDir -Leaf
    if ($selectedVersion -match '^\d+\.\d+\.\d+[a-z]\d+$') {
        $projectVersionPath = Join-Path $tempProject "ProjectSettings\ProjectVersion.txt"
        $currentVersion = ""
        if (Test-Path $projectVersionPath) {
            $line = Get-Content $projectVersionPath | Select-String -Pattern '^m_EditorVersion:\s*(\S+)' | Select-Object -First 1
            if ($line) { $currentVersion = $line.Matches[0].Groups[1].Value }
        }
        if ($currentVersion -ne $selectedVersion) {
            Write-Utf8NoBom -Path $projectVersionPath -Text ("m_EditorVersion: $selectedVersion`n")
            Write-Host "== temp copy ProjectVersion.txt set to $selectedVersion (fixture was $currentVersion) =="
        }
    }
    $project = $tempProject
    Write-Host "== temporary fixture copy: $project =="
}

$policy = Join-Path $project "nrea.policy.json"
$release = Join-Path $project "Builds\Windows64"
$exe = Join-Path $release "NreaUnityDemo.exe"

$rawRel = "benchmarks\raw\$EvidenceName"
$raw = Join-Path $root $rawRel
$dashboardRel = "benchmarks\results\$EvidenceName-dashboard.html"
$dashboard = Join-Path $root $dashboardRel
New-Item -ItemType Directory -Force -Path $raw, (Join-Path $root "benchmarks\results") | Out-Null
$logDir = Join-Path $env:TEMP ("nrea-unity-e2e-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$unityLog = Join-Path $logDir "unity-build.log"

function Invoke-Nrea {
    param([string[]]$NreaArgs, [switch]$AllowGate)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $nrea @NreaArgs 2>&1 | ForEach-Object { Write-Host "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($code -ne 0 -and -not ($AllowGate -and $code -eq 1)) {
        throw "nrea $($NreaArgs -join ' ') failed with exit code $code"
    }
    return $code
}

$exitCode = 1
try {
    if (Test-Path $release) {
        Remove-Item -Recurse -Force $release
    }

    Write-Host "== build Unity fixture (batchmode, Windows Standalone 64) =="
    $env:NREA_BIN = $nrea
    $env:NREA_UNITY_OUTPUT = $exe
    $env:NREA_UNITY_SCAN_ON_BUILD = "1"
    & $unity -batchmode -nographics -quit -projectPath $project `
        -executeMethod Nrea.DemoEditor.NreaDemoBuild.BuildWindows64 `
        -logFile $unityLog | Out-Null
    $unityExit = $LASTEXITCODE
    Write-Host "Unity exit code: $unityExit (log: $unityLog)"

    # Capture build log facts (result line, compile errors/warnings, NREA hook lines).
    $logLines = @()
    if (Test-Path $unityLog) { $logLines = @(Get-Content $unityLog) }
    $resultLines = @($logLines | Select-String -Pattern "\[NreaDemo\] Build result:" | ForEach-Object { $_.Line.Trim() })
    $compileErrors = @($logLines | Select-String -Pattern "error CS\d+" | ForEach-Object { $_.Line.Trim() } | Select-Object -Unique)
    $compileWarnings = @($logLines | Select-String -Pattern "warning CS\d+" | ForEach-Object { $_.Line.Trim() } | Select-Object -Unique)
    $nreaLogLines = @($logLines | Select-String -Pattern "\[NREA Shield\]|\[NreaDemo\]" | ForEach-Object { $_.Line.Trim() } | Select-Object -Unique)
    $buildSummary = [ordered]@{
        schema = "nrea.unity.e2e.buildlog.v1"
        evidenceName = $EvidenceName
        unityExeVersionDir = (Split-Path (Split-Path (Split-Path $unity -Parent) -Parent) -Leaf)
        unityExitCode = $unityExit
        buildResultLines = @($resultLines | ForEach-Object { Get-UserNameScrubbed -Text $_ -ProjectPath $project })
        compileErrorCount = $compileErrors.Count
        compileErrors = @($compileErrors | ForEach-Object { Get-UserNameScrubbed -Text $_ -ProjectPath $project })
        compileWarningCount = $compileWarnings.Count
        compileWarnings = @($compileWarnings | ForEach-Object { Get-UserNameScrubbed -Text $_ -ProjectPath $project })
        nreaLogLines = @($nreaLogLines | ForEach-Object { Get-UserNameScrubbed -Text $_ -ProjectPath $project })
        removedBuiltInModules = @($removedModules)
        builtFromTempCopy = [bool]$CopyToTemp
    }
    Write-Utf8NoBom -Path (Join-Path $raw "unity-build-log-summary.json") -Text ($buildSummary | ConvertTo-Json -Depth 6)
    foreach ($l in $resultLines) { Write-Host $l }
    Write-Host "Compile errors: $($compileErrors.Count); compile warnings: $($compileWarnings.Count)"

    if ($unityExit -ne 0) {
        if (Test-Path $unityLog) {
            Get-Content $unityLog | Select-String -Pattern "error CS|error:|Exception|An error occurred|Build failed|license|License" |
                Select-Object -First 40 | ForEach-Object { Write-Host $_.Line }
        }
        throw "Unity batchmode build failed with exit code $unityExit"
    }
    if (-not (Test-Path $exe)) { throw "Unity build did not produce $exe" }
    if (-not (Test-Path (Join-Path $release "nrea-build-metadata.json"))) {
        throw "NreaBuildHook did not write nrea-build-metadata.json"
    }

    # Copy hook metadata into evidence with outputPath/buildFolder replaced by
    # repository-relative labels (no absolute or personal paths in evidence).
    $metaText = Get-Content -Raw (Join-Path $release "nrea-build-metadata.json")
    $trimChars = [char[]]@('\', '/')
    $relOutput = (($exe.Substring($project.Length)).TrimStart($trimChars)) -replace '\\', '/'
    $relFolder = (($release.Substring($project.Length)).TrimStart($trimChars)) -replace '\\', '/'
    $metaText = [regex]::Replace($metaText, '"outputPath":\s*"(?:[^"\\]|\\.)*"', '"outputPath": "' + $relOutput + '"')
    $metaText = [regex]::Replace($metaText, '"buildFolder":\s*"(?:[^"\\]|\\.)*"', '"buildFolder": "' + $relFolder + '"')
    Write-Utf8NoBom -Path (Join-Path $raw "unity-build-metadata.json") -Text $metaText

    if (Test-Path (Join-Path $release "nrea-report.json")) {
        Copy-Item (Join-Path $release "nrea-report.json") (Join-Path $raw "unity-hook-scan-report.json") -Force
    } else {
        Write-Host "WARNING: hook scan report nrea-report.json was not found in build folder"
    }

    Write-Host "== Unity player smoke test (baseline) =="
    $smokeLog = Join-Path $logDir "player-smoke.log"
    $smoke = Start-Process -FilePath $exe -ArgumentList @("-batchmode", "-nographics", "--self-test", "-logFile", $smokeLog) -PassThru -Wait
    $baselineMarker = Get-SelfTestMarker -LogPath $smokeLog
    Write-Host "Player self-test exit code: $($smoke.ExitCode)"
    Write-Host "Player self-test marker: $baselineMarker"
    if ($smoke.ExitCode -ne 0) { throw "Unity player self-test failed" }

    $work = Join-Path $env:TEMP ("nrea-unity-protect-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    $out = Join-Path $work "protected"
    try {
        Write-Host "== nrea scan (baseline) =="
        $null = Invoke-Nrea -AllowGate -NreaArgs @("scan", $release, "--policy", $policy, "--json", "$raw\scan-baseline.json")
        Write-Host "== nrea protect --dry-run =="
        $null = Invoke-Nrea -NreaArgs @("protect", $release, "--output", $out, "--dry-run", "--policy", $policy, "--json", "$raw\protect-dryrun.json")
        if (Test-Path $out) { throw "dry-run created output directory" }
        Write-Host "== nrea protect (standard) =="
        $null = Invoke-Nrea -AllowGate -NreaArgs @("protect", $release, "--output", $out, "--policy", $policy, "--json", "$raw\protect.json")
        Write-Host "== nrea verify (protected) =="
        $null = Invoke-Nrea -NreaArgs @("verify", $out, "--json", "$raw\verify.json")
        Write-Host "== nrea compare =="
        $null = Invoke-Nrea -NreaArgs @("compare", $release, $out, "--policy", $policy, "--json", "$raw\compare.json")
        Write-Host "== nrea scan (protected) =="
        $null = Invoke-Nrea -AllowGate -NreaArgs @("scan", $out, "--policy", $policy, "--json", "$raw\scan-protected.json")

        Write-Host "== Unity player self-test (protected) =="
        $protExe = Join-Path $out "NreaUnityDemo.exe"
        $protLog = Join-Path $logDir "player-protected-selftest.log"
        $protSmoke = Start-Process -FilePath $protExe -ArgumentList @("-batchmode", "-nographics", "--self-test", "-logFile", $protLog) -PassThru -Wait
        $protectedMarker = Get-SelfTestMarker -LogPath $protLog
        Write-Host "Protected self-test exit code: $($protSmoke.ExitCode)"
        Write-Host "Protected self-test marker: $protectedMarker"
        if ($protSmoke.ExitCode -ne 0) { throw "Protected Unity player self-test failed" }

        $selfTestEvidence = [ordered]@{
            schema = "nrea.unity.e2e.selftest.v1"
            evidenceName = $EvidenceName
            baseline = [ordered]@{
                exitCode = $smoke.ExitCode
                marker = $baselineMarker
                passed = ($smoke.ExitCode -eq 0 -and $baselineMarker -like "NREA-UNITY-DEMO SELF-TEST PASS*")
            }
            protected = [ordered]@{
                exitCode = $protSmoke.ExitCode
                marker = $protectedMarker
                passed = ($protSmoke.ExitCode -eq 0 -and $protectedMarker -like "NREA-UNITY-DEMO SELF-TEST PASS*")
            }
            measurement = "MEASURED"
        }
        Write-Utf8NoBom -Path (Join-Path $raw "self-test.json") -Text ($selfTestEvidence | ConvertTo-Json -Depth 6)

        Write-Host "== controlled tampering must fail verification =="
        $tamper = Join-Path $work "tamper"
        Copy-Item -Recurse $out $tamper
        Add-Content -Path (Join-Path $tamper "NreaUnityDemo_Data\Managed\Assembly-CSharp.dll") -Value " "
        $tamperCode = Invoke-Nrea -AllowGate -NreaArgs @("verify", $tamper, "--json", "$raw\verify-tampered.json")
        if ($tamperCode -ne 1) { throw "tamper test did not fail verification (exit code $tamperCode)" }

        Write-Host "== nrea benchmark (baseline vs protected) =="
        $baseCmd = "`"$exe`" -batchmode -nographics --self-test"
        $protCmd = "`"$protExe`" -batchmode -nographics --self-test"
        $null = Invoke-Nrea -AllowGate -NreaArgs @("benchmark", $release, "--command", $baseCmd, "--runs", "5", "--json", "$raw\benchmark-baseline.json")
        $null = Invoke-Nrea -AllowGate -NreaArgs @("benchmark", $out, "--command", $protCmd, "--runs", "5", "--json", "$raw\benchmark-protected.json")

        Write-Host "== nrea report (HTML dashboard) =="
        $null = Invoke-Nrea -NreaArgs @(
            "report", "--input", "$raw\scan-protected.json", "--format", "html",
            "--output", $dashboard,
            "--protect", "$raw\protect.json", "--compare", "$raw\compare.json",
            "--verify", "$raw\verify.json", "--benchmark", "$raw\benchmark-protected.json"
        )
    } finally {
        if (Test-Path $work) { Remove-Item -Recurse -Force $work }
    }

    $exitCode = 0
    Write-Host "== done. Unity build verified. Evidence: $rawRel\, $dashboardRel =="
} finally {
    if ($tempProject -and (Test-Path $tempProject)) {
        if ($env:NREA_UNITY_KEEP_TEMP -eq "1") {
            Write-Host "== keeping temporary fixture copy: $tempProject =="
        } else {
            Remove-Item -Recurse -Force $tempProject
        }
    }
    if ($exitCode -ne 0 -and (Test-Path $logDir)) {
        Write-Host "== Unity/player logs kept for diagnosis: $logDir =="
    }
}
