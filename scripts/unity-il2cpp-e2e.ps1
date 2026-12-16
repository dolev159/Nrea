# End-to-end NREA pipeline verifying a real Unity IL2CPP hardened build of
# fixtures/unity-demo against a Mono baseline built with the same editor.
#
# Feasibility:
#   The script first checks every installed Unity editor for a complete Windows
#   Standalone IL2CPP module (Variations\il2cpp, win64_player_*_il2cpp,
#   Editor\Data\il2cpp\build\deploy\il2cpp.exe, Editor\Data\il2cpp\libil2cpp)
#   and for a C++ toolchain (Visual Studio Build Tools with MSVC + Windows SDK).
#   If no editor has the IL2CPP module, the script does NOT fabricate results:
#   it writes benchmarks/raw/unity-demo-il2cpp/feasibility.json and
#   il2cpp-summary.json with status=blocked, moduleDetected=false and the exact
#   reason, then exits 0 so the honest blocker evidence is kept.
#
# When feasible, both players are built in a temporary copy of fixtures/unity-demo
# with the selected editor so tracked ProjectSettings and the existing baseline
# build in fixtures/unity-demo/Builds/Windows64 are never modified:
#   baseline -> NreaDemoBuild.BuildWindows64        (Mono2x)
#   il2cpp   -> NreaDemoBuild.BuildWindows64Il2Cpp  (IL2CPP, High stripping,
#               stripEngineCode, Il2CppCompilerConfiguration.Release)
# Then: player --self-test, artifact comparison, nrea compare, scan, protect,
# verify, protected scan, benchmark --runs 5 for both builds. Raw evidence goes
# to benchmarks/raw/unity-demo-il2cpp/ and the dashboard to
# benchmarks/results/unity-demo-il2cpp-dashboard.html. Personal paths are scrubbed.
#
# Usage (from repo root):
#   powershell -ExecutionPolicy Bypass -File scripts/unity-il2cpp-e2e.ps1
# Optional environment variables:
#   $env:NREA_UNITY_PATH = full path to Unity.exe to use (must have IL2CPP module;
#                          when unset, editors with a complete IL2CPP module are preferred)
#   $env:NREA_UNITY_KEEP_TEMP = "1" keeps the temporary project/work folder
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$evidenceName = "unity-demo-il2cpp"
$rawRel = "benchmarks\raw\$evidenceName"
$raw = Join-Path $root $rawRel
$dashboardRel = "benchmarks\results\$evidenceName-dashboard.html"
$dashboard = Join-Path $root $dashboardRel
$resultsDir = Join-Path $root "benchmarks\results"
New-Item -ItemType Directory -Force -Path $raw, $resultsDir | Out-Null

$tempProject = $null
$tempRoot = $null
$exitCode = 1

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
    $out = [regex]::Replace($out, '(?i)[A-Z]:[\\/]+Program Files(?: \(x86\))?[\\/]+[^"''\s,;<>]+', '<install-path>')
    return $out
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

function Get-EditorFeasibility {
    param([string]$UnityExe)
    $editorDir = Split-Path $UnityExe -Parent
    $editorRoot = Split-Path $editorDir -Parent
    $versionDir = Split-Path $editorRoot -Leaf
    $dataDir = Join-Path $editorDir "Data"
    $variationsDir = Join-Path $dataDir "PlaybackEngines\windowsstandalonesupport\Variations"
    $variations = @()
    if (Test-Path -LiteralPath $variationsDir) {
        $variations = @(Get-ChildItem -LiteralPath $variationsDir -Directory | Select-Object -ExpandProperty Name | Sort-Object)
    }
    $il2cppVariations = @($variations | Where-Object { $_ -match 'il2cpp' })
    $checks = [ordered]@{
        il2cppManagedVariation = (Test-Path -LiteralPath (Join-Path $variationsDir "il2cpp"))
        win64NonDevelopmentIl2cppPlayer = (Test-Path -LiteralPath (Join-Path $variationsDir "win64_player_nondevelopment_il2cpp"))
        win64DevelopmentIl2cppPlayer = (Test-Path -LiteralPath (Join-Path $variationsDir "win64_player_development_il2cpp"))
        il2cppCompilerExe = (Test-Path -LiteralPath (Join-Path $dataDir "il2cpp\build\deploy\il2cpp.exe"))
        unityLinkerExe = (Test-Path -LiteralPath (Join-Path $dataDir "il2cpp\build\deploy\UnityLinker.exe"))
        il2cppLib = (Test-Path -LiteralPath (Join-Path $dataDir "il2cpp\libil2cpp"))
    }
    $complete = $true
    foreach ($k in $checks.Keys) { if (-not $checks[$k]) { $complete = $false } }

    $moduleEntry = $null
    $modulesPath = Join-Path $editorRoot "modules.json"
    if (Test-Path -LiteralPath $modulesPath) {
        try {
            $mods = Get-Content -Raw -LiteralPath $modulesPath | ConvertFrom-Json
            $m = @($mods | Where-Object { $_.id -eq "windows-il2cpp" }) | Select-Object -First 1
            if ($null -ne $m) {
                $moduleEntry = [ordered]@{
                    id = $m.id
                    name = $m.name
                    downloadSizeBytes = $m.downloadSize
                    installedSizeBytes = $m.installedSize
                    downloadUrlHost = $(try { ([uri]$m.downloadUrl).Host } catch { $null })
                }
            }
        } catch {
            $moduleEntry = [ordered]@{ error = "Could not parse modules.json: " + $_.Exception.Message }
        }
    }

    return [ordered]@{
        unityVersionDir = $versionDir
        unityExe = $UnityExe
        playbackEngines = @(if (Test-Path -LiteralPath (Join-Path $dataDir "PlaybackEngines")) { Get-ChildItem -LiteralPath (Join-Path $dataDir "PlaybackEngines") -Directory | Select-Object -ExpandProperty Name | Sort-Object } else { @() })
        variations = @($variations)
        il2cppVariationDirs = @($il2cppVariations)
        checks = $checks
        moduleComplete = $complete
        moduleDetected = $complete
        modulesJsonWindowsIl2cpp = $moduleEntry
    }
}

function Get-ToolchainFeasibility {
    $result = [ordered]@{
        vswherePresent = $false
        visualStudioBuildToolsDetected = $false
        msvcToolsets = @()
        clExeFound = $false
        linkExeFound = $false
        windowsSdkVersions = @()
        cppToolchainReady = $false
    }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path -LiteralPath $vswhere) {
        $result.vswherePresent = $true
        $paths = @(& $vswhere -all -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null | Where-Object { $_ -and $_.Trim().Length -gt 0 })
        if ($paths.Count -gt 0) {
            $result.visualStudioBuildToolsDetected = $true
            $toolsets = @()
            foreach ($vsPath in $paths) {
                $msvcRoot = Join-Path $vsPath.Trim() "VC\Tools\MSVC"
                if (Test-Path -LiteralPath $msvcRoot) {
                    foreach ($t in @(Get-ChildItem -LiteralPath $msvcRoot -Directory)) {
                        $toolsets += $t.Name
                        if (Test-Path -LiteralPath (Join-Path $t.FullName "bin\Hostx64\x64\cl.exe")) { $result.clExeFound = $true }
                        if (Test-Path -LiteralPath (Join-Path $t.FullName "bin\Hostx64\x64\link.exe")) { $result.linkExeFound = $true }
                    }
                }
            }
            $result.msvcToolsets = @($toolsets | Sort-Object -Unique)
        }
    }
    $sdkLib = Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\Lib"
    if (Test-Path -LiteralPath $sdkLib) {
        $result.windowsSdkVersions = @(Get-ChildItem -LiteralPath $sdkLib -Directory | Select-Object -ExpandProperty Name | Sort-Object)
    }
    $result.cppToolchainReady = ($result.visualStudioBuildToolsDetected -and $result.clExeFound -and $result.linkExeFound -and ($result.windowsSdkVersions.Count -gt 0))
    return $result
}

function Get-HubFeasibility {
    $checked = @(
        "C:\Program Files\Unity Hub\Unity Hub.exe",
        "C:\Program Files\Unity\Hub\Unity Hub.exe",
        "C:\Program Files (x86)\Unity Hub\Unity Hub.exe",
        "%LOCALAPPDATA%\Programs\Unity Hub\Unity Hub.exe"
    )
    $found = $null
    foreach ($p in $checked) {
        $expanded = [Environment]::ExpandEnvironmentVariables($p)
        if (Test-Path -LiteralPath $expanded) { $found = $p; break }
    }
    return [ordered]@{
        hubExeFound = ($null -ne $found)
        hubExePath = $found
        checkedPaths = @($checked)
    }
}

# ---------------------------------------------------------------------------
# 1. Feasibility check (no installation attempted; no fabricated results)
# ---------------------------------------------------------------------------
$candidateEditors = @()
if ($env:NREA_UNITY_PATH -and (Test-Path -LiteralPath $env:NREA_UNITY_PATH)) {
    $candidateEditors += (Resolve-Path -LiteralPath $env:NREA_UNITY_PATH).Path
} else {
    $hubEditors = @()
    $editorRootDir = "C:\Program Files\Unity\Hub\Editor"
    if (Test-Path -LiteralPath $editorRootDir) {
        foreach ($d in @(Get-ChildItem -LiteralPath $editorRootDir -Directory)) {
            $exe = Join-Path $d.FullName "Editor\Unity.exe"
            if (Test-Path -LiteralPath $exe) { $hubEditors += $exe }
        }
    }
    $candidateEditors += @($hubEditors | Sort-Object -Descending -Unique)
    foreach ($known in @(
        "C:\Program Files\Unity\Hub\Editor\6000.7.0f1\Editor\Unity.exe",
        "C:\Program Files\Unity\Hub\Editor\6000.6.11f1\Editor\Unity.exe"
    )) {
        if ((Test-Path -LiteralPath $known) -and ($candidateEditors -notcontains $known)) { $candidateEditors += $known }
    }
}

$editors = @()
foreach ($exe in $candidateEditors) { $editors += Get-EditorFeasibility -UnityExe $exe }
$toolchain = Get-ToolchainFeasibility
$hub = Get-HubFeasibility

$selected = $null
foreach ($ed in $editors) {
    if ($ed.moduleComplete) { $selected = $ed; break }
}

$generatedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
if ($null -eq $selected) {
    $reason = "No installed Unity editor has a complete Windows Standalone IL2CPP module. Checked: " +
        (@($editors | ForEach-Object { $_.unityVersionDir + " (moduleComplete=" + $_.moduleComplete + ", il2cppVariations=" + (@($_.il2cppVariationDirs) -join "|") + ")" }) -join "; ") +
        ". Unity Hub executable found at common paths: " + $hub.hubExeFound +
        ". Automatic installation was not attempted; install 'Windows Build Support (IL2CPP)' for the target editor via Unity Hub (documented Hub CLI: 'Unity Hub.exe -- --headless install-modules --version <version> --module windows-il2cpp') and rerun."
    $feasibility = [ordered]@{
        schema = "nrea.unity.il2cpp.feasibility.v1"
        evidenceName = $evidenceName
        generatedUtc = $generatedUtc
        measurement = "MEASURED"
        status = "blocked"
        moduleDetected = $false
        selectedEditor = $null
        reason = $reason
        editors = @($editors)
        cppToolchain = $toolchain
        hub = $hub
        commandsAttempted = @(
            "Enumerate C:\Program Files\Unity\Hub\Editor\*\Editor\Unity.exe",
            "For each editor: check Variations\il2cpp, win64_player_nondevelopment_il2cpp, win64_player_development_il2cpp, Editor\Data\il2cpp\build\deploy\il2cpp.exe, UnityLinker.exe, Editor\Data\il2cpp\libil2cpp",
            "vswhere -all -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath",
            "Check Windows Kits\10\Lib versions"
        )
        errors = @($reason)
        installationAttempted = $false
        installationNote = "IL2CPP module not available in any installed editor; no IL2CPP build or NREA IL2CPP measurements were produced."
    }
    Write-Utf8NoBom -Path (Join-Path $raw "feasibility.json") -Text ($feasibility | ConvertTo-Json -Depth 12)
    $blockedSummary = [ordered]@{
        schema = "nrea.unity.il2cpp.summary.v1"
        evidenceName = $evidenceName
        generatedUtc = $generatedUtc
        measurement = "MEASURED"
        status = "blocked"
        moduleDetected = $false
        reason = $reason
        il2cppBuildVerified = $false
        il2cppResultsFabricated = $false
        monoHardenedPathReference = "benchmarks/raw/unity-demo-hardened/hardening-summary.json"
    }
    Write-Utf8NoBom -Path (Join-Path $raw "il2cpp-summary.json") -Text ($blockedSummary | ConvertTo-Json -Depth 10)
    Scrub-AllEvidence
    Write-Host "== STATUS=blocked: $reason =="
    $exitCode = 0
    exit 0
}

$unity = $selected.unityExe
$unityVersion = $selected.unityVersionDir
$feasibility = [ordered]@{
    schema = "nrea.unity.il2cpp.feasibility.v1"
    evidenceName = $evidenceName
    generatedUtc = $generatedUtc
    measurement = "MEASURED"
    status = "available"
    moduleDetected = $true
    selectedEditor = [ordered]@{
        unityVersionDir = $unityVersion
        unityExe = $unity
        reason = "First installed editor with a complete Windows Standalone IL2CPP module (Variations\il2cpp, win64_player_*_il2cpp, il2cpp.exe, UnityLinker.exe, libil2cpp)."
    }
    editors = @($editors)
    cppToolchain = $toolchain
    hub = $hub
    installationAttempted = $false
    installationNote = "Windows Standalone IL2CPP module already present in Unity $unityVersion; no Hub install or license change was needed."
}
Write-Utf8NoBom -Path (Join-Path $raw "feasibility.json") -Text ($feasibility | ConvertTo-Json -Depth 12)

if (-not $toolchain.cppToolchainReady) {
    $reason = "Unity $unityVersion has the Windows IL2CPP module, but no Visual Studio C++ build tools (cl.exe/link.exe + Windows SDK) were detected; IL2CPP Windows compilation cannot run."
    $feasibility.status = "blocked"
    $feasibility.moduleDetected = $true
    $feasibility.reason = $reason
    Write-Utf8NoBom -Path (Join-Path $raw "feasibility.json") -Text ($feasibility | ConvertTo-Json -Depth 12)
    $blockedSummary = [ordered]@{
        schema = "nrea.unity.il2cpp.summary.v1"
        evidenceName = $evidenceName
        generatedUtc = $generatedUtc
        measurement = "MEASURED"
        status = "blocked"
        moduleDetected = $true
        reason = $reason
        il2cppBuildVerified = $false
        il2cppResultsFabricated = $false
    }
    Write-Utf8NoBom -Path (Join-Path $raw "il2cpp-summary.json") -Text ($blockedSummary | ConvertTo-Json -Depth 10)
    Scrub-AllEvidence
    Write-Host "== STATUS=blocked: $reason =="
    exit 0
}

Write-Host "== Unity Editor selected for IL2CPP: $unity (version dir: $unityVersion) =="
Write-Host "== C++ toolchain: MSVC $($toolchain.msvcToolsets -join ', '); Windows SDK $($toolchain.windowsSdkVersions -join ', ') =="

# ---------------------------------------------------------------------------
# 2. nrea CLI (rebuild release when missing/stale)
# ---------------------------------------------------------------------------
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
    param([string]$Rel, [hashtable]$BaseMap, [hashtable]$Il2CppMap)
    $b = $null
    $h = $null
    if ($BaseMap.ContainsKey($Rel)) { $b = $BaseMap[$Rel] }
    if ($Il2CppMap.ContainsKey($Rel)) { $h = $Il2CppMap[$Rel] }
    $changed = $true
    if ($null -ne $b -and $null -ne $h) {
        $changed = (($b.size -ne $h.size) -or ($b.sha256 -ne $h.sha256))
    } elseif ($null -eq $b -and $null -eq $h) {
        $changed = $false
    }
    return [ordered]@{
        path = $Rel
        baseline = $(if ($null -ne $b) { [ordered]@{ size = $b.size; sha256 = $b.sha256 } } else { $null })
        il2cpp = $(if ($null -ne $h) { [ordered]@{ size = $h.size; sha256 = $h.sha256 } } else { $null })
        changed = $changed
    }
}

# ---------------------------------------------------------------------------
# 3. Prepare temporary fixture copy and build baseline (Mono) + IL2CPP
# ---------------------------------------------------------------------------
$fixture = Join-Path $root "fixtures\unity-demo"
$tempRoot = Join-Path $env:TEMP ("nrea-unity-il2cpp-" + [guid]::NewGuid().ToString("N"))
$tempProject = Join-Path $tempRoot "project"
$work = Join-Path $tempRoot "work"
$logDir = Join-Path $tempRoot "logs"
New-Item -ItemType Directory -Force -Path $tempProject, $work, $logDir | Out-Null

try {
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

    if ($unityVersion -match '^\d+\.\d+\.\d+[a-z]\d+$') {
        $projectVersionPath = Join-Path $tempProject "ProjectSettings\ProjectVersion.txt"
        Write-Utf8NoBom -Path $projectVersionPath -Text ("m_EditorVersion: $unityVersion`n")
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
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        & $unity -batchmode -nographics -quit -projectPath $tempProject `
            -executeMethod $Method -logFile $LogPath | Out-Null
        $unityExit = $LASTEXITCODE
        $sw.Stop()
        $wallSeconds = [Math]::Round($sw.Elapsed.TotalSeconds, 3)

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
            schema = "nrea.unity.il2cpp.buildlog.v1"
            evidenceName = $evidenceName
            label = $Label
            buildMethod = $Method
            unityExeVersionDir = $unityVersion
            unityExitCode = $unityExit
            wallClockSeconds = $wallSeconds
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
            measurement = "MEASURED"
        }
        Write-Utf8NoBom -Path (Join-Path $raw "unity-build-log-summary-$Label.json") -Text ($buildSummary | ConvertTo-Json -Depth 8)

        foreach ($l in $resultLines) { Write-Host "  $l" }
        Write-Host "  Unity exit: $unityExit; wall: $wallSeconds s; compile errors: $($compileErrors.Count); compile warnings: $($compileWarnings.Count)"

        $failed = ($unityExit -ne 0) -or (-not (Test-Path $ExePath)) -or (-not $resultOk) -or ($compileErrors.Count -gt 0) -or ($compileWarnings.Count -gt 0)
        if ($failed) {
            $excerpt = @($logLines | Select-String -Pattern "error CS|error:|Exception|An error occurred|Build failed|Aborting batchmode|License|warning CS|il2cpp" |
                Select-Object -First 80 | ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() })
            $failure = [ordered]@{
                schema = "nrea.unity.il2cpp.buildfailure.v1"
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

        if ($Label -eq "il2cpp") {
            $hardMetaSource = Join-Path $outDir "nrea-hardened-build-metadata.json"
            if (-not (Test-Path $hardMetaSource)) { throw "BuildWindows64Il2Cpp did not write nrea-hardened-build-metadata.json" }
            Copy-MetadataScrubbed -SourcePath $hardMetaSource -DestPath (Join-Path $raw "hardening-metadata-il2cpp.json") -RelOutput $relOutput -RelFolder $relFolder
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
    $il2cppExe = Join-Path $tempProject "Builds\Windows64-Il2Cpp\NreaUnityDemo.exe"
    $baseLog = Join-Path $logDir "unity-build-baseline.log"
    $il2cppLog = Join-Path $logDir "unity-build-il2cpp.log"

    $baseBuild = Invoke-UnityBuild -Label "baseline" -Method "Nrea.DemoEditor.NreaDemoBuild.BuildWindows64" -ExePath $baseExe -LogPath $baseLog
    $il2cppBuild = Invoke-UnityBuild -Label "il2cpp" -Method "Nrea.DemoEditor.NreaDemoBuild.BuildWindows64Il2Cpp" -ExePath $il2cppExe -LogPath $il2cppLog

    $baseHookMeta = Get-Content -Raw (Join-Path $raw "unity-build-metadata-baseline.json") | ConvertFrom-Json
    $il2cppHookMeta = Get-Content -Raw (Join-Path $raw "unity-build-metadata-il2cpp.json") | ConvertFrom-Json
    $hardMeta = Get-Content -Raw (Join-Path $raw "hardening-metadata-il2cpp.json") | ConvertFrom-Json

    if ($hardMeta.scriptingBackend -ne "IL2CPP") { throw "IL2CPP build metadata reports scriptingBackend=$($hardMeta.scriptingBackend), expected IL2CPP" }
    if (-not $hardMeta.il2cppModuleDetected) { throw "IL2CPP build metadata reports il2cppModuleDetected=false" }
    if ($hardMeta.il2cppCompilerConfiguration -ne "Release") { throw "IL2CPP compiler configuration read back as $($hardMeta.il2cppCompilerConfiguration), expected Release" }
    if ($hardMeta.managedStrippingLevel -ne "High") { throw "Managed stripping read back as $($hardMeta.managedStrippingLevel), expected High" }
    if (-not $hardMeta.stripEngineCode) { throw "stripEngineCode read back false, expected true" }
    if ($hardMeta.development) { throw "IL2CPP build unexpectedly has Development flag set" }
    if ($baseHookMeta.scriptingBackend -ne "Mono2x") { throw "Baseline build metadata reports scriptingBackend=$($baseHookMeta.scriptingBackend), expected Mono2x" }

    $baseSelf = Invoke-SelfTest -Label "baseline" -ExePath $baseBuild.Exe -LogPath (Join-Path $logDir "player-selftest-baseline.log")
    $il2cppSelf = Invoke-SelfTest -Label "il2cpp" -ExePath $il2cppBuild.Exe -LogPath (Join-Path $logDir "player-selftest-il2cpp.log")
    $markersEqual = ($null -ne $baseSelf.marker) -and ($baseSelf.marker -eq $il2cppSelf.marker)
    $selfTest = [ordered]@{
        schema = "nrea.unity.il2cpp.selftest.v1"
        evidenceName = $evidenceName
        baseline = [ordered]@{ exitCode = $baseSelf.exitCode; marker = $baseSelf.marker; passed = $baseSelf.passed }
        il2cpp = [ordered]@{ exitCode = $il2cppSelf.exitCode; marker = $il2cppSelf.marker; passed = $il2cppSelf.passed }
        markersEqual = $markersEqual
        measurement = "MEASURED"
    }
    Write-Utf8NoBom -Path (Join-Path $raw "self-test.json") -Text ($selfTest | ConvertTo-Json -Depth 8)
    if (-not ($baseSelf.passed -and $il2cppSelf.passed -and $markersEqual)) {
        throw "Self-test failed or markers differ (baseline=$($baseSelf.marker); il2cpp=$($il2cppSelf.marker))"
    }

    # -----------------------------------------------------------------------
    # 4. Artifact comparison (as-built + excluding IL2CPP backup folder)
    # -----------------------------------------------------------------------
    $baseMap = Get-ArtifactMap -Dir $baseBuild.Folder
    $il2cppMap = Get-ArtifactMap -Dir $il2cppBuild.Folder
    $baseBytes = Get-MapBytes -Map $baseMap
    $il2cppBytes = Get-MapBytes -Map $il2cppMap

    $backupPrefix = "NreaUnityDemo_BackUpThisFolder_ButDontShipItWithYourGame/"
    $backupFiles = 0
    [int64]$backupBytes = 0
    foreach ($p in @($il2cppMap.Keys)) {
        if ($p.StartsWith($backupPrefix, [StringComparison]::Ordinal)) {
            $backupFiles++
            $backupBytes += [int64]$il2cppMap[$p].size
        }
    }
    $il2cppExcludingBackupFiles = $il2cppMap.Count - $backupFiles
    $il2cppExcludingBackupBytes = $il2cppBytes - $backupBytes

    $changed = @()
    $removed = @()
    $added = @()
    foreach ($p in @($baseMap.Keys | Sort-Object)) {
        if ($il2cppMap.ContainsKey($p)) {
            $b = $baseMap[$p]
            $h = $il2cppMap[$p]
            if (($b.size -ne $h.size) -or ($b.sha256 -ne $h.sha256)) {
                $changed += [ordered]@{
                    path = $p
                    baselineBytes = $b.size
                    il2cppBytes = $h.size
                    deltaBytes = ($h.size - $b.size)
                    baselineSha256 = $b.sha256
                    il2cppSha256 = $h.sha256
                }
            }
        } else {
            $removed += $p
        }
    }
    foreach ($p in @($il2cppMap.Keys | Sort-Object)) {
        if (-not $baseMap.ContainsKey($p)) { $added += $p }
    }

    $keyPaths = @(
        "NreaUnityDemo.exe",
        "UnityPlayer.dll",
        "UnityCrashHandler64.exe",
        "GameAssembly.dll",
        "NreaUnityDemo_Data/Managed/Assembly-CSharp.dll",
        "NreaUnityDemo_Data/il2cpp_data/Metadata/global-metadata.dat",
        "NreaUnityDemo_Data/globalgamemanagers",
        "NreaUnityDemo_Data/globalgamemanagers.assets",
        "NreaUnityDemo_Data/boot.config"
    )
    $keyEntries = @()
    foreach ($kp in $keyPaths) { $keyEntries += New-KeyFileEntry -Rel $kp -BaseMap $baseMap -Il2CppMap $il2cppMap }

    $managedKeys = @()
    foreach ($p in @($baseMap.Keys) + @($il2cppMap.Keys)) {
        if ($p -match '^NreaUnityDemo_Data/Managed/.*\.dll$') { $managedKeys += $p }
    }
    $managedKeys = @($managedKeys | Sort-Object -Unique)
    $managedEntries = @()
    foreach ($p in $managedKeys) { $managedEntries += New-KeyFileEntry -Rel $p -BaseMap $baseMap -Il2CppMap $il2cppMap }

    $policy = Join-Path $tempProject "nrea.policy.json"
    Write-Host "== nrea compare (baseline vs il2cpp) =="
    $null = Invoke-Nrea -NreaArgs @("compare", $baseBuild.Folder, $il2cppBuild.Folder, "--policy", $policy, "--json", (Join-Path $raw "compare-baseline-vs-il2cpp.json"))

    foreach ($label in @("baseline", "il2cpp")) {
        $build = if ($label -eq "baseline") { $baseBuild } else { $il2cppBuild }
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
    $scanIl2 = Get-Content -Raw (Join-Path $raw "scan-il2cpp.json") | ConvertFrom-Json
    $scanBaseProt = Get-Content -Raw (Join-Path $raw "scan-baseline-protected.json") | ConvertFrom-Json
    $scanIl2Prot = Get-Content -Raw (Join-Path $raw "scan-il2cpp-protected.json") | ConvertFrom-Json
    $protectBase = Get-Content -Raw (Join-Path $raw "protect-baseline.json") | ConvertFrom-Json
    $protectIl2 = Get-Content -Raw (Join-Path $raw "protect-il2cpp.json") | ConvertFrom-Json
    $verifyBase = Get-Content -Raw (Join-Path $raw "verify-baseline.json") | ConvertFrom-Json
    $verifyIl2 = Get-Content -Raw (Join-Path $raw "verify-il2cpp.json") | ConvertFrom-Json
    $benchBase = Get-Content -Raw (Join-Path $raw "benchmark-baseline.json") | ConvertFrom-Json
    $benchIl2 = Get-Content -Raw (Join-Path $raw "benchmark-il2cpp.json") | ConvertFrom-Json

    if (-not $verifyBase.ok) { throw "nrea verify failed on baseline protected output" }
    if (-not $verifyIl2.ok) { throw "nrea verify failed on il2cpp protected output" }
    foreach ($entry in @(@("baseline", $benchBase), @("il2cpp", $benchIl2))) {
        $lbl = $entry[0]
        $bm = $entry[1]
        if ($null -eq $bm.functional) { throw "benchmark ($lbl) has no functional result" }
        if (($bm.functional.runs -ne 5) -or ($bm.functional.passed -ne 5) -or ($bm.functional.failed -ne 0)) {
            throw "benchmark ($lbl) functional gate failed: runs=$($bm.functional.runs) passed=$($bm.functional.passed) failed=$($bm.functional.failed)"
        }
        if ($null -eq $bm.memory_peak_kb) { throw "benchmark ($lbl) did not measure memory_peak_kb" }
    }

    # Group scan findings by rule id for both builds.
    function Get-FindingRules {
        param($Scan)
        $counts = @{}
        foreach ($f in @($Scan.findings)) {
            $rid = [string]$f.rule_id
            if (-not $counts.ContainsKey($rid)) { $counts[$rid] = 0 }
            $counts[$rid]++
        }
        $list = @()
        foreach ($k in @($counts.Keys | Sort-Object)) {
            $list += [ordered]@{ ruleId = $k; count = $counts[$k] }
        }
        return @($list)
    }

    $artifactComparison = [ordered]@{
        schema = "nrea.unity.il2cpp.artifacts.v1"
        evidenceName = $evidenceName
        measurement = "MEASURED"
        excludesRootMetadata = "Root files matching nrea-* are excluded, matching nrea benchmark/compare/protect semantics."
        baseline = [ordered]@{ files = $baseMap.Count; bytes = $baseBytes; compositeSha256 = $benchBase.artifact_sha256 }
        il2cppAsBuilt = [ordered]@{ files = $il2cppMap.Count; bytes = $il2cppBytes; compositeSha256 = $benchIl2.artifact_sha256 }
        il2cppBackupFolder = [ordered]@{
            prefix = $backupPrefix
            files = $backupFiles
            bytes = $backupBytes
            note = "Unity-generated IL2CPP C++ source/PDB backup folder (name says DoNotShipItWithYourGame); not required at runtime."
        }
        il2cppExcludingBackupFolder = [ordered]@{
            files = $il2cppExcludingBackupFiles
            bytes = $il2cppExcludingBackupBytes
            note = "Measured by subtracting the backup folder from the as-built artifact; estimate of shippable runtime size."
        }
        bytesDeltaAsBuilt = ($il2cppBytes - $baseBytes)
        bytesDeltaExcludingBackup = ($il2cppExcludingBackupBytes - $baseBytes)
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
        schema = "nrea.unity.il2cpp.summary.v1"
        evidenceName = $evidenceName
        generatedUtc = $generatedUtc
        measurement = "MEASURED"
        status = "verified"
        il2cppBuildVerified = $true
        il2cppResultsFabricated = $false
        nreaVersion = $nreaVersion
        nreaCargoBuildInvoked = $nreaRebuilt
        unityVersion = $unityVersion
        targetPlatform = $hardMeta.targetPlatform
        feasibility = [ordered]@{
            moduleDetected = $true
            selectedEditorVersion = $unityVersion
            editorsChecked = @($editors | ForEach-Object { [ordered]@{ version = $_.unityVersionDir; moduleDetected = $_.moduleDetected; il2cppVariationDirs = @($_.il2cppVariationDirs) } })
            cppToolchainReady = $toolchain.cppToolchainReady
            msvcToolsets = @($toolchain.msvcToolsets)
            windowsSdkVersions = @($toolchain.windowsSdkVersions)
            installationAttempted = $false
            installationNote = $feasibility.installationNote
        }
        hardening = $hardMeta
        baselineBuild = [ordered]@{
            method = $baseBuild.Method
            unityExitCode = $baseBuild.LogSummary.unityExitCode
            wallClockSeconds = $baseBuild.LogSummary.wallClockSeconds
            compileErrorCount = $baseBuild.LogSummary.compileErrorCount
            compileWarningCount = $baseBuild.LogSummary.compileWarningCount
            buildResultLines = $baseBuild.LogSummary.buildResultLines
            hookMetadata = $baseHookMeta
        }
        il2cppBuild = [ordered]@{
            method = $il2cppBuild.Method
            unityExitCode = $il2cppBuild.LogSummary.unityExitCode
            wallClockSeconds = $il2cppBuild.LogSummary.wallClockSeconds
            compileErrorCount = $il2cppBuild.LogSummary.compileErrorCount
            compileWarningCount = $il2cppBuild.LogSummary.compileWarningCount
            buildResultLines = $il2cppBuild.LogSummary.buildResultLines
            hookMetadata = $il2cppHookMeta
        }
        selfTest = $selfTest
        artifacts = [ordered]@{
            baselineFiles = $baseMap.Count
            baselineBytes = $baseBytes
            il2cppAsBuiltFiles = $il2cppMap.Count
            il2cppAsBuiltBytes = $il2cppBytes
            il2cppBackupFolderFiles = $backupFiles
            il2cppBackupFolderBytes = $backupBytes
            il2cppExcludingBackupFiles = $il2cppExcludingBackupFiles
            il2cppExcludingBackupBytes = $il2cppExcludingBackupBytes
            bytesDeltaAsBuilt = ($il2cppBytes - $baseBytes)
            bytesDeltaExcludingBackup = ($il2cppExcludingBackupBytes - $baseBytes)
            baselineCompositeSha256 = $benchBase.artifact_sha256
            il2cppCompositeSha256 = $benchIl2.artifact_sha256
            changedFileCount = $changed.Count
            addedFileCount = $added.Count
            removedFileCount = $removed.Count
        }
        scans = [ordered]@{
            baseline = [ordered]@{ filesScanned = $scanBase.files_scanned; totalBytes = $scanBase.total_bytes; summary = $scanBase.summary; rules = @(Get-FindingRules -Scan $scanBase) }
            il2cpp = [ordered]@{ filesScanned = $scanIl2.files_scanned; totalBytes = $scanIl2.total_bytes; summary = $scanIl2.summary; rules = @(Get-FindingRules -Scan $scanIl2) }
            baselineProtected = [ordered]@{ filesScanned = $scanBaseProt.files_scanned; totalBytes = $scanBaseProt.total_bytes; summary = $scanBaseProt.summary; rules = @(Get-FindingRules -Scan $scanBaseProt) }
            il2cppProtected = [ordered]@{ filesScanned = $scanIl2Prot.files_scanned; totalBytes = $scanIl2Prot.total_bytes; summary = $scanIl2Prot.summary; rules = @(Get-FindingRules -Scan $scanIl2Prot) }
        }
        protect = [ordered]@{
            baseline = [ordered]@{ filesCopied = $protectBase.files_copied; filesRemoved = $protectBase.files_removed; filesArchived = $protectBase.files_archived; bytesCopied = $protectBase.bytes_copied; beforeFindingsTotal = $protectBase.before_findings.total; afterFindingsTotal = $protectBase.after_findings.total }
            il2cpp = [ordered]@{ filesCopied = $protectIl2.files_copied; filesRemoved = $protectIl2.files_removed; filesArchived = $protectIl2.files_archived; bytesCopied = $protectIl2.bytes_copied; beforeFindingsTotal = $protectIl2.before_findings.total; afterFindingsTotal = $protectIl2.after_findings.total }
        }
        verify = [ordered]@{
            baseline = [ordered]@{ ok = $verifyBase.ok; filesExpected = $verifyBase.files_expected; filesVerified = $verifyBase.files_verified; filesMissing = $verifyBase.files_missing; filesModified = $verifyBase.files_modified; filesUnexpected = $verifyBase.files_unexpected }
            il2cpp = [ordered]@{ ok = $verifyIl2.ok; filesExpected = $verifyIl2.files_expected; filesVerified = $verifyIl2.files_verified; filesMissing = $verifyIl2.files_missing; filesModified = $verifyIl2.files_modified; filesUnexpected = $verifyIl2.files_unexpected }
        }
        benchmarks = [ordered]@{
            baseline = Get-BenchSummary -B $benchBase
            il2cpp = Get-BenchSummary -B $benchIl2
        }
    }
    Write-Utf8NoBom -Path (Join-Path $raw "il2cpp-summary.json") -Text ($summary | ConvertTo-Json -Depth 14)

    # -----------------------------------------------------------------------
    # 5. Dashboard from measured JSON values
    # -----------------------------------------------------------------------
    $optionsText = "None"
    if ($hardMeta.buildOptions -and @($hardMeta.buildOptions).Count -gt 0) {
        $optionsText = (@($hardMeta.buildOptions) -join ", ")
    }
    $changedRows = ""
    if ($changed.Count -eq 0) {
        $changedRows = '<tr><td colspan="5">No runtime artifact file changed between baseline and IL2CPP.</td></tr>'
    } else {
        $shown = 0
        foreach ($c in $changed) {
            if ($shown -ge 25) { break }
            $changedRows += "<tr><td><code>$(Html-Encode $c.path)</code></td><td>$(Html-Encode $c.baselineBytes)</td><td>$(Html-Encode $c.il2cppBytes)</td><td>$(Html-Encode $c.deltaBytes)</td><td><code>$(Html-Encode $c.baselineSha256.Substring(0, 16))</code> &rarr; <code>$(Html-Encode $c.il2cppSha256.Substring(0, 16))</code></td></tr>`n"
            $shown++
        }
        if ($changed.Count -gt $shown) {
            $changedRows += "<tr><td colspan=""5"">Showing $shown of $($changed.Count) changed files; full list in <code>benchmarks/raw/unity-demo-il2cpp/artifact-comparison.json</code>.</td></tr>`n"
        }
    }
    $keyRows = ""
    foreach ($k in $keyEntries) {
        $bSize = if ($k.baseline) { Format-Bytes $k.baseline.size } else { "absent" }
        $iSize = if ($k.il2cpp) { Format-Bytes $k.il2cpp.size } else { "absent" }
        $bHash = if ($k.baseline) { $k.baseline.sha256 } else { "n/a" }
        $iHash = if ($k.il2cpp) { $k.il2cpp.sha256 } else { "n/a" }
        $badge = if ($k.changed) { '<span class="badge changed">changed</span>' } else { '<span class="badge same">same</span>' }
        $keyRows += "<tr><td><code>$(Html-Encode $k.path)</code></td><td>$bSize</td><td>$iSize</td><td><code>$(Html-Encode $bHash)</code></td><td><code>$(Html-Encode $iHash)</code></td><td>$badge</td></tr>`n"
    }
    $editorRows = ""
    foreach ($ed in $editors) {
        $badge = if ($ed.moduleDetected) { '<span class="badge same">IL2CPP available</span>' } else { '<span class="badge changed">IL2CPP missing</span>' }
        $il2dirs = if (@($ed.il2cppVariationDirs).Count -gt 0) { @($ed.il2cppVariationDirs) -join ", " } else { "(none)" }
        $editorRows += "<tr><td><code>$(Html-Encode $ed.unityVersionDir)</code></td><td>$badge</td><td>$(Html-Encode $il2dirs)</td><td>$(Html-Encode $ed.checks.il2cppCompilerExe) / $(Html-Encode $ed.checks.il2cppLib) / $(Html-Encode $ed.checks.win64NonDevelopmentIl2cppPlayer)</td></tr>`n"
    }
    $benchRows = ""
    foreach ($row in @(@("baseline (Mono2x)", $summary.benchmarks.baseline), @("IL2CPP hardened", $summary.benchmarks.il2cpp))) {
        $lbl = $row[0]
        $b = $row[1]
        $memMiB = "{0:N2}" -f ([double]$b.memoryPeakKb / 1024.0)
        $benchRows += "<tr><td>$(Html-Encode $lbl)</td><td>$($b.functionalPassed)/$($b.functionalRuns) (failed $($b.functionalFailed))</td><td>$($b.minMs) ms</td><td>$($b.medianMs) ms</td><td>$($b.maxMs) ms</td><td>$($b.startupMs) ms</td><td>$($b.memoryPeakKb) KiB ($memMiB MiB)</td><td>$(Html-Encode ($b.rawRunMs -join ', '))</td></tr>`n"
    }
    function Format-Rules {
        param($Rules)
        if (@($Rules).Count -eq 0) { return "(none)" }
        return (@($Rules | ForEach-Object { "$($_.ruleId) x$($_.count)" }) -join ", ")
    }
    $scanRows = ""
    foreach ($row in @(
        @("baseline (Mono2x)", $summary.scans.baseline, $summary.protect.baseline, $summary.verify.baseline, $summary.scans.baselineProtected),
        @("IL2CPP hardened", $summary.scans.il2cpp, $summary.protect.il2cpp, $summary.verify.il2cpp, $summary.scans.il2cppProtected)
    )) {
        $lbl = $row[0]; $sc = $row[1]; $pr = $row[2]; $vf = $row[3]; $sp = $row[4]
        $scanRows += "<tr><td>$(Html-Encode $lbl)</td><td>$($sc.summary.total) (C:$($sc.summary.critical) H:$($sc.summary.high) M:$($sc.summary.medium) L:$($sc.summary.low) I:$($sc.summary.info))<br><span class=""note"">$(Html-Encode (Format-Rules $sc.rules))</span></td><td>$($pr.filesCopied) files / $(Format-Bytes $pr.bytesCopied); removed $($pr.filesRemoved), archived $($pr.filesArchived); findings $($pr.beforeFindingsTotal) &rarr; $($pr.afterFindingsTotal)</td><td>$($vf.ok) ($($vf.filesVerified)/$($vf.filesExpected) verified, modified $($vf.filesModified))</td><td>$($sp.summary.total)</td></tr>`n"
    }
    $il2cppNote = Html-Encode $hardMeta.il2cppNote
    $genTime = Html-Encode $summary.generatedUtc
    $statusText = "VERIFIED"
    $html = @"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>NREA Unity IL2CPP hardening - Mono baseline vs IL2CPP hardened</title>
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
<header><div class="wrap"><p class="eyebrow">NREA / Unity IL2CPP build hardening</p><h1>Unity $(Html-Encode $hardMeta.unityVersion) Mono baseline vs IL2CPP hardened player</h1><p class="sub">Status: $(Html-Encode $statusText). Measured end-to-end on $(Html-Encode $hardMeta.targetPlatform). Generated $genTime. All numbers are MEASURED from the real Unity builds and NREA runs.</p></div></header>
<main class="wrap">
<div class="cards">
<div class="card"><div class="k">Unity version</div><div class="v">$(Html-Encode $hardMeta.unityVersion)</div></div>
<div class="card"><div class="k">Scripting backend</div><div class="v">$(Html-Encode $hardMeta.scriptingBackend)</div></div>
<div class="card"><div class="k">IL2CPP compiler config</div><div class="v">$(Html-Encode $hardMeta.il2cppCompilerConfiguration)</div></div>
<div class="card"><div class="k">Managed stripping</div><div class="v">$(Html-Encode $hardMeta.managedStrippingLevel)</div></div>
<div class="card"><div class="k">Strip engine code</div><div class="v">$(Html-Encode $hardMeta.stripEngineCode)</div></div>
<div class="card"><div class="k">IL2CPP as-built bytes</div><div class="v">$(Format-Bytes $summary.artifacts.il2cppAsBuiltBytes)</div></div>
<div class="card"><div class="k">IL2CPP without backup folder</div><div class="v">$(Format-Bytes $summary.artifacts.il2cppExcludingBackupBytes)</div></div>
<div class="card"><div class="k">Mono baseline bytes</div><div class="v">$(Format-Bytes $summary.artifacts.baselineBytes)</div></div>
<div class="card"><div class="k">Self-test</div><div class="v">$(Html-Encode $(if ($baseSelf.passed -and $il2cppSelf.passed -and $markersEqual) { "PASS both" } else { "FAIL" }))</div></div>
</div>

<section><h2>Feasibility: Windows IL2CPP module per installed editor</h2>
<table><thead><tr><th>Editor version dir</th><th>Module status</th><th>IL2CPP variation dirs</th><th>il2cpp.exe / libil2cpp / win64 player</th></tr></thead><tbody>
$editorRows</tbody></table>
<p class="note">Selected editor: <code>$(Html-Encode $unityVersion)</code>. $(Html-Encode $feasibility.installationNote) C++ toolchain: MSVC $(Html-Encode ($toolchain.msvcToolsets -join ', ')) and Windows SDK $(Html-Encode ($toolchain.windowsSdkVersions -join ', ')).</p></section>

<section><h2>Build hardening settings (read back after build)</h2>
<table><thead><tr><th>Setting</th><th>Value</th></tr></thead><tbody>
<tr><td>Target platform / NamedBuildTarget</td><td>$(Html-Encode $hardMeta.targetPlatform) / $(Html-Encode $hardMeta.namedBuildTarget)</td></tr>
<tr><td>Scripting backend</td><td>$(Html-Encode $hardMeta.scriptingBackend)</td></tr>
<tr><td>IL2CPP module detected</td><td>$(Html-Encode $hardMeta.il2cppModuleDetected) &mdash; $il2cppNote</td></tr>
<tr><td>IL2CPP compiler configuration</td><td>$(Html-Encode $hardMeta.il2cppCompilerConfiguration)</td></tr>
<tr><td>Managed stripping level</td><td>$(Html-Encode $hardMeta.managedStrippingLevel) (requested $(Html-Encode $hardMeta.requestedManagedStrippingLevel))</td></tr>
<tr><td>stripEngineCode</td><td>$(Html-Encode $hardMeta.stripEngineCode) (requested $(Html-Encode $hardMeta.requestedStripEngineCode))</td></tr>
<tr><td>Build options</td><td>$(Html-Encode $optionsText); Development=$(Html-Encode $hardMeta.development)</td></tr>
<tr><td>Build result / errors / warnings</td><td>$(Html-Encode $hardMeta.buildResult); errors=$(Html-Encode $hardMeta.totalErrors), warnings=$(Html-Encode $hardMeta.totalWarnings)</td></tr>
<tr><td>IL2CPP as-built runtime files / bytes</td><td>$(Html-Encode $hardMeta.runtimeFiles) files / $(Format-Bytes $hardMeta.runtimeBytes)</td></tr>
<tr><td>IL2CPP backup folder (generated C++/PDB)</td><td>$($summary.artifacts.il2cppBackupFolderFiles) files / $(Format-Bytes $summary.artifacts.il2cppBackupFolderBytes) &mdash; not required at runtime</td></tr>
</tbody></table></section>

<section><h2>Build results and artifact comparison</h2>
<table><thead><tr><th>Metric</th><th>Baseline (Mono2x)</th><th>IL2CPP hardened</th><th>Delta</th></tr></thead><tbody>
<tr><td>Unity batchmode exit / compile errors / compile warnings</td><td>$($baseBuild.LogSummary.unityExitCode) / $($baseBuild.LogSummary.compileErrorCount) / $($baseBuild.LogSummary.compileWarningCount)</td><td>$($il2cppBuild.LogSummary.unityExitCode) / $($il2cppBuild.LogSummary.compileErrorCount) / $($il2cppBuild.LogSummary.compileWarningCount)</td><td>&mdash;</td></tr>
<tr><td>Build wall-clock seconds (includes first import for baseline)</td><td>$($baseBuild.LogSummary.wallClockSeconds)</td><td>$($il2cppBuild.LogSummary.wallClockSeconds)</td><td>&mdash;</td></tr>
<tr><td>Runtime files as built (excluding root nrea-* metadata)</td><td>$($summary.artifacts.baselineFiles)</td><td>$($summary.artifacts.il2cppAsBuiltFiles)</td><td>$($summary.artifacts.il2cppAsBuiltFiles - $summary.artifacts.baselineFiles)</td></tr>
<tr><td>Runtime bytes as built</td><td>$(Format-Bytes $summary.artifacts.baselineBytes)</td><td>$(Format-Bytes $summary.artifacts.il2cppAsBuiltBytes)</td><td>$(Format-Bytes $summary.artifacts.bytesDeltaAsBuilt)</td></tr>
<tr><td>IL2CPP excluding backup folder (shippable runtime estimate)</td><td>$(Format-Bytes $summary.artifacts.baselineBytes) ($($summary.artifacts.baselineFiles) files)</td><td>$(Format-Bytes $summary.artifacts.il2cppExcludingBackupBytes) ($($summary.artifacts.il2cppExcludingBackupFiles) files)</td><td>$(Format-Bytes $summary.artifacts.bytesDeltaExcludingBackup)</td></tr>
<tr><td>Composite artifact SHA-256</td><td><code>$(Html-Encode $summary.artifacts.baselineCompositeSha256)</code></td><td><code>$(Html-Encode $summary.artifacts.il2cppCompositeSha256)</code></td><td>&mdash;</td></tr>
<tr><td>Changed / added / removed files</td><td colspan="3">$($summary.artifacts.changedFileCount) changed, $($summary.artifacts.addedFileCount) added, $($summary.artifacts.removedFileCount) removed</td></tr>
</tbody></table>
<p class="note">IL2CPP as-built bytes include Unity's generated <code>NreaUnityDemo_BackUpThisFolder_ButDontShipItWithYourGame/</code> backup folder (generated C++ sources and PDB). NREA operates on the build folder as Unity emits it; the "excluding backup folder" row is a measured subtraction of that folder to estimate shippable runtime size.</p></section>

<section><h2>Player self-test</h2>
<table><thead><tr><th>Build</th><th>Exit code</th><th>Marker</th><th>Passed</th></tr></thead><tbody>
<tr><td>baseline (Mono2x)</td><td>$($baseSelf.exitCode)</td><td><code>$(Html-Encode $baseSelf.marker)</code></td><td>$(Html-Encode $baseSelf.passed)</td></tr>
<tr><td>IL2CPP hardened</td><td>$($il2cppSelf.exitCode)</td><td><code>$(Html-Encode $il2cppSelf.marker)</code></td><td>$(Html-Encode $il2cppSelf.passed)</td></tr>
<tr><td colspan="4">Markers equal: <strong>$(Html-Encode $markersEqual)</strong></td></tr>
</tbody></table></section>

<section><h2>Benchmark: 5 functional runs with memory sampling</h2>
<table><thead><tr><th>Build</th><th>Functional</th><th>Min</th><th>Median</th><th>Max</th><th>Startup</th><th>Peak working set</th><th>Raw run ms</th></tr></thead><tbody>
$benchRows</tbody></table>
<p class="note">Memory is the peak working set sampled every 5 ms during the functional runs by NREA. Timings vary with machine load; raw per-run values are included.</p></section>

<section><h2>Scan, protect and verify</h2>
<table><thead><tr><th>Build</th><th>Original scan findings</th><th>Protect (standard)</th><th>Verify protected</th><th>Protected scan findings</th></tr></thead><tbody>
$scanRows</tbody></table>
<p class="note">On the as-built IL2CPP folder, NREA scan flags the generated C++ sources and PDB inside the Unity backup folder (NREA-SRC-001 / NREA-DBG-001) plus the missing integrity manifest (NREA-INT-001). <code>nrea protect</code> removes the generated sources and archives the PDB, and the protected copy verifies cleanly.</p></section>

<section><h2>Key files</h2>
<table><thead><tr><th>Path</th><th>Baseline size</th><th>IL2CPP size</th><th>Baseline SHA-256</th><th>IL2CPP SHA-256</th><th>Status</th></tr></thead><tbody>
$keyRows</tbody></table></section>

<section><h2>Changed runtime artifact files (first 25)</h2>
<table><thead><tr><th>Path</th><th>Baseline bytes</th><th>IL2CPP bytes</th><th>Delta bytes</th><th>SHA-256 (prefix)</th></tr></thead><tbody>
$changedRows</tbody></table></section>

<section><h2>Honest limitations</h2>
<ul>
<li>Editor version: Unity <code>$(Html-Encode $unityVersion)</code> was used because it is the installed editor with a complete Windows IL2CPP module; Unity <code>6000.7.0f1</code> on this machine has only Mono player variations. The Mono baseline was rebuilt with the same selected editor for a like-for-like comparison.</li>
<li>IL2CPP is ahead-of-time native code generation plus managed stripping, not obfuscation or tamper-proofing. Business logic can still be reverse engineered from native code; authoritative decisions belong on a server.</li>
<li>The as-built IL2CPP folder includes Unity's generated C++/PDB backup folder (<code>*_BackUpThisFolder_ButDontShipItWithYourGame</code>), which is not required at runtime and is removed/archived by <code>nrea protect</code>. Compare the "excluding backup folder" row for shippable size.</li>
<li>Build wall-clock times are not a clean comparison: the baseline build was the first Unity invocation in the temporary project copy and included import.</li>
<li>Single run and sampled memory: functional timing and peak working-set numbers come from one 5-run benchmark; memory is sampled every 5 ms and timing varies with machine load.</li>
<li>NREA <code>protect</code> writes a deterministic integrity manifest and removes/archives policy findings; it is separate from Unity build-level hardening.</li>
</ul></section>

<section><h2>Reproduce</h2>
<pre>powershell -ExecutionPolicy Bypass -File scripts/unity-il2cpp-e2e.ps1</pre>
<p class="note">Raw evidence: <code>benchmarks/raw/unity-demo-il2cpp/</code>. Dashboard: <code>benchmarks/results/unity-demo-il2cpp-dashboard.html</code>. Documentation: <code>docs/unity-il2cpp.md</code>.</p></section>
</main>
<footer>NREA - Protect. Verify. Prove. Measurement labels: MEASURED. Generated from real Unity batchmode IL2CPP/Mono builds and NREA CLI runs.</footer>
</body></html>
"@
    Write-Utf8NoBom -Path $dashboard -Text $html

    Scrub-AllEvidence
    $leftover = @(Get-ChildItem -LiteralPath $raw -Filter *.json -File | Where-Object {
        (Get-Content -Raw -LiteralPath $_.FullName) -match '(?i)(?:C:[\\/]+Users[\\/]+|(?<![A-Za-z0-9_])[A-Z]:[\\/])'
    })
    if ($leftover.Count -gt 0) { throw "Personal/absolute path remained in evidence: $($leftover[0].Name)" }
    if ((Get-Content -Raw -LiteralPath $dashboard) -match '(?i)(?:C:[\\/]+Users[\\/]+|(?<![A-Za-z0-9_])[A-Z]:[\\/])') {
        throw "Personal/absolute path remained in dashboard"
    }

    $exitCode = 0
    Write-Host "== STATUS=verified. Evidence: $rawRel\, dashboard: $dashboardRel =="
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
