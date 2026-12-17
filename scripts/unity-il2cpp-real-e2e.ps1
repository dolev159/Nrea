# Real Unity IL2CPP build validation for the metadata auditing adapter.
#
# Builds fixtures/unity-demo with a real Unity editor that has a complete Windows
# Standalone IL2CPP module (Release compiler, High managed stripping,
# stripEngineCode, non-development), in a temporary copy so tracked project
# settings and fixtures/unity-demo/Builds are never modified. Then runs
# integrations/unity/scan-il2cpp.mjs against the produced real build directory
# and against the single real global-metadata.dat, writes path-scrubbed raw
# evidence to benchmarks/raw/unity-il2cpp-real/ and removes the temporary build
# unless NREA_UNITY_KEEP_TEMP=1.
#
# The adapter is metadata/layout-only: it never disassembles, decompiles,
# decrypts, rewrites or executes the player.
#
# Usage (from repo root):
#   powershell -ExecutionPolicy Bypass -File scripts/unity-il2cpp-real-e2e.ps1
# Optional environment variables:
#   $env:NREA_UNITY_PATH = full path to Unity.exe to use (must have IL2CPP module)
#   $env:NREA_UNITY_KEEP_TEMP = "1" keeps the temporary project/build/log folder
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$evidenceName = "unity-il2cpp-real"
$finalRawDir = Join-Path $root "benchmarks\raw\$evidenceName"
$rawDir = $null
$tempRoot = $null
$tempProject = $null
$cleanupFailure = $null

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
    if ($tempRoot) {
        $out = $out.Replace($tempRoot, "<temp>")
        $out = $out.Replace(($tempRoot -replace '\\', '/'), "<temp>")
    }
    $out = [regex]::Replace($out, '(?i)C:[\\/]+Users[\\/]+[^"''\s,;<>]+', '<user-home>')
    $out = [regex]::Replace($out, '(?i)[A-Z]:[\\/]+Program Files(?: \(x86\))?[\\/]+[^"''\s,;<>]+', '<install-path>')
    $out = [regex]::Replace($out, '(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/][^"''\r\n,;<>]*', '<abs-path>')
    $out = [regex]::Replace($out, '(?i)\\\\[A-Za-z0-9._-]+\\[^"''\s,;<>]*', '<unc-path>')
    return $out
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
        Write-Utf8NoBom -Path $OutFile -Text ((Get-Scrubbed -Text ([string]($output | Out-String))) + "`n")
    }
    $output | ForEach-Object { Write-Host "$_" }
    if ($AllowedExitCodes -notcontains $code) {
        $shownArgs = Get-Scrubbed -Text ($Arguments -join ' ')
        throw "$FilePath $shownArgs failed with exit code $code"
    }
    return $code
}

function Get-EditorInfo {
    param([string]$UnityExe)
    $editorDir = Split-Path $UnityExe -Parent
    $editorRoot = Split-Path $editorDir -Parent
    $versionDir = Split-Path $editorRoot -Leaf
    $dataDir = Join-Path $editorDir "Data"
    $variationsDir = Join-Path $dataDir "PlaybackEngines\windowsstandalonesupport\Variations"
    $checks = [ordered]@{
        il2cppManagedVariation = (Test-Path -LiteralPath (Join-Path $variationsDir "il2cpp"))
        win64NonDevelopmentIl2cppPlayer = (Test-Path -LiteralPath (Join-Path $variationsDir "win64_player_nondevelopment_il2cpp"))
        il2cppCompilerExe = (Test-Path -LiteralPath (Join-Path $dataDir "il2cpp\build\deploy\il2cpp.exe"))
        unityLinkerExe = (Test-Path -LiteralPath (Join-Path $dataDir "il2cpp\build\deploy\UnityLinker.exe"))
        il2cppLib = (Test-Path -LiteralPath (Join-Path $dataDir "il2cpp\libil2cpp"))
    }
    $complete = $true
    foreach ($k in $checks.Keys) { if (-not $checks[$k]) { $complete = $false } }
    return [ordered]@{
        version = $versionDir
        unityExe = $UnityExe
        checks = $checks
        moduleComplete = $complete
    }
}

function Get-ToolchainInfo {
    $result = [ordered]@{
        vswherePresent = $false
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
    $sdkLib = Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\Lib"
    if (Test-Path -LiteralPath $sdkLib) {
        $result.windowsSdkVersions = @(Get-ChildItem -LiteralPath $sdkLib -Directory | Select-Object -ExpandProperty Name | Sort-Object)
    }
    $result.cppToolchainReady = ($result.vswherePresent -and $result.clExeFound -and $result.linkExeFound -and ($result.windowsSdkVersions.Count -gt 0))
    return $result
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

# ---------------------------------------------------------------------------
# 1. Feasibility: real Windows Standalone IL2CPP editor + C++ toolchain
# ---------------------------------------------------------------------------
$candidates = @()
if ($env:NREA_UNITY_PATH -and (Test-Path -LiteralPath $env:NREA_UNITY_PATH)) {
    $candidates += (Resolve-Path -LiteralPath $env:NREA_UNITY_PATH).Path
} else {
    $editorRootDir = "C:\Program Files\Unity\Hub\Editor"
    if (Test-Path -LiteralPath $editorRootDir) {
        foreach ($d in @(Get-ChildItem -LiteralPath $editorRootDir -Directory)) {
            $exe = Join-Path $d.FullName "Editor\Unity.exe"
            if (Test-Path -LiteralPath $exe) { $candidates += $exe }
        }
    }
    $candidates = @($candidates | Sort-Object -Descending -Unique)
}
$editors = @()
foreach ($exe in $candidates) { $editors += Get-EditorInfo -UnityExe $exe }
$selected = $null
# Prefer Unity 6000.6.* (the repository's prioritized real metadata-108
# compatibility target) when it has a complete IL2CPP module; otherwise use
# the newest complete editor. NREA_UNITY_PATH still overrides this choice.
foreach ($ed in $editors) { if ($ed.moduleComplete -and $ed.version -like '6000.6.*') { $selected = $ed; break } }
if ($null -eq $selected) { foreach ($ed in $editors) { if ($ed.moduleComplete) { $selected = $ed; break } } }
$toolchain = Get-ToolchainInfo

$generatedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
if ($null -eq $selected) {
    throw "No installed Unity editor has a complete Windows Standalone IL2CPP module (checked: $(@($editors | ForEach-Object { $_.version + ' complete=' + $_.moduleComplete }) -join '; '))."
}
if (-not $toolchain.cppToolchainReady) {
    throw "Unity $($selected.version) has the IL2CPP module but no MSVC cl.exe/link.exe + Windows SDK was detected."
}
$unity = $selected.unityExe
$unityVersion = $selected.version
Write-Host "== Unity IL2CPP editor: $unityVersion; MSVC $($toolchain.msvcToolsets -join ', '); Windows SDK $($toolchain.windowsSdkVersions -join ', ') =="

# ---------------------------------------------------------------------------
# 2. Build the fixture's real IL2CPP Release player in a temporary copy
# ---------------------------------------------------------------------------
$fixture = Join-Path $root "fixtures\unity-demo"
$tempBase = [System.IO.Path]::GetTempPath()
$tempRoot = Join-Path $tempBase ("nrea-il2cpp-real-" + [guid]::NewGuid().ToString("N").Substring(0, 12))
$tempProject = Join-Path $tempRoot "project"
$logDir = Join-Path $tempRoot "logs"
$rawDir = Join-Path $tempRoot "evidence"
New-Item -ItemType Directory -Force -Path $tempProject, $logDir, $rawDir | Out-Null

$summaryPath = Join-Path $rawDir "summary.json"
try {
    foreach ($item in @("Assets", "Packages", "ProjectSettings", "nrea.policy.json", ".gitignore")) {
        $src = Join-Path $fixture $item
        if (Test-Path -LiteralPath $src) { Copy-Item -Recurse -Force -LiteralPath $src -Destination (Join-Path $tempProject $item) }
    }

    # Copy the local Unity package into the temp project so Unity never writes
    # generated .meta files into the repository's integrations/unity directory.
    $tempPackage = Join-Path $tempRoot "unity-package"
    Copy-Item -Recurse -Force -LiteralPath (Join-Path $root "integrations\unity") -Destination $tempPackage
    $packagePath = ($tempPackage -replace '\\', '/')
    $manifestPath = Join-Path $tempProject "Packages\manifest.json"
    $manifest = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json
    $manifest.dependencies.'com.nrea.shield' = "file:$packagePath"
    $builtInDir = Join-Path (Split-Path (Split-Path $unity -Parent) -Parent) "Editor\Data\Resources\PackageManager\BuiltInPackages"
    $removedModules = @()
    if (Test-Path -LiteralPath $builtInDir) {
        $available = @(Get-ChildItem -Directory -LiteralPath $builtInDir | Select-Object -ExpandProperty Name)
        foreach ($dep in @($manifest.dependencies.PSObject.Properties | ForEach-Object { $_.Name })) {
            if ($dep -like "com.unity.modules.*" -and ($available -notcontains $dep)) {
                $manifest.dependencies.PSObject.Properties.Remove($dep)
                $removedModules += $dep
            }
        }
    }
    Write-Utf8NoBom -Path $manifestPath -Text ($manifest | ConvertTo-Json -Depth 10)
    $lockPath = Join-Path $tempProject "Packages\packages-lock.json"
    if (Test-Path -LiteralPath $lockPath) { Remove-Item -Force -LiteralPath $lockPath }
    Write-Utf8NoBom -Path (Join-Path $tempProject "ProjectSettings\ProjectVersion.txt") -Text ("m_EditorVersion: $unityVersion`n")

    $outDir = Join-Path $tempProject "Builds\Windows64-Il2Cpp"
    $outExe = Join-Path $outDir "NreaUnityDemo.exe"
    $buildLog = Join-Path $logDir "unity-build-il2cpp.log"
    $method = "Nrea.DemoEditor.NreaDemoBuild.BuildWindows64Il2Cpp"
    Write-Host "== Unity batchmode IL2CPP Release build =="
    $env:NREA_UNITY_OUTPUT = $outExe
    $env:NREA_UNITY_SCAN_ON_BUILD = "0"
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    & $unity -batchmode -nographics -quit -projectPath $tempProject -executeMethod $method -logFile $buildLog | Out-Null
    $unityExit = $LASTEXITCODE
    $sw.Stop()
    $wallSeconds = [Math]::Round($sw.Elapsed.TotalSeconds, 3)

    $logLines = @()
    if (Test-Path -LiteralPath $buildLog) { $logLines = @(Get-Content -LiteralPath $buildLog) }
    $resultLines = @($logLines | Select-String -Pattern "\[NreaDemo\] Build result:" | ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() })
    $compileErrors = @($logLines | Select-String -Pattern "error CS\d+" | ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() } | Select-Object -Unique)
    $compileWarnings = @($logLines | Select-String -Pattern "warning CS\d+" | ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() } | Select-Object -Unique)
    $resultOk = ($resultLines.Count -gt 0) -and (($resultLines -join "`n") -match 'Build result: Succeeded')
    if ($unityExit -ne 0 -or -not (Test-Path -LiteralPath $outExe) -or -not $resultOk -or $compileErrors.Count -gt 0) {
        $excerpt = @($logLines | Select-String -Pattern "error CS|error:|Exception|An error occurred|Build failed|Aborting batchmode|License|il2cpp" |
            Select-Object -First 60 | ForEach-Object { Get-Scrubbed -Text $_.Line.Trim() })
        foreach ($line in $excerpt) { Write-Host "  $line" }
        throw "Unity IL2CPP build failed (exit=$unityExit, resultOk=$resultOk, compileErrors=$($compileErrors.Count))"
    }

    $hookMetaSource = Join-Path $outDir "nrea-build-metadata.json"
    $hardMetaSource = Join-Path $outDir "nrea-hardened-build-metadata.json"
    if (-not (Test-Path -LiteralPath $hardMetaSource)) { throw "BuildWindows64Il2Cpp did not write nrea-hardened-build-metadata.json" }
    $hardMetaRaw = Get-Content -Raw -LiteralPath $hardMetaSource
    $hardMetaScrubbed = [regex]::Replace($hardMetaRaw, '"outputPath":\s*"(?:[^"\\]|\\.)*"', '"outputPath": "Builds/Windows64-Il2Cpp/NreaUnityDemo.exe"')
    $hardMetaScrubbed = [regex]::Replace($hardMetaScrubbed, '"buildFolder":\s*"(?:[^"\\]|\\.)*"', '"buildFolder": "Builds/Windows64-Il2Cpp"')
    $hardMetaScrubbed = Get-Scrubbed -Text $hardMetaScrubbed
    Write-Utf8NoBom -Path (Join-Path $rawDir "hardening-metadata.json") -Text ($hardMetaScrubbed.TrimEnd() + "`n")
    $hardMeta = $hardMetaScrubbed | ConvertFrom-Json

    if ($hardMeta.scriptingBackend -ne "IL2CPP") { throw "scriptingBackend=$($hardMeta.scriptingBackend), expected IL2CPP" }
    if (-not $hardMeta.il2cppModuleDetected) { throw "il2cppModuleDetected=false" }
    if ($hardMeta.il2cppCompilerConfiguration -ne "Release") { throw "il2cppCompilerConfiguration=$($hardMeta.il2cppCompilerConfiguration), expected Release" }
    if ($hardMeta.managedStrippingLevel -ne "High") { throw "managedStrippingLevel=$($hardMeta.managedStrippingLevel), expected High" }
    if (-not $hardMeta.stripEngineCode) { throw "stripEngineCode=false" }
    if ($hardMeta.development) { throw "development=true, expected release build" }
    if (-not (Test-Path -LiteralPath $hookMetaSource)) { throw "nrea-build-metadata.json missing from build output" }

    $metadataRel = "NreaUnityDemo_Data/il2cpp_data/Metadata/global-metadata.dat"
    $metadataAbs = Join-Path $outDir ($metadataRel -replace '/', '\')
    if (-not (Test-Path -LiteralPath $metadataAbs)) {
        $found = @(Get-ChildItem -LiteralPath $outDir -Recurse -File -Filter "global-metadata.dat")
        if ($found.Count -eq 0) { throw "global-metadata.dat not found under build output" }
        $metadataAbs = $found[0].FullName
        $metadataRel = $found[0].FullName.Substring($outDir.Length).TrimStart('\', '/') -replace '\\', '/'
    }
    $metadataInfo = Get-Item -LiteralPath $metadataAbs
    $metadataSha = (Get-FileHash -LiteralPath $metadataAbs -Algorithm SHA256).Hash.ToLowerInvariant()

    $buildSummary = [ordered]@{
        schema = "nrea.unity.il2cpp.real.buildlog.v1"
        evidenceName = $evidenceName
        measurement = "MEASURED"
        generatedUtc = $generatedUtc
        buildMethod = $method
        unityVersion = $unityVersion
        unityExitCode = $unityExit
        wallClockSeconds = $wallSeconds
        buildResultOk = $resultOk
        buildResultLines = @($resultLines)
        compileErrorCount = $compileErrors.Count
        compileErrors = @($compileErrors)
        compileWarningCount = $compileWarnings.Count
        compileWarnings = @($compileWarnings)
        outputLabel = "Builds/Windows64-Il2Cpp/NreaUnityDemo.exe"
        buildFolderLabel = "Builds/Windows64-Il2Cpp"
        removedBuiltInModules = @($removedModules)
        builtFromTempCopy = $true
        hookScanOnBuild = $false
        metadataRelativePath = $metadataRel
        metadataBytes = [int64]$metadataInfo.Length
        metadataSha256 = $metadataSha
    }
    Write-Utf8NoBom -Path (Join-Path $rawDir "build-summary.json") -Text (($buildSummary | ConvertTo-Json -Depth 8) + "`n")
    Write-Host "  build exit=$unityExit wall=$wallSeconds s; metadata=$metadataRel ($($metadataInfo.Length) bytes)"

    # -----------------------------------------------------------------------
    # 3. Run the metadata adapter on the real build directory + single file
    # -----------------------------------------------------------------------
    Write-Host "== adapter scan: real IL2CPP build directory =="
    $dirJson = Join-Path $rawDir "adapter-real-build-scan.json"
    $dirExit = Invoke-Capture -FilePath "node" -Arguments @(
        "integrations/unity/scan-il2cpp.mjs",
        $outDir,
        "--json", $dirJson,
        "--fail-on", "high"
    ) -OutFile (Join-Path $rawDir "adapter-real-build-scan-output.txt") -AllowedExitCodes @(0, 1)

    Write-Host "== adapter scan: real global-metadata.dat (single file) =="
    $singleJson = Join-Path $rawDir "adapter-real-metadata-scan.json"
    $singleExit = Invoke-Capture -FilePath "node" -Arguments @(
        "integrations/unity/scan-il2cpp.mjs",
        $metadataAbs,
        "--json", $singleJson,
        "--fail-on", "high"
    ) -OutFile (Join-Path $rawDir "adapter-real-metadata-scan-output.txt") -AllowedExitCodes @(0, 1)

    $dirReport = Get-Content -Raw -LiteralPath $dirJson | ConvertFrom-Json
    $singleReport = Get-Content -Raw -LiteralPath $singleJson | ConvertFrom-Json
    $dirMeta = @($dirReport.metadata)[0]
    $dirLayout = @($dirReport.layouts)[0]
    $singleMeta = @($singleReport.metadata)[0]

    if ($dirReport.metadata_files_found -ne 1 -or $dirReport.metadata_files_scanned -ne 1) {
        throw "expected 1 metadata file in real build dir, found=$($dirReport.metadata_files_found) scanned=$($dirReport.metadata_files_scanned)"
    }
    if ($dirMeta.sha256 -ne $metadataSha) { throw "adapter metadata sha256 mismatch" }
    if ($singleMeta.metadata_version -ne $dirMeta.metadata_version) { throw "single metadata scan version mismatch" }
    if ($singleMeta.sha256 -ne $metadataSha) { throw "single metadata scan sha256 mismatch" }
    if (-not $dirLayout.has_game_assembly -or -not $dirLayout.has_unity_player) {
        throw "real IL2CPP layout did not detect GameAssembly.dll/UnityPlayer.dll"
    }
    $metadataAudited = [bool]($dirMeta.complete -and $dirMeta.supported_version)
    $metadataPartial = [bool]($dirMeta.partial_version -and $dirMeta.supported_version -and $dirMeta.header_valid -and (-not $dirMeta.error))
    $metadataObserved = $metadataAudited -or $metadataPartial
    if (-not $metadataObserved) {
        $has004 = [bool](@($dirReport.findings | Where-Object { $_.rule_id -eq "NREA-IL2CPP-004" -and $_.severity -eq "high" }).Count -gt 0)
        if (-not $has004) {
            throw "metadata was not audited but adapter did not report high NREA-IL2CPP-004 (error=$($dirMeta.error))"
        }
    }
    if ($metadataPartial) {
        if ($dirMeta.metadata_version -eq 108) {
            $parsedPairs = @(
                @("type_definitions", $dirMeta.type_definition_records_parsed, $dirMeta.type_definition_count),
                @("methods", $dirMeta.method_records_parsed, $dirMeta.method_count),
                @("fields", $dirMeta.field_records_parsed, $dirMeta.field_count),
                @("parameters", $dirMeta.parameter_records_parsed, $dirMeta.declared_section_counts.parameters),
                @("events", $dirMeta.event_records_parsed, $dirMeta.declared_section_counts.events),
                @("properties", $dirMeta.property_records_parsed, $dirMeta.property_count),
                @("generic_containers", $dirMeta.generic_container_records_parsed, $dirMeta.declared_section_counts.generic_containers),
                @("generic_parameters", $dirMeta.generic_parameter_records_parsed, $dirMeta.generic_parameter_count),
                @("nested_types", $dirMeta.nested_type_records_parsed, $dirMeta.declared_section_counts.nested_types),
                @("interfaces", $dirMeta.interface_records_parsed, $dirMeta.declared_section_counts.interfaces),
                @("interface_offsets", $dirMeta.interface_offset_records_parsed, $dirMeta.declared_section_counts.interface_offsets),
                @("vtable_methods", $dirMeta.vtable_method_records_parsed, $dirMeta.declared_section_counts.vtable_methods),
                @("assemblies", $dirMeta.assembly_records_parsed, $dirMeta.assembly_count),
                @("referenced_assemblies", $dirMeta.referenced_assembly_records_parsed, $dirMeta.declared_section_counts.referenced_assemblies),
                @("field_default_values", $dirMeta.field_default_value_records_parsed, $dirMeta.declared_section_counts.field_default_values),
                @("parameter_default_values", $dirMeta.parameter_default_value_records_parsed, $dirMeta.declared_section_counts.parameter_default_values),
                @("field_refs", $dirMeta.field_ref_records_parsed, $dirMeta.declared_section_counts.field_refs),
                @("static_constructor_type_indices", $dirMeta.static_constructor_type_indices_parsed, $dirMeta.declared_section_counts.static_constructor_type_indices),
                @("invoker_indices", $dirMeta.invoker_indices_parsed, $dirMeta.declared_section_counts.invoker_indices),
                @("field_marshaled_sizes", $dirMeta.field_marshaled_size_records_parsed, $dirMeta.declared_section_counts.field_marshaled_sizes),
                @("generic_parameter_constraints", $dirMeta.generic_parameter_constraint_records_parsed, $dirMeta.declared_section_counts.generic_parameter_constraints),
                @("type_inline_arrays", $dirMeta.type_inline_array_records_parsed, $dirMeta.declared_section_counts.type_inline_arrays),
                @("attribute_data_ranges", $dirMeta.attribute_data_range_records_parsed, $dirMeta.declared_section_counts.attribute_data_ranges),
                @("unresolved_virtual_call_parameter_types", $dirMeta.unresolved_virtual_call_type_records_parsed, $dirMeta.declared_section_counts.unresolved_virtual_call_parameter_types),
                @("unresolved_virtual_call_parameter_ranges", $dirMeta.unresolved_virtual_call_range_records_parsed, $dirMeta.declared_section_counts.unresolved_virtual_call_parameter_ranges),
                @("exported_type_definitions", $dirMeta.exported_type_records_parsed, $dirMeta.declared_section_counts.exported_type_definitions),
                @("method_specs_on_generic_type", $dirMeta.method_specs_on_generic_type_records_parsed, $dirMeta.declared_section_counts.method_specs_on_generic_type),
                @("generic_method_specs_on_type", $dirMeta.generic_method_specs_on_type_records_parsed, $dirMeta.declared_section_counts.generic_method_specs_on_type),
                @("method_specs", $dirMeta.method_spec_records_parsed, $dirMeta.declared_section_counts.method_specs),
                @("generic_method_functions_definitions", $dirMeta.generic_method_function_records_parsed, $dirMeta.declared_section_counts.generic_method_functions_definitions),
                @("generic_method_functions_definitions_with_adjustor", $dirMeta.generic_method_function_with_adjustor_records_parsed, $dirMeta.declared_section_counts.generic_method_functions_definitions_with_adjustor),
                @("rgctx_ranges", $dirMeta.rgctx_range_records_parsed, $dirMeta.declared_section_counts.rgctx_ranges),
                @("rgctx_values", $dirMeta.rgctx_value_records_parsed, $dirMeta.declared_section_counts.rgctx_values)
            )
            foreach ($pair in $parsedPairs) {
                if ($pair[1] -ne $pair[2]) {
                    throw "real v108 bounded record counts do not match declared counts for $($pair[0]): parsed=$($pair[1]) declared=$($pair[2])"
                }
            }
            if (-not $dirMeta.type_definition_record_size -or -not $dirMeta.method_record_size -or -not $dirMeta.field_record_size) {
                throw "real v108 definition record sizes were not reported"
            }
            if ($dirMeta.attribute_data_bytes -lt 1) {
                throw "real v108 attribute_data raw bytes were not read"
            }
            if ($dirMeta.default_value_data_bytes -lt 1) {
                throw "real v108 default-value raw bytes were not read"
            }
            if (-not $dirMeta.attribute_data_sha256 -or $dirMeta.attribute_data_sha256.Length -ne 64 -or
                -not $dirMeta.default_value_data_sha256 -or $dirMeta.default_value_data_sha256.Length -ne 64) {
                throw "real v108 raw-data SHA-256 digests were not reported"
            }
            if ($dirMeta.windows_runtime_tables_empty -ne $true) {
                throw "real v108 windows-runtime tables were expected empty or were not reported"
            }
        }
        Write-Host "  honest result: real metadata version $($dirMeta.metadata_version) was observed partially (header/sections, bounded string table, string-literal sample, image definitions and bounded structural metadata records including definition/parameter/event/property/generic/nested/interface/assembly/default-value/field-ref/static-constructor/invoker/marshaled-size/inline-array/attribute-range/unresolved-call/exported-type/method-spec/generic-method/rgctx records; raw attribute/default-value bytes read and hashed, windows-runtime tables empty; $($dirMeta.string_count) strings, $($dirMeta.string_literal_count) literals, $($dirMeta.image_count) images, $($dirMeta.type_definition_records_parsed) types, $($dirMeta.method_records_parsed) methods, $($dirMeta.field_records_parsed) fields, $($dirMeta.parameter_records_parsed) parameters, $($dirMeta.event_records_parsed) events, $($dirMeta.property_records_parsed) properties, $($dirMeta.assembly_records_parsed) assemblies; remaining tables were not decoded)"
    } elseif (-not $metadataAudited) {
        Write-Host "  honest result: real metadata version $($dirMeta.metadata_version) could not be audited; fail-closed NREA-IL2CPP-004, no metadata counts/samples parsed"
    }
    $summaryStatus = if ($metadataAudited) { "real-build-validated" } elseif ($metadataPartial) { "real-build-validated-metadata-partial-v$($dirMeta.metadata_version)" } else { "real-build-validated-metadata-fail-closed" }
    $summaryAuditResult = if ($metadataAudited) { "audited" } elseif ($metadataPartial) { "partial-v$($dirMeta.metadata_version)-header-strings-literals-images-type-method-field-records" } else { "fail-closed-" + (@($dirMeta.limited_reasons) -join "-") }
    $summaryNote = if ($metadataAudited) {
        "Real Unity IL2CPP Release build of fixtures/unity-demo built in a temporary copy; adapter parsed bounded metadata/layout only (no disassembly, decompilation, decryption, rewriting or runtime execution of the player)."
    } elseif ($metadataPartial) {
        "Real Unity IL2CPP Release build of fixtures/unity-demo built in a temporary copy. The produced global-metadata.dat reports metadata version $($dirMeta.metadata_version); the adapter performed a partial bounded observation of the header/section table, string table, string-literal offset/data sample, image definitions and bounded structural metadata records (definitions, parameters, events, properties, generics, nested/interface/assembly/default-value/field-ref/static-constructor/invoker/marshaled-size/inline-array/attribute-range/unresolved-call/exported-type/method-spec/generic-method/rgctx). Windows-runtime tables, raw attribute-data payload interpretation and native-code layouts were not decoded, and metadata is still readable by design. No disassembly, decompilation, decryption, rewriting or runtime execution of the player was performed."
    } else {
        "Real Unity IL2CPP Release build of fixtures/unity-demo built in a temporary copy. The produced global-metadata.dat reports metadata version $($dirMeta.metadata_version), which could not be audited, so the adapter failed closed with NREA-IL2CPP-004 and parsed no metadata counts/samples; the layout scan still inspected the release directory. No disassembly, decompilation, decryption, rewriting or runtime execution of the player was performed."
    }
    $summary = [ordered]@{
        schema_version = "1.0"
        label = "MEASURED"
        evidenceName = $evidenceName
        status = $summaryStatus
        metadata_audited = $metadataAudited
        metadata_audit_result = $summaryAuditResult
        generated_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        note = $summaryNote
        feasibility = [ordered]@{
            unityVersion = $unityVersion
            moduleComplete = $true
            cppToolchainReady = $toolchain.cppToolchainReady
            msvcToolsets = @($toolchain.msvcToolsets)
            windowsSdkVersions = @($toolchain.windowsSdkVersions)
        }
        build = $buildSummary
        hardening = [ordered]@{
            unityVersion = $hardMeta.unityVersion
            targetPlatform = $hardMeta.targetPlatform
            buildResult = $hardMeta.buildResult
            buildOptions = @($hardMeta.buildOptions)
            development = $hardMeta.development
            scriptingBackend = $hardMeta.scriptingBackend
            il2cppModuleDetected = $hardMeta.il2cppModuleDetected
            il2cppCompilerConfiguration = $hardMeta.il2cppCompilerConfiguration
            managedStrippingLevel = $hardMeta.managedStrippingLevel
            stripEngineCode = $hardMeta.stripEngineCode
            summaryTotalSizeBytes = $hardMeta.summaryTotalSizeBytes
            runtimeFiles = $hardMeta.runtimeFiles
            runtimeBytes = $hardMeta.runtimeBytes
        }
        metadata = [ordered]@{
            path = $metadataRel
            bytes = $dirMeta.bytes
            sha256 = $dirMeta.sha256
            magic_hex = $dirMeta.magic_hex
            metadata_version = $dirMeta.metadata_version
            supported_version = $dirMeta.supported_version
            partial_version = $dirMeta.partial_version
            complete = $dirMeta.complete
            header_valid = $dirMeta.header_valid
            header_size = $dirMeta.header_size
            limited_reasons = @($dirMeta.limited_reasons)
            error = $dirMeta.error
            string_count = $dirMeta.string_count
            string_table_bytes = $dirMeta.string_table_bytes
            invalid_utf8_strings = $dirMeta.invalid_utf8_strings
            string_literal_count = $dirMeta.string_literal_count
            string_literal_total_bytes = $dirMeta.string_literal_total_bytes
            string_literal_data_bytes = $dirMeta.string_literal_data_bytes
            image_count = $dirMeta.image_count
            image_type_count_total = $dirMeta.image_type_count_total
            image_names_sample = @($dirMeta.image_names_sample)
            identifier_sample = @($dirMeta.identifier_sample)
            string_literal_sample = @($dirMeta.string_literal_sample)
            string_literal_sample_redacted = $dirMeta.string_literal_sample_redacted
            string_literal_sample_truncated = $dirMeta.string_literal_sample_truncated
            declared_section_counts = $dirMeta.declared_section_counts
            type_definition_count = $dirMeta.type_definition_count
            method_count = $dirMeta.method_count
            field_count = $dirMeta.field_count
            property_count = $dirMeta.property_count
            event_count = $dirMeta.event_count
            assembly_count = $dirMeta.assembly_count
            generic_parameter_count = $dirMeta.generic_parameter_count
            type_definition_records_parsed = $dirMeta.type_definition_records_parsed
            method_records_parsed = $dirMeta.method_records_parsed
            field_records_parsed = $dirMeta.field_records_parsed
            type_definition_record_size = $dirMeta.type_definition_record_size
            method_record_size = $dirMeta.method_record_size
            field_record_size = $dirMeta.field_record_size
            variable_index_widths = $dirMeta.variable_index_widths
            type_names_sample = @($dirMeta.type_names_sample)
            method_names_sample = @($dirMeta.method_names_sample)
            field_names_sample = @($dirMeta.field_names_sample)
            parameter_records_parsed = $dirMeta.parameter_records_parsed
            parameter_record_size = $dirMeta.parameter_record_size
            parameter_names_sample = @($dirMeta.parameter_names_sample)
            event_records_parsed = $dirMeta.event_records_parsed
            event_record_size = $dirMeta.event_record_size
            event_names_sample = @($dirMeta.event_names_sample)
            property_records_parsed = $dirMeta.property_records_parsed
            property_record_size = $dirMeta.property_record_size
            property_names_sample = @($dirMeta.property_names_sample)
            generic_container_records_parsed = $dirMeta.generic_container_records_parsed
            generic_container_record_size = $dirMeta.generic_container_record_size
            generic_parameter_records_parsed = $dirMeta.generic_parameter_records_parsed
            generic_parameter_record_size = $dirMeta.generic_parameter_record_size
            generic_parameter_names_sample = @($dirMeta.generic_parameter_names_sample)
            nested_type_records_parsed = $dirMeta.nested_type_records_parsed
            interface_records_parsed = $dirMeta.interface_records_parsed
            interface_offset_records_parsed = $dirMeta.interface_offset_records_parsed
            vtable_method_records_parsed = $dirMeta.vtable_method_records_parsed
            assembly_records_parsed = $dirMeta.assembly_records_parsed
            assembly_record_size = $dirMeta.assembly_record_size
            assembly_names_sample = @($dirMeta.assembly_names_sample)
            referenced_assembly_records_parsed = $dirMeta.referenced_assembly_records_parsed
            field_default_value_records_parsed = $dirMeta.field_default_value_records_parsed
            parameter_default_value_records_parsed = $dirMeta.parameter_default_value_records_parsed
            field_ref_records_parsed = $dirMeta.field_ref_records_parsed
            static_constructor_type_indices_parsed = $dirMeta.static_constructor_type_indices_parsed
            invoker_indices_parsed = $dirMeta.invoker_indices_parsed
            field_marshaled_size_records_parsed = $dirMeta.field_marshaled_size_records_parsed
            field_marshaled_size_record_size = $dirMeta.field_marshaled_size_record_size
            generic_parameter_constraint_records_parsed = $dirMeta.generic_parameter_constraint_records_parsed
            type_inline_array_records_parsed = $dirMeta.type_inline_array_records_parsed
            type_inline_array_record_size = $dirMeta.type_inline_array_record_size
            attribute_data_range_records_parsed = $dirMeta.attribute_data_range_records_parsed
            attribute_data_range_record_size = $dirMeta.attribute_data_range_record_size
            unresolved_virtual_call_type_records_parsed = $dirMeta.unresolved_virtual_call_type_records_parsed
            unresolved_virtual_call_range_records_parsed = $dirMeta.unresolved_virtual_call_range_records_parsed
            exported_type_records_parsed = $dirMeta.exported_type_records_parsed
            method_specs_on_generic_type_records_parsed = $dirMeta.method_specs_on_generic_type_records_parsed
            generic_method_specs_on_type_records_parsed = $dirMeta.generic_method_specs_on_type_records_parsed
            method_spec_records_parsed = $dirMeta.method_spec_records_parsed
            generic_method_function_records_parsed = $dirMeta.generic_method_function_records_parsed
            generic_method_function_with_adjustor_records_parsed = $dirMeta.generic_method_function_with_adjustor_records_parsed
            rgctx_range_records_parsed = $dirMeta.rgctx_range_records_parsed
            rgctx_value_records_parsed = $dirMeta.rgctx_value_records_parsed
            method_spec_index_widths = $dirMeta.method_spec_index_widths
            attribute_data_bytes = $dirMeta.attribute_data_bytes
            attribute_data_sha256 = $dirMeta.attribute_data_sha256
            default_value_data_bytes = $dirMeta.default_value_data_bytes
            default_value_data_sha256 = $dirMeta.default_value_data_sha256
            windows_runtime_tables_empty = $dirMeta.windows_runtime_tables_empty
        }
        adapter_real_build_scan = [ordered]@{
            tool = $dirReport.tool.name
            version = $dirReport.tool.version
            target_kind = $dirReport.target_kind
            root_label = $dirReport.root_label
            metadata_files_found = $dirReport.metadata_files_found
            metadata_files_scanned = $dirReport.metadata_files_scanned
            layout = [ordered]@{
                path = $dirLayout.path
                complete = $dirLayout.complete
                entries_visited = $dirLayout.entries_visited
                native_binaries = @($dirLayout.native_binaries)
                has_game_assembly = $dirLayout.has_game_assembly
                has_unity_player = $dirLayout.has_unity_player
                managed_dll_count = $dirLayout.managed_dll_count
                debug_symbol_count = $dirLayout.debug_symbol_count
                debug_symbol_sample = @($dirLayout.debug_symbol_sample)
                backup_folders = @($dirLayout.backup_folders)
                il2cpp_output_dirs = @($dirLayout.il2cpp_output_dirs)
                source_file_count = $dirLayout.source_file_count
                source_exposure = $dirLayout.source_exposure
                il2cpp_resources_present = $dirLayout.il2cpp_resources_present
                il2cpp_resources_dir = $dirLayout.il2cpp_resources_dir
                il2cpp_resources_file_count = $dirLayout.il2cpp_resources_file_count
                il2cpp_resources_bytes = $dirLayout.il2cpp_resources_bytes
            }
            findings_total = $dirReport.summary.total
            summary = $dirReport.summary
            findings_by_rule = (Get-RuleCounts $dirReport)
            gate = [ordered]@{ fail_on = "high"; exit_code = $dirExit }
            notes = @($dirReport.notes)
        }
        adapter_real_metadata_scan = [ordered]@{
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
            notes = @($singleReport.notes)
        }
        temp_cleanup = "temporary project/build folder under the system temp directory is removed before exit unless NREA_UNITY_KEEP_TEMP=1"
    }
    Write-Utf8NoBom -Path $summaryPath -Text (($summary | ConvertTo-Json -Depth 12) + "`n")

    Write-Host "adapter real build scan: $($dirReport.summary.total) finding(s) (high $($dirReport.summary.high), medium $($dirReport.summary.medium), low $($dirReport.summary.low), info $($dirReport.summary.info)), exit $dirExit"
    Write-Host "adapter real metadata scan: $($singleReport.summary.total) finding(s), exit $singleExit"
    # -----------------------------------------------------------------------
    # 4. Evidence path hygiene on staged evidence, then publish final rawDir
    # -----------------------------------------------------------------------
    $userPathPattern = '(?i)C:[\\/]+Users[\\/]+(?!Public\b)[A-Za-z0-9._-]+[\\/]'
    $anyDrivePath = '(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/]'
    $uncPathPattern = '(?i)(?<![A-Za-z0-9_>])(?:\\\\[A-Za-z0-9._-]+\\|\\\\\\\\[A-Za-z0-9._-]+\\\\)'
    $emailPattern = '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
    $evidenceFiles = @(Get-ChildItem -LiteralPath $rawDir -File | Sort-Object Name)
    $badFiles = @()
    foreach ($file in $evidenceFiles) {
        $content = Get-Content -Raw -LiteralPath $file.FullName
        if ($content -match $userPathPattern) { $badFiles += "$($file.Name) (user path)" }
        if ($content -match $anyDrivePath) { $badFiles += "$($file.Name) (drive path)" }
        if ($content -match $uncPathPattern) { $badFiles += "$($file.Name) (UNC path)" }
        if ($content -match $emailPattern) { $badFiles += "$($file.Name) (email)" }
        if ($tempRoot -and $content.Contains($tempRoot)) { $badFiles += "$($file.Name) (temp path)" }
        if ($content.Contains($root)) { $badFiles += "$($file.Name) (repo path)" }
        if ($content -match 'nrea-il2cpp-real-[0-9a-f]{8,}') { $badFiles += "$($file.Name) (temp folder name)" }
        if ([regex]::Matches($content, [regex]::Escape("<TEMP>")).Count -gt 20) { $badFiles += "$($file.Name) (garbled temp scrub)" }
    }
    if ($badFiles.Count -gt 0) {
        throw "evidence contains local absolute/temp/repo paths (staged evidence not published): $($badFiles -join ', ')"
    }
    if (Test-Path -LiteralPath $finalRawDir) { Remove-Item -LiteralPath $finalRawDir -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $finalRawDir | Out-Null
    foreach ($file in $evidenceFiles) {
        Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $finalRawDir $file.Name) -Force
    }
    Write-Host "no absolute/temp/repo/user/UNC/email paths in evidence ($($evidenceFiles.Count) files)"
} finally {
    if ($env:NREA_UNITY_KEEP_TEMP -eq "1") {
        Write-Host "== keeping temporary folder: $tempRoot =="
    } elseif ($tempRoot -and (Test-Path -LiteralPath $tempRoot)) {
        try {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force
            Write-Host "== removed temporary project/build folder =="
        } catch {
            $cleanupFailure = Get-Scrubbed -Text $_.Exception.Message
            Write-Host "warning: could not remove temporary folder: $cleanupFailure"
        }
    }
}
if ($cleanupFailure) {
    throw "real IL2CPP e2e could not remove its temporary folder: $cleanupFailure"
}
if ($env:NREA_UNITY_KEEP_TEMP -ne "1" -and $tempRoot -and (Test-Path -LiteralPath $tempRoot)) {
    throw "real IL2CPP e2e left its temporary directory behind: $(Split-Path -Leaf $tempRoot)"
}
Write-Host "== unity il2cpp real build adapter e2e done =="
