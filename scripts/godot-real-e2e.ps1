# Real Godot export end-to-end validation for NREA's Godot PCK auditing.
#
# Finds a locally installed Godot 4.x editor/export binary (never downloads or
# installs anything), creates a minimal first-party Godot project in a unique
# temporary directory, exports a real .pck with `--export-pack`, verifies that
# Godot can run the exported pack, and runs `nrea scan`, `nrea protect`,
# protected `nrea scan`, and `nrea verify` on the real export.
#
# The temporary project intentionally contains the same classes of synthetic
# exposures as fixtures/godot-demo (plaintext .gd, dev config with an invented
# marker, export_presets.cfg, debug .pdb/.map, internal doc) so the real export
# can be compared with the synthetic fixture expectations. No real secrets,
# credentials, or personal paths are used.
#
# NREA supports Godot PCK format versions 1, 2, and 4. Godot 4.7.2 writes
# format 4 (header with directory offset); when the local Godot writes format
# 1/2/4, the script asserts the expected PCK findings and a complete audit
# (complete=true). If the local Godot writes another newer PCK format, the
# script verifies that NREA fails closed (complete=false, zero PCK findings, no
# invented clean result), records the blocker in summary.json, and exits 0 with
# an explicit `blocked-unsupported-pck-format-*` status rather than claiming a
# clean audit.
#
# Writes path-scrubbed evidence under benchmarks/raw/godot-real/ and removes the
# temporary project unless NREA_GODOT_KEEP_TEMP=1.
#
# Usage (from repo root):
#   powershell -ExecutionPolicy Bypass -File scripts/godot-real-e2e.ps1
# Optional environment variables:
#   $env:NREA_GODOT_PATH = full path to a Godot console/editor executable
#   $env:NREA_GODOT_KEEP_TEMP = "1" keeps the temporary project/export folder
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$evidenceName = 'godot-real'
$finalRawDir = Join-Path $root "benchmarks\raw\$evidenceName"
$nrea = Join-Path $root 'target\release\nrea.exe'
$marker = 'DEMO_ONLY_NOT_A_REAL_' + 'SECRET_0000'

$tempRoot = $null
$tempProject = $null
$tempExport = $null
$tempProtected = $null
$tempOut = $null
$godot = $null
$godotDir = $null
$godotDiscovery = $null

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Strip-Ansi {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    return [regex]::Replace($Text, '\x1b\[[0-9;?]*[ -/]*[@-~]', '')
}

function Get-Scrubbed {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    $out = $Text
    $replacements = @()
    if ($tempProject) { $replacements += @($tempProject, '<TEMP_PROJECT>') }
    if ($tempExport) { $replacements += @($tempExport, '<TEMP_EXPORT>') }
    if ($tempProtected) { $replacements += @($tempProtected, '<TEMP_PROTECTED>') }
    if ($tempOut) { $replacements += @($tempOut, '<TEMP_OUT>') }
    if ($tempRoot) { $replacements += @($tempRoot, '<TEMP_ROOT>') }
    if ($godotDir) { $replacements += @($godotDir, '<GODOT_DIR>') }
    if ($root) { $replacements += @($root, '<REPO>') }
    if ($env:USERPROFILE) { $replacements += @($env:USERPROFILE, '<USER_HOME>') }
    if ($env:TEMP) { $replacements += @($env:TEMP, '<TEMP>') }
    for ($i = 0; $i -lt $replacements.Count; $i += 2) {
        $from = [string]$replacements[$i]
        $to = [string]$replacements[$i + 1]
        if (-not $from) { continue }
        $out = $out.Replace($from, $to)
        $out = $out.Replace(($from.Replace('\', '\\')), $to)
        $out = $out.Replace(($from -replace '\\', '/'), $to)
    }
    $out = [regex]::Replace($out, '(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/]+Users[\\/]+[^"''\s,;<>]+', '<USER_HOME>')
    $out = [regex]::Replace($out, '(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/][^"''\r\n,;<>]*', '<ABS_PATH>')
    $out = [regex]::Replace($out, '(?i)\\\\[A-Za-z0-9._-]+\\[^"''\s,;<>]*', '<UNC_PATH>')
    return $out
}

function Write-EvidenceText {
    param([string]$Path, [string]$Text)
    $clean = Strip-Ansi (Get-Scrubbed $Text)
    Write-Utf8NoBom -Path $Path -Text $clean
}

function ConvertTo-ArgString {
    param([string]$Arg)
    if ($Arg -notmatch '[\s"]') { return $Arg }
    $escaped = $Arg -replace '(\\*)"', '$1$1\"'
    $escaped = $escaped -replace '(\\+)$', '$1$1'
    return '"' + $escaped + '"'
}

function Invoke-Capture {
    param(
        [string]$FilePath,
        [string[]]$Arguments,
        [int]$TimeoutMs = 120000
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = (($Arguments | ForEach-Object { ConvertTo-ArgString $_ }) -join ' ')
    $psi.WorkingDirectory = $root
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $exited = $proc.WaitForExit($TimeoutMs)
    if (-not $exited) {
        try { $proc.Kill() } catch {}
        try { $proc.WaitForExit(5000) | Out-Null } catch {}
        throw "command timed out after $TimeoutMs ms: $FilePath"
    }
    $stdoutText = $stdoutTask.Result
    $stderrText = $stderrTask.Result
    $raw = $stdoutText + "`n" + $stderrText
    $lines = [regex]::Split($raw, "`r`n|`n|`r") | Where-Object { $_ -ne '' }
    return @{
        ExitCode = $proc.ExitCode
        Output = (($lines | Out-String).TrimEnd())
    }
}

function Get-RuleCounts {
    param($Findings)
    $counts = [ordered]@{}
    foreach ($f in @($Findings)) {
        if ($null -eq $f) { continue }
        $rid = [string]$f.rule_id
        if ($counts.Contains($rid)) { $counts[$rid] = [int]$counts[$rid] + 1 }
        else { $counts[$rid] = 1 }
    }
    return $counts
}

function Find-LocalGodot {
    if ($env:NREA_GODOT_PATH) {
        if (-not (Test-Path -LiteralPath $env:NREA_GODOT_PATH -PathType Leaf)) {
            throw "NREA_GODOT_PATH does not point to a file: $($env:NREA_GODOT_PATH)"
        }
        return @{ Path = (Resolve-Path -LiteralPath $env:NREA_GODOT_PATH).Path; Discovery = 'NREA_GODOT_PATH' }
    }
    foreach ($name in @('godot.exe', 'godot4.exe', 'godot', 'godot4')) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd -and $cmd.Source -and (Test-Path -LiteralPath $cmd.Source -PathType Leaf)) {
            return @{ Path = $cmd.Source; Discovery = 'PATH' }
        }
    }
    $patterns = @()
    if ($env:LOCALAPPDATA) {
        $patterns += (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages\GodotEngine.GodotEngine_*\Godot_v*-stable_win64_console.exe')
        $patterns += (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages\GodotEngine.GodotEngine_*\Godot_v*-stable_win64.exe')
        $patterns += (Join-Path $env:LOCALAPPDATA 'Programs\Godot\*.exe')
    }
    if ($env:ProgramFiles) {
        $patterns += (Join-Path $env:ProgramFiles 'Godot\*.exe')
    }
    if (${env:ProgramFiles(x86)}) {
        $patterns += (Join-Path ${env:ProgramFiles(x86)} 'Godot\*.exe')
    }
    if ($env:ProgramData) {
        $patterns += (Join-Path $env:ProgramData 'chocolatey\bin\godot*.exe')
        $patterns += (Join-Path $env:ProgramData 'chocolatey\lib\godot*\tools\*.exe')
    }
    if ($env:USERPROFILE) {
        $patterns += (Join-Path $env:USERPROFILE 'scoop\apps\godot\current\*.exe')
        $patterns += (Join-Path $env:USERPROFILE 'godot*\Godot_v*-stable_win64_console.exe')
    }
    foreach ($pattern in $patterns) {
        $found = @(Get-ChildItem -Path $pattern -File -ErrorAction SilentlyContinue | Sort-Object FullName -Descending)
        if ($found.Count -gt 0) {
            return @{ Path = $found[0].FullName; Discovery = 'common install path' }
        }
    }
    return $null
}

if (-not (Test-Path -LiteralPath $nrea)) {
    Write-Host '== build nrea (release) =='
    & cargo build --release -p nrea-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
}
if (-not (Test-Path -LiteralPath $nrea)) { throw 'target\release\nrea.exe missing' }

Write-Host '== locate local Godot (no download/install) =='
$godotInfo = Find-LocalGodot
if ($null -eq $godotInfo) {
    throw 'No local Godot executable found (PATH, WinGet package, Program Files, Chocolatey, Scoop, or NREA_GODOT_PATH); no download was attempted.'
}
$godot = $godotInfo.Path
$godotDiscovery = $godotInfo.Discovery
$godotDir = Split-Path -Parent $godot
$godotVersionRes = Invoke-Capture -FilePath $godot -Arguments @('--version') -TimeoutMs 30000
if ($godotVersionRes.ExitCode -ne 0) { throw "Godot --version failed with exit code $($godotVersionRes.ExitCode)" }
$godotVersion = ((Strip-Ansi $godotVersionRes.Output) -split "`r?`n" | Where-Object { $_.Trim() -ne '' } | Select-Object -First 1).Trim()
if ($godotVersion -notmatch '^(\d+)\.(\d+)\.(\d+)') {
    throw "Could not parse Godot version from: $godotVersion"
}
$godotMajor = [int]$Matches[1]
$godotMinor = [int]$Matches[2]
if ($godotMajor -lt 4) { throw "Godot 4.x is required for this validation; found $godotVersion" }
$majorMinor = "$godotMajor.$godotMinor"
Write-Host "Godot $godotVersion ($([System.IO.Path]::GetFileName($godot)))"

if (Test-Path -LiteralPath $finalRawDir) {
    Remove-Item -LiteralPath $finalRawDir -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $finalRawDir | Out-Null

$tempBase = [System.IO.Path]::GetTempPath()
$tempRoot = Join-Path $tempBase ('nrea-godot-real-' + [guid]::NewGuid().ToString('N'))
$tempProject = Join-Path $tempRoot 'project'
$tempExport = Join-Path $tempRoot 'export'
$tempProtected = Join-Path $tempRoot 'protected'
$tempOut = Join-Path $tempRoot 'out'
New-Item -ItemType Directory -Force -Path $tempProject, $tempExport, $tempOut | Out-Null

try {
    Write-Host '== create minimal first-party Godot project in temp =='
    $projectGodot = "config_version=5`n`n[application]`nconfig/name=`"NREA Godot Real Validation`"`nrun/main_scene=`"res://main.tscn`"`nconfig/features=PackedStringArray(`"$majorMinor`")`n"
    $mainTscn = @'
[gd_scene load_steps=2 format=3]

[ext_resource type="Script" path="res://scripts/main.gd" id="1"]

[node name="Main" type="Node2D"]
script = ExtResource("1")
'@
    $mainGd = "extends Node2D`n`nfunc _ready() -> void:`n`tprint(`"NREA_GODOT_REAL_PACK_OK`")`n`tget_tree().quit(0)`n"
    $catalogJson = '{"schema":"nrea-godot-real/1","items":[{"sku":"starter","price_cents":4900}]}' + "`n"
    $devCfg = "api_key = `"$marker`"`nmock_endpoint = `"https://dev.invalid.local`"`n"
    $docsNotes = "# Internal design notes (real Godot export validation probe)`n`n- Synthetic exposure: do not ship.`n"
    $debugPdb = "NREA-GODOT-REAL-SYNTHETIC-PDB`nsymbols=pricing_quote,level_load`n"
    $sourceMap = '{"version":3,"file":"main.gd","sources":["scripts/main.gd"],"mappings":"AAAA"}' + "`n"
    $exportPresets = @'
[preset.0]

name="Windows Desktop"
platform="Windows Desktop"
runnable=true
advanced_options=false
dedicated_server=false
custom_features=""
export_filter="all_resources"
include_filter="config/*,docs/*,debug/*,data/*,export_presets.cfg"
exclude_filter=""
export_path=""
patches=PackedStringArray()
encryption_include_filters=""
encryption_exclude_filters=""
seed=0
encrypt_pck=false
encrypt_directory=false
script_export_mode=0

[preset.0.options]

custom_template/debug=""
custom_template/release=""
debug/export_console_wrapper=1
binary_format/embed_pck=false
texture_format/s3tc_bptc=true
texture_format/etc2_astc=false
binary_format/architecture="x86_64"
'@
    $projectSources = [ordered]@{
        'project.godot' = $projectGodot
        'main.tscn' = $mainTscn
        'scripts/main.gd' = $mainGd
        'data/catalog.json' = $catalogJson
        'config/application-dev.cfg' = $devCfg
        'docs/design-notes.md' = $docsNotes
        'debug/game.pdb' = $debugPdb
        'debug/source.map' = $sourceMap
        'export_presets.cfg' = $exportPresets
    }
    foreach ($rel in $projectSources.Keys) {
        Write-Utf8NoBom -Path (Join-Path $tempProject ($rel -replace '/', '\')) -Text $projectSources[$rel]
    }

    $projectFiles = @(Get-ChildItem -LiteralPath $tempProject -Recurse -File |
        Where-Object { $_.FullName -notmatch '\\\.godot\\' } |
        Sort-Object FullName |
        ForEach-Object {
            [pscustomobject]@{
                path = $_.FullName.Substring($tempProject.Length).TrimStart('\', '/') -replace '\\', '/'
                bytes = $_.Length
                sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            }
        })
    $manifestLines = @($projectFiles | ForEach-Object { "$($_.path)`t$($_.bytes)`t$($_.sha256)" })
    Write-EvidenceText -Path (Join-Path $finalRawDir 'project-manifest.txt') -Text (($manifestLines -join "`n") + "`n")

    $godotItem = Get-Item -LiteralPath $godot
    $godotSha = (Get-FileHash -LiteralPath $godot -Algorithm SHA256).Hash.ToLowerInvariant()
    $versionText = "godot_version: $godotVersion`nbinary_name: $([System.IO.Path]::GetFileName($godot))`nbinary_bytes: $($godotItem.Length)`nbinary_sha256: $godotSha`ndiscovery: $godotDiscovery`n"
    Write-EvidenceText -Path (Join-Path $finalRawDir 'godot-version.txt') -Text $versionText

    Write-Host '== real Godot --export-pack =='
    $pckPath = Join-Path $tempExport 'game.pck'
    $exportRes = Invoke-Capture -FilePath $godot -Arguments @(
        '--headless', '--language', 'en', '--path', $tempProject,
        '--export-pack', 'Windows Desktop', $pckPath
    ) -TimeoutMs 180000
    $exportOutput = Strip-Ansi $exportRes.Output
    Write-EvidenceText -Path (Join-Path $finalRawDir 'godot-export.txt') -Text (($exportOutput) + "`n")
    if ($exportRes.ExitCode -ne 0) {
        throw "Godot --export-pack failed with exit code $($exportRes.ExitCode): $exportOutput"
    }
    if (-not (Test-Path -LiteralPath $pckPath -PathType Leaf)) { throw 'real Godot export did not produce export/game.pck' }
    $storedFiles = @([regex]::Matches($exportOutput, 'Storing File: (res://[^\r\n]+)') | ForEach-Object { $_.Groups[1].Value.Trim() })
    $expectedStored = @(
        'res://scripts/main.gd',
        'res://project.binary',
        'res://data/catalog.json',
        'res://config/application-dev.cfg',
        'res://docs/design-notes.md',
        'res://debug/game.pdb',
        'res://debug/source.map',
        'res://export_presets.cfg'
    )
    foreach ($expected in $expectedStored) {
        if ($storedFiles -notcontains $expected) {
            throw "real Godot export log did not store expected entry $expected; stored: $($storedFiles -join ', ')"
        }
    }

    $pckBytes = [System.IO.File]::ReadAllBytes($pckPath)
    if ($pckBytes.Length -lt 32) { throw 'real PCK is too small to contain a header' }
    $pckMagic = [System.Text.Encoding]::ASCII.GetString($pckBytes, 0, 4)
    if ($pckMagic -ne 'GDPC') { throw "real PCK magic is not GDPC: $pckMagic" }
    $pckFormat = [BitConverter]::ToUInt32($pckBytes, 4)
    $pckMajor = [BitConverter]::ToUInt32($pckBytes, 8)
    $pckMinor = [BitConverter]::ToUInt32($pckBytes, 12)
    $pckPatch = [BitConverter]::ToUInt32($pckBytes, 16)
    $pckFlags = [BitConverter]::ToUInt32($pckBytes, 20)
    $pckFileBase = $null
    $pckDirOffset = $null
    if ($pckFormat -ge 3 -and $pckBytes.Length -ge 40) {
        $pckFileBase = [BitConverter]::ToUInt64($pckBytes, 24)
        $pckDirOffset = [BitConverter]::ToUInt64($pckBytes, 32)
    }
    $pckSha = (Get-FileHash -LiteralPath $pckPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $headerHex = ([BitConverter]::ToString($pckBytes[0..31]) -replace '-', ' ')
    $headerText = "magic: $pckMagic`nformat_version: $pckFormat`nengine_version: $pckMajor.$pckMinor.$pckPatch`npack_flags: $pckFlags`nbytes: $($pckBytes.Length)`nsha256: $pckSha`nheader_hex_first_32: $headerHex`n"
    if ($null -ne $pckFileBase) {
        $headerText += "file_base: $pckFileBase`ndir_offset: $pckDirOffset`n"
    }
    Write-EvidenceText -Path (Join-Path $finalRawDir 'pck-header.txt') -Text $headerText
    Write-Host "real PCK: format $pckFormat, engine $pckMajor.$pckMinor.$pckPatch, $($pckBytes.Length) bytes, sha256 $pckSha"

    Write-Host '== run exported real PCK with Godot (loadability check) =='
    $runPackRes = Invoke-Capture -FilePath $godot -Arguments @('--headless', '--language', 'en', '--main-pack', $pckPath) -TimeoutMs 60000
    $runPackOutput = Strip-Ansi $runPackRes.Output
    Write-EvidenceText -Path (Join-Path $finalRawDir 'godot-run-pack.txt') -Text (($runPackOutput) + "`n")
    $packMarkerSeen = [bool]($runPackOutput -match 'NREA_GODOT_REAL_PACK_OK')
    if ($runPackRes.ExitCode -ne 0 -or -not $packMarkerSeen) {
        throw "Godot --main-pack failed (exit $($runPackRes.ExitCode), marker=$packMarkerSeen): $runPackOutput"
    }

    $expectedPairs = @(
        @{ rule_id = 'NREA-PCK-001'; path = 'game.pck!scripts/main.gd'; severity = 'high'; category = 'source-exposure' },
        @{ rule_id = 'NREA-PCK-002'; path = 'game.pck!export_presets.cfg'; severity = 'high'; category = 'config-exposure' },
        @{ rule_id = 'NREA-PCK-002'; path = 'game.pck!config/application-dev.cfg'; severity = 'high'; category = 'config-exposure' },
        @{ rule_id = 'NREA-PCK-002'; path = 'game.pck!debug/game.pdb'; severity = 'medium'; category = 'debug-symbol-exposure' },
        @{ rule_id = 'NREA-PCK-002'; path = 'game.pck!debug/source.map'; severity = 'medium'; category = 'debug-symbol-exposure' },
        @{ rule_id = 'NREA-PCK-003'; path = 'game.pck!docs/design-notes.md'; severity = 'medium'; category = 'documentation-exposure' },
        @{ rule_id = 'NREA-PCK-004'; path = 'game.pck!config/application-dev.cfg'; severity = 'high'; category = 'secret-exposure' }
    )
    $expectedSummary = [ordered]@{ critical = 0; high = 0; medium = 0; low = 0; info = 0; total = $expectedPairs.Count }
    foreach ($exp in $expectedPairs) {
        $expectedSummary[$exp.severity] = [int]$expectedSummary[$exp.severity] + 1
    }
    $supportedFormat = ($pckFormat -in @(1, 2, 4))

    Write-Host '== nrea scan: real export baseline =='
    $scanJsonTemp = Join-Path $tempOut 'scan-baseline.json'
    $scanRes = Invoke-Capture -FilePath $nrea -Arguments @('scan', $tempExport, '--no-config', '--json', $scanJsonTemp)
    Write-EvidenceText -Path (Join-Path $finalRawDir 'scan-baseline.txt') -Text (($scanRes.Output) + "`n")
    if ($scanRes.ExitCode -notin @(0, 1)) {
        throw "unexpected baseline scan exit code $($scanRes.ExitCode): $($scanRes.Output)"
    }
    if (-not (Test-Path -LiteralPath $scanJsonTemp)) { throw 'baseline scan JSON was not written' }
    Write-EvidenceText -Path (Join-Path $finalRawDir 'scan-baseline.json') -Text ((Get-Content -Raw -LiteralPath $scanJsonTemp) + "`n")
    $baseline = Get-Content -Raw -LiteralPath $scanJsonTemp | ConvertFrom-Json
    $baselinePck = @($baseline.findings | Where-Object { $_.rule_id -like 'NREA-PCK-*' })
    $baselineRules = Get-RuleCounts $baseline.findings
    $pckCap = @($baseline.capabilities | Where-Object { $_.id -eq 'godot-pck-auditing' })
    if ($pckCap.Count -eq 0) { throw 'godot-pck-auditing capability missing from baseline scan' }
    $pckCap = $pckCap[0]
    $capDetail = [string]$pckCap.detail
    $baselineNotes = @($baseline.completeness.notes)
    $baselineNotesJoined = $baselineNotes -join "`n"
    if ($supportedFormat) {
        if ($baseline.completeness.complete -ne $true) { throw "supported PCK format $pckFormat scan was incomplete: $baselineNotesJoined" }
        if ($baselinePck.Count -ne $expectedPairs.Count) {
            throw "expected $($expectedPairs.Count) PCK findings for format $pckFormat, got $($baselinePck.Count)"
        }
        foreach ($exp in $expectedPairs) {
            $present = @($baselinePck | Where-Object { $_.rule_id -eq $exp.rule_id -and $_.path -eq $exp.path }).Count -gt 0
            if (-not $present) { throw "expected PCK finding missing: $($exp.rule_id) $($exp.path)" }
        }
    } else {
        if ($baseline.completeness.complete -ne $false) { throw "unsupported PCK format $pckFormat must fail closed with complete=false" }
        if ($baselinePck.Count -ne 0) { throw "unsupported PCK format $pckFormat must not produce PCK findings; got $($baselinePck.Count)" }
        if ($baselineNotesJoined -notmatch ('unsupported PCK format version ' + [regex]::Escape([string]$pckFormat))) {
            throw "fail-closed note did not mention unsupported format $pckFormat`: $baselineNotesJoined"
        }
        if ($capDetail -notmatch '1 archive\(s\) could not be opened') {
            throw "capability detail did not report the unreadable archive: $capDetail"
        }
    }

    Write-Host '== nrea protect: stage protected real export =='
    $protectJsonTemp = Join-Path $tempOut 'protect.json'
    $protectRes = Invoke-Capture -FilePath $nrea -Arguments @(
        'protect', $tempExport, '--no-config', '--output', $tempProtected, '--json', $protectJsonTemp
    )
    Write-EvidenceText -Path (Join-Path $finalRawDir 'protect.txt') -Text (($protectRes.Output) + "`n")
    if ($protectRes.ExitCode -notin @(0, 1)) {
        throw "unexpected protect exit code $($protectRes.ExitCode): $($protectRes.Output)"
    }
    if (-not (Test-Path -LiteralPath $protectJsonTemp)) { throw 'protect JSON was not written' }
    Write-EvidenceText -Path (Join-Path $finalRawDir 'protect.json') -Text ((Get-Content -Raw -LiteralPath $protectJsonTemp) + "`n")
    $protect = Get-Content -Raw -LiteralPath $protectJsonTemp | ConvertFrom-Json
    $stagedPck = Join-Path $tempProtected 'game.pck'
    if (-not (Test-Path -LiteralPath $stagedPck -PathType Leaf)) { throw 'protect did not copy game.pck to staged output' }
    $stagedHash = (Get-FileHash -LiteralPath $stagedPck -Algorithm SHA256).Hash.ToLowerInvariant()
    $pckCopiedByteForByte = ($pckSha -eq $stagedHash)
    if (-not $pckCopiedByteForByte) { throw 'protect did not copy game.pck byte-for-byte' }
    if ($protect.manifest_written -ne $true) { throw 'protect did not write the integrity manifest' }
    if ($protect.files_copied -lt 1) { throw 'protect reported zero copied files' }
    if ($supportedFormat) {
        if ($protectRes.ExitCode -ne 1) { throw "expected protect policy gate exit 1 for supported PCK findings, got $($protectRes.ExitCode)" }
    } else {
        if ($protectRes.ExitCode -ne 0) { throw "expected protect exit 0 for fail-closed unsupported PCK, got $($protectRes.ExitCode)" }
        if ($protect.after_findings.total -ne 0) { throw "expected protect after_findings total 0 for fail-closed unsupported PCK, got $($protect.after_findings.total)" }
    }

    Write-Host '== nrea scan: protected real export =='
    $protScanJsonTemp = Join-Path $tempOut 'scan-protected.json'
    $protScanRes = Invoke-Capture -FilePath $nrea -Arguments @('scan', $tempProtected, '--no-config', '--json', $protScanJsonTemp)
    Write-EvidenceText -Path (Join-Path $finalRawDir 'scan-protected.txt') -Text (($protScanRes.Output) + "`n")
    if ($protScanRes.ExitCode -notin @(0, 1)) {
        throw "unexpected protected scan exit code $($protScanRes.ExitCode): $($protScanRes.Output)"
    }
    if (-not (Test-Path -LiteralPath $protScanJsonTemp)) { throw 'protected scan JSON was not written' }
    Write-EvidenceText -Path (Join-Path $finalRawDir 'scan-protected.json') -Text ((Get-Content -Raw -LiteralPath $protScanJsonTemp) + "`n")
    $protectedScan = Get-Content -Raw -LiteralPath $protScanJsonTemp | ConvertFrom-Json
    $protectedPck = @($protectedScan.findings | Where-Object { $_.rule_id -like 'NREA-PCK-*' })
    $protectedRules = Get-RuleCounts $protectedScan.findings
    $protectedNotes = @($protectedScan.completeness.notes)
    $protectedNotesJoined = $protectedNotes -join "`n"
    if ($supportedFormat) {
        if ($protectedScan.completeness.complete -ne $true) { throw 'protected scan of supported PCK format was incomplete' }
        if ($protectedPck.Count -ne $expectedPairs.Count) { throw "protected scan expected $($expectedPairs.Count) PCK findings, got $($protectedPck.Count)" }
    } else {
        if ($protectedScan.completeness.complete -ne $false) { throw 'protected scan of unsupported PCK format must remain incomplete' }
        if ($protectedPck.Count -ne 0) { throw 'protected scan of unsupported PCK format must not invent PCK findings' }
        if ($protectedNotesJoined -notmatch ('unsupported PCK format version ' + [regex]::Escape([string]$pckFormat))) {
            throw "protected fail-closed note did not mention unsupported format $pckFormat`: $protectedNotesJoined"
        }
    }

    Write-Host '== nrea verify: protected real export =='
    $verifyJsonTemp = Join-Path $tempOut 'verify.json'
    $verifyRes = Invoke-Capture -FilePath $nrea -Arguments @('verify', $tempProtected, '--no-config', '--json', $verifyJsonTemp)
    Write-EvidenceText -Path (Join-Path $finalRawDir 'verify.txt') -Text (($verifyRes.Output) + "`n")
    if ($verifyRes.ExitCode -ne 0) { throw "verify failed with exit code $($verifyRes.ExitCode): $($verifyRes.Output)" }
    if (-not (Test-Path -LiteralPath $verifyJsonTemp)) { throw 'verify JSON was not written' }
    Write-EvidenceText -Path (Join-Path $finalRawDir 'verify.json') -Text ((Get-Content -Raw -LiteralPath $verifyJsonTemp) + "`n")
    $verify = Get-Content -Raw -LiteralPath $verifyJsonTemp | ConvertFrom-Json
    if ($verify.ok -ne $true -or $verify.manifest_ok -ne $true) { throw 'verify did not report ok/manifest_ok' }
    if ($verify.files_verified -ne 1 -or $verify.files_expected -ne 1) { throw "unexpected verify counts: verified=$($verify.files_verified) expected=$($verify.files_expected)" }

    $syntheticRef = $null
    $synthSummaryPath = Join-Path $root 'benchmarks\raw\godot-demo\summary.json'
    if (Test-Path -LiteralPath $synthSummaryPath) {
        $synth = Get-Content -Raw -LiteralPath $synthSummaryPath | ConvertFrom-Json
        $synthBaselinePck = 0
        $synthProtectedPck = 0
        foreach ($prop in $synth.baseline_scan.findings_by_rule.PSObject.Properties) {
            if ($prop.Name -like 'NREA-PCK-*') { $synthBaselinePck += [int]$prop.Value }
        }
        foreach ($prop in $synth.protected_scan.findings_by_rule.PSObject.Properties) {
            if ($prop.Name -like 'NREA-PCK-*') { $synthProtectedPck += [int]$prop.Value }
        }
        $syntheticRef = [ordered]@{
            path = 'benchmarks/raw/godot-demo/summary.json'
            format_version = [int]$synth.fixture.format_version
            engine_version = [string]$synth.fixture.engine_version
            baseline_completeness = [bool]$synth.baseline_scan.completeness
            baseline_pck_findings = $synthBaselinePck
            protected_pck_findings = $synthProtectedPck
            note = 'First-party synthetic fixture (format 2) is audited by NREA; it is not a real Godot export.'
        }
    }

    if ($supportedFormat) {
        $summaryStatus = "real-export-validated-format-v$pckFormat"
        $summaryNote = "Real Godot $godotVersion export in a temporary first-party project produced a PCK format $pckFormat archive; NREA parsed its metadata/entries read-only and reported the expected synthetic-class exposures with complete=true. NREA reports exposures and never extracts, decrypts, or rewrites PCK contents."
    } else {
        $summaryStatus = "blocked-unsupported-pck-format-v$pckFormat"
        $summaryNote = "Real Godot $godotVersion export in a temporary first-party project produced a PCK format $pckFormat archive. NREA supports PCK format versions 1, 2, and 4, so it rejected the archive fail-closed (complete=false, zero PCK findings) and did not audit its contents. This is a measured format gap, not a clean audit; protect/verify still worked and copied game.pck byte-for-byte."
    }

    $summary = [ordered]@{
        schema_version = '1.0'
        label = 'MEASURED'
        status = $summaryStatus
        real_pck_contents_audited = [bool]$supportedFormat
        fail_closed = [bool](-not $supportedFormat)
        generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        note = $summaryNote
        godot = [ordered]@{
            available = $true
            discovery = $godotDiscovery
            binary_name = [System.IO.Path]::GetFileName($godot)
            version = $godotVersion
            bytes = $godotItem.Length
            sha256 = $godotSha
            offline = $true
        }
        project = [ordered]@{
            temporary_first_party = $true
            source_file_count = $projectFiles.Count
            manifest = 'project-manifest.txt'
            files = @($projectFiles | ForEach-Object { $_.path })
            export_preset = 'Windows Desktop'
            export_filter = 'all_resources'
            include_filter = 'config/*,docs/*,debug/*,data/*,export_presets.cfg'
            script_export_mode = 0
        }
        export = [ordered]@{
            command = 'godot --headless --language en --path <TEMP_PROJECT> --export-pack "Windows Desktop" <TEMP_EXPORT>/game.pck'
            exit_code = $exportRes.ExitCode
            log = 'godot-export.txt'
            stored_files = @($storedFiles)
            project_godot_stored = [bool]($storedFiles -contains 'res://project.godot')
            pck = [ordered]@{
                path = 'game.pck'
                bytes = $pckBytes.Length
                sha256 = $pckSha
                magic = $pckMagic
                format_version = [int]$pckFormat
                engine_version = "$pckMajor.$pckMinor.$pckPatch"
                pack_flags = [int]$pckFlags
                file_base = $pckFileBase
                dir_offset = $pckDirOffset
                header_hex_first_32 = $headerHex
                header_file = 'pck-header.txt'
            }
            run_pack = [ordered]@{
                command = 'godot --headless --language en --main-pack <TEMP_EXPORT>/game.pck'
                exit_code = $runPackRes.ExitCode
                marker_seen = $packMarkerSeen
                log = 'godot-run-pack.txt'
            }
        }
        nrea = [ordered]@{
            version = [string]$baseline.tool.version
            baseline_scan = [ordered]@{
                exit_code = $scanRes.ExitCode
                files_scanned = $baseline.files_scanned
                total_bytes = $baseline.total_bytes
                findings_total = $baseline.summary.total
                summary = $baseline.summary
                findings_by_rule = $baselineRules
                pck_findings_total = $baselinePck.Count
                pck_findings = @($baselinePck | ForEach-Object {
                    [ordered]@{ rule_id = [string]$_.rule_id; path = [string]$_.path; severity = [string]$_.severity; category = [string]$_.category }
                })
                completeness = [bool]$baseline.completeness.complete
                notes = $baselineNotes
                capability_status = [string]$pckCap.status
                capability_detail = $capDetail
                report = 'scan-baseline.json'
            }
            protect = [ordered]@{
                exit_code = $protectRes.ExitCode
                actions = @($protect.actions).Count
                files_copied = $protect.files_copied
                bytes_copied = $protect.bytes_copied
                files_removed = $protect.files_removed
                before_findings = $protect.before_findings
                after_findings = $protect.after_findings
                manifest_written = [bool]$protect.manifest_written
                pck_copied_byte_for_byte = [bool]$pckCopiedByteForByte
                report = 'protect.json'
            }
            protected_scan = [ordered]@{
                exit_code = $protScanRes.ExitCode
                findings_total = $protectedScan.summary.total
                summary = $protectedScan.summary
                findings_by_rule = $protectedRules
                pck_findings_total = $protectedPck.Count
                pck_findings = @($protectedPck | ForEach-Object {
                    [ordered]@{ rule_id = [string]$_.rule_id; path = [string]$_.path; severity = [string]$_.severity; category = [string]$_.category }
                })
                completeness = [bool]$protectedScan.completeness.complete
                notes = $protectedNotes
                report = 'scan-protected.json'
            }
            verify = [ordered]@{
                exit_code = $verifyRes.ExitCode
                ok = [bool]$verify.ok
                manifest_ok = [bool]$verify.manifest_ok
                files_expected = $verify.files_expected
                files_verified = $verify.files_verified
                report = 'verify.json'
            }
        }
        synthetic_comparison = [ordered]@{
            real_format_version = [int]$pckFormat
            supported_versions = @(1, 2, 4)
            real_completeness = [bool]$baseline.completeness.complete
            real_pck_findings = $baselinePck.Count
            expected_pck_findings_if_format_supported = $expectedPairs.Count
            expected_summary_if_format_supported = $expectedSummary
            expected_findings_if_format_supported = @($expectedPairs | ForEach-Object {
                [ordered]@{ rule_id = $_.rule_id; path = $_.path; severity = $_.severity; category = $_.category }
            })
            synthetic_fixture = $syntheticRef
        }
        evidence = [ordered]@{
            directory = 'benchmarks/raw/godot-real'
            path_hygiene = 'checked after writing; script fails on any absolute/temp/repo/user path or unredacted marker'
            files = @(
                'godot-version.txt', 'project-manifest.txt', 'godot-export.txt', 'godot-run-pack.txt',
                'pck-header.txt', 'scan-baseline.json', 'scan-baseline.txt', 'protect.json', 'protect.txt',
                'scan-protected.json', 'scan-protected.txt', 'verify.json', 'verify.txt', 'summary.json'
            )
        }
    }
    Write-EvidenceText -Path (Join-Path $finalRawDir 'summary.json') -Text (($summary | ConvertTo-Json -Depth 12) + "`n")

    if ($supportedFormat) {
        Write-Host "RESULT: real PCK format $pckFormat audited; PCK findings $($baselinePck.Count) (complete=$($baseline.completeness.complete))"
    } else {
        Write-Host "RESULT: BLOCKED - real Godot PCK format $pckFormat is unsupported by NREA; scan is fail-closed (complete=false, 0 PCK findings)"
    }
}
finally {
    if ($tempRoot -and (Test-Path -LiteralPath $tempRoot)) {
        if ($env:NREA_GODOT_KEEP_TEMP -eq '1') {
            Write-Host 'kept temporary project/export folder (NREA_GODOT_KEEP_TEMP=1)'
        } else {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
if ($tempRoot -and $env:NREA_GODOT_KEEP_TEMP -ne '1' -and (Test-Path -LiteralPath $tempRoot)) {
    throw 'temporary work directory was not removed'
}

Write-Host '== raw evidence path hygiene =='
$userPathPattern = '(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/]+Users[\\/]+'
$anyDrivePath = '(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/]'
$evidenceFiles = @(Get-ChildItem -LiteralPath $finalRawDir -File | Sort-Object Name)
$badFiles = @()
foreach ($file in $evidenceFiles) {
    $content = [System.IO.File]::ReadAllText($file.FullName)
    if ($content -match $userPathPattern) { $badFiles += "$($file.Name) (user path)" }
    if ($content -match $anyDrivePath) { $badFiles += "$($file.Name) (drive path)" }
    if ($content.Contains($root)) { $badFiles += "$($file.Name) (repo path)" }
    if ($env:USERPROFILE -and $content.Contains($env:USERPROFILE)) { $badFiles += "$($file.Name) (profile path)" }
    if ($env:TEMP -and $content.Contains($env:TEMP)) { $badFiles += "$($file.Name) (temp path)" }
    if ($godotDir -and $content.Contains($godotDir)) { $badFiles += "$($file.Name) (godot path)" }
    if ($content.Contains($marker)) { $badFiles += "$($file.Name) (unredacted secret marker)" }
    if ($file.Extension -eq '.json') {
        try { $null = $content | ConvertFrom-Json } catch { $badFiles += "$($file.Name) (invalid JSON)" }
    }
}
if ($badFiles.Count -gt 0) {
    throw "evidence failed path/secret hygiene: $($badFiles -join ', ')"
}
Write-Host "no absolute/temp/repo/user/godot paths, unredacted markers, or invalid JSON in evidence ($($evidenceFiles.Count) files)"
Write-Host '== godot real e2e done =='
