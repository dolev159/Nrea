# Reproducible large-build performance benchmark for NREA.
#
# Generates a bounded, deterministic, synthetic release tree in a temporary
# directory (default 64 MB, mix of binary runtime assets, text/JS chunks,
# source-map and PDB-like placeholders, plus a few files that the standard
# protection profile removes or archives), then measures wall-clock time for:
#   nrea scan <tree> --json ...
#   nrea protect <tree> --output <staged> --json ...
#   nrea verify <staged> --json ...
# Peak memory for the same operations is sampled by `nrea benchmark --command`
# (sysinfo working-set sampler, 5 ms interval, one child run per operation).
#
# Raw evidence is written under benchmarks/raw/large-build-benchmark/ as
# sanitized JSON and a readable summary.txt. The temporary workspace is removed
# in finally; evidence is scrubbed and asserted free of local/absolute paths.
# No network calls, no paid tools, no Rust source changes, no commit/push.
#
# Usage (from repo root):
#   powershell -ExecutionPolicy Bypass -File scripts/large-build-benchmark.ps1
# Optional:
#   -TotalMB 64        approximate generated tree size in MiB (default 64; 4..10240)
#   -Seed 1337         deterministic layout/content seed (default 1337)
#   -Runs 3            timed runs per operation (default 3)
#   -NreaPath <path>   explicit nrea binary (default target/release/nrea.exe)
#   -OutDir <relative> evidence directory relative to repo root
#                      (default benchmarks/raw/large-build-benchmark)
#   -PolicyPath <path> optional policy JSON for very large trees (e.g. raised max_files)
#   -KeepTemp          keep the temporary workspace for inspection (default off)
param(
    [ValidateRange(4, 10240)]
    [int]$TotalMB = 64,
    [int]$Seed = 1337,
    [ValidateRange(1, 10)]
    [int]$Runs = 3,
    [ValidateRange(1, 3600)]
    [int]$ProbeTimeoutSecs = 600,
    [string]$NreaPath = '',
    [string]$OutDir = 'benchmarks\raw\large-build-benchmark',
    [string]$PolicyPath = '',
    [switch]$KeepTemp
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if ([System.IO.Path]::IsPathRooted($OutDir)) { throw 'OutDir must be relative to the repository root.' }
$raw = Join-Path $root $OutDir
$policyArgs = @()
$policyCommand = ''
if ($PolicyPath) {
    if (-not (Test-Path -LiteralPath $PolicyPath)) { throw 'PolicyPath does not exist.' }
    $policyAbs = (Resolve-Path -LiteralPath $PolicyPath).Path
    $policyArgs = @('--policy', $policyAbs)
}
New-Item -ItemType Directory -Force -Path $raw | Out-Null

if ($NreaPath) {
    if (-not (Test-Path $NreaPath)) { throw 'NreaPath does not exist.' }
    $nrea = (Resolve-Path $NreaPath).Path
} else {
    $nrea = Join-Path $root 'target\release\nrea.exe'
    if (-not (Test-Path $nrea)) {
        Write-Host '== building nrea (release) =='
        & cargo build --release -p nrea-cli
        if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
    }
    $nrea = (Resolve-Path $nrea).Path
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Join-RelPath {
    param([string]$Base, [string]$Rel)
    $p = $Base
    foreach ($part in ($Rel -split '/')) {
        if ($part) { $p = Join-Path $p $part }
    }
    return $p
}

function Ensure-ParentDir {
    param([string]$Path)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path $dir)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }
}

function Write-BinaryFile {
    param([string]$Path, [int64]$Size, [int]$Seed, [string]$HeaderText = '')
    Ensure-ParentDir $Path
    $fs = [System.IO.File]::Create($Path)
    try {
        $rng = [System.Random]::new($Seed)
        $buffer = New-Object byte[] 65536
        $written = [int64]0
        if ($HeaderText) {
            $header = [System.Text.Encoding]::ASCII.GetBytes($HeaderText)
            $len = [int][Math]::Min([int64]$header.Length, $Size)
            if ($len -gt 0) {
                $fs.Write($header, 0, $len)
                $written += $len
            }
        }
        while ($written -lt $Size) {
            $rng.NextBytes($buffer)
            $toWrite = [int][Math]::Min([int64]$buffer.Length, ($Size - $written))
            $fs.Write($buffer, 0, $toWrite)
            $written += $toWrite
        }
    } finally {
        $fs.Dispose()
    }
}

function Write-WasmPlaceholderFile {
    param([string]$Path, [int64]$Size, [int]$Seed)
    if ($Size -lt 11) { throw 'wasm placeholder size must be at least 11 bytes' }
    Ensure-ParentDir $Path
    # Valid core WebAssembly v1 header followed by one bounded custom section.
    $header = [byte[]](0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00)
    $payloadLen = $Size - 8 - 1 - 5 - 1
    if ($payloadLen -lt 0) { throw 'wasm placeholder size too small' }
    # Five-byte padded unsigned LEB128 for (name_len byte + payload).
    $sectionLen = [uint64]($payloadLen + 1)
    $leb = New-Object byte[] 5
    for ($index = 0; $index -lt 5; $index++) {
        $part = [byte](($sectionLen -shr (7 * $index)) -band 0x7f)
        if ($index -lt 4) { $part = [byte]($part -bor 0x80) }
        $leb[$index] = $part
    }
    if ((8 + 1 + 5 + 1 + $payloadLen) -ne $Size) { throw 'wasm placeholder size mismatch' }
    $fs = [System.IO.File]::Create($Path)
    try {
        $fs.Write($header, 0, $header.Length)
        $fs.WriteByte(0) # custom section id
        $fs.Write($leb, 0, $leb.Length)
        $fs.WriteByte(0) # empty custom section name
        $rng = [System.Random]::new($Seed)
        $buffer = New-Object byte[] 65536
        $written = [int64]0
        while ($written -lt $payloadLen) {
            $rng.NextBytes($buffer)
            $toWrite = [int][Math]::Min([int64]$buffer.Length, ($payloadLen - $written))
            $fs.Write($buffer, 0, $toWrite)
            $written += $toWrite
        }
    } finally {
        $fs.Dispose()
    }
}

function Write-AsciiFile {
    param([string]$Path, [string]$Content)
    Ensure-ParentDir $Path
    $bytes = [System.Text.Encoding]::ASCII.GetBytes($Content)
    [System.IO.File]::WriteAllBytes($Path, $bytes)
}

function Get-RepeatedToLength {
    param([string]$Block, [int]$Length)
    if ($Length -le 0) { return '' }
    if ([string]::IsNullOrEmpty($Block)) { $Block = ' ' }
    $sb = New-Object System.Text.StringBuilder($Length + $Block.Length)
    while ($sb.Length -lt $Length) { $null = $sb.Append($Block) }
    return $sb.ToString(0, $Length)
}

function New-JsBlock {
    param([int]$Seed)
    $rng = [System.Random]::new($Seed)
    $sb = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt 24; $i++) {
        $a = $rng.Next(1, 9999)
        $b = $rng.Next(1, 9999)
        $c = $rng.Next(1, 99)
        $d = $rng.Next(1, 999)
        $null = $sb.Append("function f${a}_${b}(x,y){return (x*${c}+y)^${d};}`n")
    }
    return $sb.ToString()
}

function Get-DeterministicSizes {
    param([int]$Count, [int64]$TotalBytes, [int]$Seed, [int64]$MinBytes = 64)
    $rng = [System.Random]::new($Seed)
    $weights = New-Object 'System.Int64[]' $Count
    $sum = [int64]0
    for ($i = 0; $i -lt $Count; $i++) {
        $w = [int64]$rng.Next(70, 131)
        $weights[$i] = $w
        $sum += $w
    }
    $sizes = New-Object 'System.Int64[]' $Count
    $remaining = $TotalBytes
    for ($i = 0; $i -lt $Count; $i++) {
        if ($i -eq ($Count - 1)) {
            $size = $remaining
        } else {
            $size = [int64][Math]::Floor(([double]$TotalBytes * [double]$weights[$i]) / [double]$sum)
            if ($size -lt $MinBytes) { $size = $MinBytes }
            $reserve = $MinBytes * ($Count - 1 - $i)
            if ($size -gt ($remaining - $reserve)) { $size = $remaining - $reserve }
        }
        if ($size -lt 1) { throw 'deterministic size allocation failed' }
        $sizes[$i] = $size
        $remaining -= $size
    }
    return $sizes
}

function New-MapJson {
    param([string]$FileName, [int]$Length)
    $prefix = '{"version":3,"file":"' + $FileName + '","sources":["src/' + $FileName + '.ts"],"sourcesContent":["synthetic source placeholder for ' + $FileName + '"],"names":["synthetic"],"mappings":"AAAA","x":"'
    $suffix = '"}'
    $fillerLen = $Length - $prefix.Length - $suffix.Length
    if ($fillerLen -lt 0) { throw 'source map placeholder length too small' }
    $filler = [System.String]::new([char]'A', $fillerLen)
    return $prefix + $filler + $suffix
}

function New-JsonFiller {
    param([int]$Length)
    $prefix = '{"locale":"en","entries":["'
    $suffix = '"]}'
    $fillerLen = $Length - $prefix.Length - $suffix.Length
    if ($fillerLen -lt 0) { throw 'JSON placeholder length too small' }
    $filler = [System.String]::new([char]'A', $fillerLen)
    return $prefix + $filler + $suffix
}

function Invoke-Timed {
    param([string[]]$Arguments, [string]$Label)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $lines = & $script:nrea @Arguments 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    $sw.Stop()
    return [pscustomobject]@{
        Label = $Label
        ExitCode = $code
        ElapsedMs = [Math]::Round($sw.Elapsed.TotalMilliseconds, 3)
        Output = (($lines | Out-String).TrimEnd())
    }
}

function Read-JsonFile {
    param([string]$Path)
    if (-not (Test-Path $Path)) {
        throw "expected JSON output missing: $(Split-Path -Leaf $Path)"
    }
    return (Get-Content -Raw -Path $Path | ConvertFrom-Json)
}

function Get-Stats {
    param([double[]]$Values)
    $sorted = @($Values | Sort-Object)
    $min = $sorted[0]
    $max = $sorted[$sorted.Count - 1]
    if (($sorted.Count % 2) -eq 1) {
        $median = $sorted[[int][Math]::Floor($sorted.Count / 2)]
    } else {
        $median = ($sorted[$sorted.Count / 2 - 1] + $sorted[$sorted.Count / 2]) / 2.0
    }
    $mean = ($Values | Measure-Object -Average).Average
    return [ordered]@{
        runs = $Values.Count
        raw_ms = @($Values | ForEach-Object { [Math]::Round([double]$_, 3) })
        min_ms = [Math]::Round([double]$min, 3)
        median_ms = [Math]::Round([double]$median, 3)
        max_ms = [Math]::Round([double]$max, 3)
        mean_ms = [Math]::Round([double]$mean, 3)
    }
}

function Quote-CommandArg {
    param([string]$Value)
    return '"' + ($Value -replace '"', '\"') + '"'
}

function Get-MemoryProbeResult {
    param([string]$Path, [int]$BenchmarkExitCode)
    $b = Read-JsonFile $Path
    $memKb = $null
    $memLabel = 'NOT MEASURED'
    $childMs = $null
    $passed = $null
    $failed = $null
    $cmdLabel = $null
    if ($null -eq $b.functional) {
        throw "nrea benchmark memory probe JSON has no functional object: $Path"
    }
    if ($null -ne $b.functional) {
        $memKb = $b.memory_peak_kb
        $memLabel = $b.memory_measurement
        if ($b.functional.raw_run_ms -and @($b.functional.raw_run_ms).Count -gt 0) {
            $childMs = @($b.functional.raw_run_ms)[0]
        }
        $passed = $b.functional.passed
        $failed = $b.functional.failed
        $cmdLabel = $b.functional.command
        if ($null -eq $passed -or [int]$passed -lt 1 -or [int]$failed -ne 0) {
            throw "nrea benchmark memory probe did not pass its functional check (passed=$passed failed=$failed): $Path"
        }
    }
    return [ordered]@{
        benchmark_exit_code = $BenchmarkExitCode
        command_label = $cmdLabel
        child_wall_ms = $childMs
        memory_peak_kb = $memKb
        memory_measurement = $memLabel
        functional_passed = $passed
        functional_failed = $failed
    }
}

function Scrub-AndAssert {
    param([string]$Path, [string]$WorkPath, [string]$WorkName, [bool]$IsJson = $true)
    $text = [System.IO.File]::ReadAllText($Path)
    $needles = @()
    foreach ($v in @($root, $env:USERPROFILE, $env:TEMP, $WorkPath, [System.IO.Path]::GetTempPath())) {
        if ($v) { $needles += $v }
    }
    $needles = @($needles | Sort-Object Length -Descending -Unique)
    foreach ($v in $needles) {
        $escaped = $v -replace '\\', '\\'
        $fwd = $v -replace '\\', '/'
        $text = $text.Replace($escaped, '<path>')
        $text = $text.Replace($v, '<path>')
        $text = $text.Replace($fwd, '<path>')
    }
    $text = [regex]::Replace($text, '[A-Za-z]:\\+Users\\+[^\\/"\s]+', '<user>', 'IgnoreCase')
    $text = [regex]::Replace($text, '[A-Za-z]:/+Users/+[^\\/"\s]+', '<user>', 'IgnoreCase')
    $text = [regex]::Replace($text, '[A-Za-z]:[\\/]+Nrea\b', '<repo>', 'IgnoreCase')
    if ($text -ne [System.IO.File]::ReadAllText($Path)) {
        Write-Utf8NoBom -Path $Path -Text $text
    }
    $check = [System.IO.File]::ReadAllText($Path)
    foreach ($v in $needles) {
        if ($check.Contains($v)) { throw "absolute path remains in evidence: $(Split-Path -Leaf $Path)" }
        $fwd = $v -replace '\\', '/'
        if ($check.Contains($fwd)) { throw "absolute path remains in evidence: $(Split-Path -Leaf $Path)" }
    }
    if ([regex]::IsMatch($check, '(?<![A-Za-z0-9])[A-Za-z]:[\\/]', 'IgnoreCase')) {
        throw "drive-letter absolute path pattern remains in evidence: $(Split-Path -Leaf $Path)"
    }
    if ($WorkName -and $check.Contains($WorkName)) {
        throw "temp workspace name remains in evidence: $(Split-Path -Leaf $Path)"
    }
    if ($IsJson) { $null = $check | ConvertFrom-Json }
}

function Get-TotalMemoryMB {
    try {
        if ($env:OS -eq 'Windows_NT') {
            $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
            return [Math]::Round($cs.TotalPhysicalMemory / 1MB, 0)
        }
        if (Test-Path '/proc/meminfo') {
            $line = Get-Content '/proc/meminfo' | Where-Object { $_ -match '^MemTotal:' } | Select-Object -First 1
            if ($line -and $line -match '(\d+)') {
                return [Math]::Round(([double]$Matches[1]) / 1024.0, 0)
            }
        }
    } catch { }
    return $null
}

$totalBytes = [int64]$TotalMB * 1048576
$binaryBytes = [int64][Math]::Floor([double]$totalBytes * 0.54)
$textBytes = [int64][Math]::Floor([double]$totalBytes * 0.27)
$mapBytes = [int64][Math]::Floor([double]$totalBytes * 0.08)
$pdbBytes = [int64][Math]::Floor([double]$totalBytes * 0.08)
$miscBytes = $totalBytes - ($binaryBytes + $textBytes + $mapBytes + $pdbBytes)

# File counts scale with tree size up to the 4 GiB layout; larger trees keep that
# file count and grow per-file sizes so the 16 MiB manifest reader bound remains
# representative of large-file builds rather than unbounded file counts.
$fileScaleMB = [Math]::Min($TotalMB, 4096)
$binaryCount = [Math]::Max(64, [int][Math]::Round($fileScaleMB * 1.0))
$textCount = [Math]::Max(720, [int][Math]::Round($fileScaleMB * 11.25))
$mapCount = [Math]::Max(64, [int][Math]::Round($fileScaleMB * 1.0))
$pdbCount = [Math]::Max(16, [int][Math]::Round($fileScaleMB * 0.25))

$tempRoot = [System.IO.Path]::GetTempPath()
$work = Join-Path $tempRoot ('nrea-large-build-' + [guid]::NewGuid().ToString('N'))
$workName = Split-Path -Leaf $work
$requiredBytes = ([int64]$TotalMB * 1048576 * ($Runs + 3)) + (128 * 1048576)
try {
    $driveRoot = [System.IO.Path]::GetPathRoot($work)
    $drive = New-Object System.IO.DriveInfo($driveRoot)
    if ($drive.AvailableFreeSpace -lt $requiredBytes) {
        throw "insufficient free disk space in temp root for synthetic tree and staged copies"
    }
} catch [System.ArgumentException] {
    Write-Host 'warning: could not determine free disk space; continuing'
}

$cleanupOk = $false
$summary = $null
$summaryBuilt = $false

try {
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    $release = Join-Path $work 'release'
    New-Item -ItemType Directory -Force -Path $release | Out-Null

    Write-Host "== generating synthetic release tree ($TotalMB MiB, seed $Seed) =="
    $genSw = [System.Diagnostics.Stopwatch]::StartNew()
    $stats = @{
        binary_runtime = @{ files = 0; bytes = [int64]0; examples = (New-Object System.Collections.ArrayList) }
        text_runtime   = @{ files = 0; bytes = [int64]0; examples = (New-Object System.Collections.ArrayList) }
        source_maps    = @{ files = 0; bytes = [int64]0; examples = (New-Object System.Collections.ArrayList) }
        pdb_placeholders = @{ files = 0; bytes = [int64]0; examples = (New-Object System.Collections.ArrayList) }
        misc           = @{ files = 0; bytes = [int64]0; examples = (New-Object System.Collections.ArrayList) }
    }
    function Add-CategoryStat {
        param([string]$Category, [string]$Rel, [int64]$Bytes)
        $s = $stats[$Category]
        $s.files = $s.files + 1
        $s.bytes = $s.bytes + $Bytes
        if ($s.examples.Count -lt 5) { $null = $s.examples.Add($Rel) }
    }

    $binarySizes = @(Get-DeterministicSizes -Count $binaryCount -TotalBytes $binaryBytes -Seed ($Seed + 11))
    for ($i = 0; $i -lt $binaryCount; $i++) {
        $kind = $i % 4
        if ($kind -eq 0) { $rel = 'bin/runtime/native-{0:D4}.bin' -f $i }
        elseif ($kind -eq 1) { $rel = 'dist/wasm/module-{0:D4}.wasm' -f $i }
        elseif ($kind -eq 2) { $rel = 'assets/packs/pack-{0:D4}.pak' -f $i }
        else { $rel = 'assets/levels/level-{0:D4}.asset' -f $i }
        $size = [int64]$binarySizes[$i]
        if ($kind -eq 1) {
            Write-WasmPlaceholderFile -Path (Join-RelPath $release $rel) -Size $size -Seed ($Seed + 1000 + $i * 17)
        } else {
            Write-BinaryFile -Path (Join-RelPath $release $rel) -Size $size -Seed ($Seed + 1000 + $i * 17) -HeaderText ("NREA-SYNTHETIC-BINARY-PLACEHOLDER file=$rel`n")
        }
        Add-CategoryStat -Category 'binary_runtime' -Rel $rel -Bytes $size
    }

    $textSizes = @(Get-DeterministicSizes -Count $textCount -TotalBytes $textBytes -Seed ($Seed + 23))
    for ($i = 0; $i -lt $textCount; $i++) {
        $group = [int][Math]::Floor($i / 60)
        $rel = 'dist/assets/chunks/g{0:D2}/chunk-{1:D4}.js' -f $group, $i
        $size = [int]$textSizes[$i]
        $block = New-JsBlock -Seed ($Seed + 2000 + $i * 31)
        $content = Get-RepeatedToLength -Block $block -Length $size
        Write-AsciiFile -Path (Join-RelPath $release $rel) -Content $content
        Add-CategoryStat -Category 'text_runtime' -Rel $rel -Bytes $size
    }

    $mapSizes = @(Get-DeterministicSizes -Count $mapCount -TotalBytes $mapBytes -Seed ($Seed + 37))
    for ($i = 0; $i -lt $mapCount; $i++) {
        $group = [int][Math]::Floor($i / 60)
        $jsName = 'chunk-{0:D4}.js' -f $i
        $rel = 'dist/assets/chunks/g{0:D2}/{1}.map' -f $group, $jsName
        $size = [int64]$mapSizes[$i]
        if ($size -ge 1048576) {
            throw "source map placeholder exceeds 1 MiB scan read bound (size=$size); lower TotalMB"
        }
        $content = New-MapJson -FileName $jsName -Length ([int]$size)
        Write-AsciiFile -Path (Join-RelPath $release $rel) -Content $content
        Add-CategoryStat -Category 'source_maps' -Rel $rel -Bytes $size
    }

    $pdbSizes = @(Get-DeterministicSizes -Count $pdbCount -TotalBytes $pdbBytes -Seed ($Seed + 53))
    for ($i = 0; $i -lt $pdbCount; $i++) {
        $rel = 'debug/symbols/symbols-{0:D4}.pdb' -f $i
        $size = [int64]$pdbSizes[$i]
        Write-BinaryFile -Path (Join-RelPath $release $rel) -Size $size -Seed ($Seed + 3000 + $i * 41) -HeaderText "Microsoft C/C++ MSF 7.00 synthetic placeholder`r`n"
        Add-CategoryStat -Category 'pdb_placeholders' -Rel $rel -Bytes $size
    }

    $smallFiles = [ordered]@{
        'README.txt' = "NREA synthetic large-build benchmark fixture.`nAll files are generated placeholders; no real application code or secrets.`n"
        'public/index.html' = "<!doctype html><html><head><title>Synthetic release</title></head><body><div id=`"app`"></div><script src=`"/dist/assets/chunks/g00/chunk-0000.js`"></script></body></html>`n"
        'src/main.ts' = "export function syntheticEntry(): number { return 42; }`nexport const syntheticLabel = 'nrea-large-build-fixture';`n"
        'config/settings.Development.json' = "{`"environment`":`"development`",`"endpoint`":`"http://localhost:8080/api`",`"featureFlags`":{`"newCheckout`":true}}`n"
        'docs/design-notes.md' = "# Synthetic internal design notes`n`nPlaceholder notes for the large-build benchmark fixture. Not a real product document.`n"
        '.gitignore' = "node_modules/`ndist/`n*.log`n"
    }
    $smallTotal = [int64]0
    foreach ($key in $smallFiles.Keys) {
        $smallTotal += [int64][System.Text.Encoding]::ASCII.GetByteCount($smallFiles[$key])
    }
    $sensitiveSize = [int64][Math]::Floor([double]$miscBytes * 0.25)
    if ($sensitiveSize -lt 1024) { $sensitiveSize = 1024 }
    $remainingMisc = $miscBytes - $smallTotal - $sensitiveSize
    if ($remainingMisc -lt 64) { throw 'misc byte budget too small for requested TotalMB' }
    $localeSize = [int64][Math]::Floor([double]$remainingMisc / 2.0)
    $miscPakSize = $remainingMisc - $localeSize
    if ($localeSize -lt 64 -or $miscPakSize -lt 64) { throw 'misc filler sizes too small' }

    foreach ($key in $smallFiles.Keys) {
        $bytes = [int64][System.Text.Encoding]::ASCII.GetByteCount($smallFiles[$key])
        Write-AsciiFile -Path (Join-RelPath $release $key) -Content $smallFiles[$key]
        Add-CategoryStat -Category 'misc' -Rel $key -Bytes $bytes
    }
    $sensitiveRel = 'assets/private-proprietary.bin'
    Write-BinaryFile -Path (Join-RelPath $release $sensitiveRel) -Size $sensitiveSize -Seed ($Seed + 4001) -HeaderText "NREA-SYNTHETIC-PROPRIETARY-PLACEHOLDER`n"
    Add-CategoryStat -Category 'misc' -Rel $sensitiveRel -Bytes $sensitiveSize

    $localeRel = 'dist/assets/locales.json'
    $localeContent = New-JsonFiller -Length ([int]$localeSize)
    Write-AsciiFile -Path (Join-RelPath $release $localeRel) -Content $localeContent
    Add-CategoryStat -Category 'misc' -Rel $localeRel -Bytes $localeSize

    $miscPakRel = 'assets/packs/misc-runtime.pak'
    Write-BinaryFile -Path (Join-RelPath $release $miscPakRel) -Size $miscPakSize -Seed ($Seed + 4002) -HeaderText "NREA-SYNTHETIC-BINARY-PLACEHOLDER file=$miscPakRel`n"
    Add-CategoryStat -Category 'misc' -Rel $miscPakRel -Bytes $miscPakSize

    $genSw.Stop()
    $genMs = [Math]::Round($genSw.Elapsed.TotalMilliseconds, 3)

    $actualFiles = 0
    $actualBytes = [int64]0
    foreach ($k in $stats.Keys) {
        $actualFiles += $stats[$k].files
        $actualBytes += $stats[$k].bytes
    }
    if ($actualBytes -ne $totalBytes) {
        throw "synthetic tree size mismatch: generated $actualBytes bytes, expected $totalBytes"
    }
    Write-Host ("generated {0} files, {1} bytes in {2} ms" -f $actualFiles, $actualBytes, $genMs)

    Write-Host "== timed operations (runs=$Runs) =="
    $scanTimes = New-Object System.Collections.ArrayList
    $protectTimes = New-Object System.Collections.ArrayList
    $verifyTimes = New-Object System.Collections.ArrayList
    $scanExitCodes = @()
    $protectExitCodes = @()
    $verifyExitCodes = @()
    $scanReport = $null
    $protectReport = $null
    $verifyReport = $null
    $lastProtectedDir = $null

    for ($r = 1; $r -le $Runs; $r++) {
        $scanJson = Join-Path $raw 'scan-baseline.json'
        $res = Invoke-Timed -Arguments (@('scan', $release) + $policyArgs + @('--json', $scanJson)) -Label 'scan'
        $scanExitCodes += $res.ExitCode
        if ($res.ExitCode -ne 0 -and $res.ExitCode -ne 1) {
            throw "nrea scan failed with exit code $($res.ExitCode): $($res.Output)"
        }
        $null = $scanTimes.Add($res.ElapsedMs)
        $scanReport = Read-JsonFile $scanJson
        if (-not $scanReport.completeness.complete) {
            throw 'nrea scan reported an incomplete traversal of the synthetic tree'
        }

        $protectedDir = Join-Path $work ("protected-run{0}" -f $r)
        $protectJson = Join-Path $raw 'protect.json'
        $res = Invoke-Timed -Arguments (@('protect', $release, '--output', $protectedDir) + $policyArgs + @('--json', $protectJson)) -Label 'protect'
        $protectExitCodes += $res.ExitCode
        if ($res.ExitCode -ne 0) {
            throw "nrea protect failed with exit code $($res.ExitCode): $($res.Output)"
        }
        $null = $protectTimes.Add($res.ElapsedMs)
        $protectReport = Read-JsonFile $protectJson
        $lastProtectedDir = $protectedDir

        $verifyJson = Join-Path $raw 'verify.json'
        $res = Invoke-Timed -Arguments (@('verify', $protectedDir) + $policyArgs + @('--json', $verifyJson)) -Label 'verify'
        $verifyExitCodes += $res.ExitCode
        if ($res.ExitCode -ne 0) {
            throw "nrea verify failed with exit code $($res.ExitCode): $($res.Output)"
        }
        $null = $verifyTimes.Add($res.ElapsedMs)
        $verifyReport = Read-JsonFile $verifyJson
        if (-not $verifyReport.ok) { throw 'nrea verify reported ok=false' }
    }

    Write-Host "== memory probes via nrea benchmark --command (sysinfo, 5 ms sampling) =="
    $qNrea = Quote-CommandArg $nrea
    $qRelease = Quote-CommandArg $release

    $memScanJson = Join-Path $work 'mem-scan.json'
    $memScanBenchJson = Join-Path $raw 'benchmark-scan.json'
    # The synthetic fixture intentionally has high-severity findings, so the
    # memory-probe scan uses --fail-on critical (exit 0) to let nrea benchmark
    # report a successful child run; the timed scan above uses the default gate.
    $policyCmd = ''
    if ($PolicyPath) { $policyCmd = ' --policy ' + (Quote-CommandArg $policyAbs) }
    $cmdScan = "$qNrea scan $qRelease$policyCmd --fail-on critical --json " + (Quote-CommandArg $memScanJson)
    $res = Invoke-Timed -Arguments (@('benchmark', $release, '--command', $cmdScan, '--runs', '1', '--timeout-secs', "$ProbeTimeoutSecs", '--json', $memScanBenchJson) + $policyArgs) -Label 'benchmark-scan'
    if ($res.ExitCode -ne 0) {
        throw "nrea benchmark (scan probe) failed with exit code $($res.ExitCode): $($res.Output)"
    }
    $probeScan = Get-MemoryProbeResult -Path $memScanBenchJson -BenchmarkExitCode $res.ExitCode

    $memProtectedDir = Join-Path $work 'mem-protected'
    $memProtectJson = Join-Path $work 'mem-protect.json'
    $memProtectBenchJson = Join-Path $raw 'benchmark-protect.json'
    $cmdProtect = "$qNrea protect $qRelease --output " + (Quote-CommandArg $memProtectedDir) + $policyCmd + ' --json ' + (Quote-CommandArg $memProtectJson)
    $res = Invoke-Timed -Arguments (@('benchmark', $release, '--command', $cmdProtect, '--runs', '1', '--timeout-secs', "$ProbeTimeoutSecs", '--json', $memProtectBenchJson) + $policyArgs) -Label 'benchmark-protect'
    if ($res.ExitCode -ne 0) {
        throw "nrea benchmark (protect probe) failed with exit code $($res.ExitCode): $($res.Output)"
    }
    $probeProtect = Get-MemoryProbeResult -Path $memProtectBenchJson -BenchmarkExitCode $res.ExitCode

    $qProtected = Quote-CommandArg $lastProtectedDir
    $memVerifyJson = Join-Path $work 'mem-verify.json'
    $memVerifyBenchJson = Join-Path $raw 'benchmark-verify.json'
    $cmdVerify = "$qNrea verify $qProtected$policyCmd --json " + (Quote-CommandArg $memVerifyJson)
    $res = Invoke-Timed -Arguments (@('benchmark', $lastProtectedDir, '--command', $cmdVerify, '--runs', '1', '--timeout-secs', "$ProbeTimeoutSecs", '--json', $memVerifyBenchJson) + $policyArgs) -Label 'benchmark-verify'
    if ($res.ExitCode -ne 0) {
        throw "nrea benchmark (verify probe) failed with exit code $($res.ExitCode): $($res.Output)"
    }
    $probeVerify = Get-MemoryProbeResult -Path $memVerifyBenchJson -BenchmarkExitCode $res.ExitCode

    # Environment metadata (no machine name, user name, or absolute paths).
    $nreaVersionLine = (& $nrea --version 2>&1 | Select-Object -First 1)
    $nreaVersion = "$nreaVersionLine".Trim()
    $gitBranch = $null
    $gitCommit = $null
    try {
        $b = & git -C $root rev-parse --abbrev-ref HEAD 2>$null
        if ($LASTEXITCODE -eq 0 -and $b) { $gitBranch = "$b".Trim() }
        $c = & git -C $root rev-parse --short HEAD 2>$null
        if ($LASTEXITCODE -eq 0 -and $c) { $gitCommit = "$c".Trim() }
    } catch { }

    $categories = @()
    foreach ($k in @('binary_runtime', 'text_runtime', 'source_maps', 'pdb_placeholders', 'misc')) {
        $s = $stats[$k]
        $categories += [ordered]@{
            name = $k
            file_count = $s.files
            bytes = $s.bytes
            examples = @($s.examples)
        }
    }

    $summary = [ordered]@{
        schema_version = '1.0'
        benchmark = 'large-build-benchmark'
        generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        measurement_label = 'MEASURED'
        parameters = [ordered]@{
            total_mb = $TotalMB
            seed = $Seed
            runs = $Runs
            profile = 'standard'
            probe_timeout_secs = $ProbeTimeoutSecs
            policy = if ($PolicyPath) { 'custom' } else { 'standard' }
            file_scale_mb = $fileScaleMB
        }
        environment = [ordered]@{
            os = [System.Environment]::OSVersion.VersionString
            powershell = $PSVersionTable.PSVersion.ToString()
            processor_count = [System.Environment]::ProcessorCount
            processor_identifier = $env:PROCESSOR_IDENTIFIER
            total_memory_mb = (Get-TotalMemoryMB)
            nrea_version = $nreaVersion
            git_branch = $gitBranch
            git_commit = $gitCommit
        }
        synthetic_tree = [ordered]@{
            description = 'Deterministic synthetic release tree generated in a temporary directory; not a real application and contains no executable code.'
            total_files = $actualFiles
            total_bytes = $actualBytes
            total_mb = [Math]::Round($actualBytes / 1MB, 3)
            generation_ms = $genMs
            categories = $categories
        }
        results = [ordered]@{
            scan = [ordered]@{
                measurement = 'MEASURED'
                wall_clock_ms = (Get-Stats -Values @($scanTimes))
                exit_codes = @($scanExitCodes)
                files_scanned = $scanReport.files_scanned
                total_bytes = $scanReport.total_bytes
                findings = $scanReport.summary
                completeness_complete = $scanReport.completeness.complete
            }
            protect = [ordered]@{
                measurement = 'MEASURED'
                wall_clock_ms = (Get-Stats -Values @($protectTimes))
                exit_codes = @($protectExitCodes)
                files_copied = $protectReport.files_copied
                files_removed = $protectReport.files_removed
                files_archived = $protectReport.files_archived
                bytes_copied = $protectReport.bytes_copied
                before_findings = $protectReport.before_findings
                after_findings = $protectReport.after_findings
                manifest_written = $protectReport.manifest_written
            }
            verify = [ordered]@{
                measurement = 'MEASURED'
                wall_clock_ms = (Get-Stats -Values @($verifyTimes))
                exit_codes = @($verifyExitCodes)
                ok = $verifyReport.ok
                files_expected = $verifyReport.files_expected
                files_verified = $verifyReport.files_verified
                files_missing = $verifyReport.files_missing
                files_modified = $verifyReport.files_modified
                files_unexpected = $verifyReport.files_unexpected
            }
        }
        memory_probe = [ordered]@{
            method = 'nrea benchmark --command with sysinfo working-set sampling every 5 ms; one child run per operation. The benchmark aggregate-hash pass happens before the child run and is not part of child_wall_ms or memory_peak_kb.'
            scan = $probeScan
            protect = $probeProtect
            verify = $probeVerify
        }
        path_hygiene = [ordered]@{
            checked_files = @()
            passed = $true
            notes = @('Evidence files are scrubbed of repo/user/temp/work paths and asserted free of drive-letter absolute paths and the temp workspace name before parsing.')
        }
        cleanup = [ordered]@{
            temp_workspace_removed = $false
            keep_temp_requested = [bool]$KeepTemp
        }
        caveats = @(
            'Single machine, single local filesystem; wall-clock numbers are noisy and include process startup and PowerShell invocation overhead.',
            'Synthetic data only: generated placeholders, not a real application; no functional execution of the artifact is measured.',
            'Peak memory is sampled by nrea benchmark/sysinfo at a 5 ms interval on a separate child run; short spikes may be missed and it is a sampled peak, not an exact high-water mark.',
            'Runs per operation are small (default 3); treat medians as indicative, not statistically rigorous.',
            'The scan/protect timings include NREA policy scanning, hashing, copying, manifest writing, and after-protect scanning; results depend on filesystem cache and disk speed.'
        )
    }

    $summaryBuilt = $true
} finally {
    if ($KeepTemp) {
        $cleanupOk = $false
    } else {
        if (Test-Path $work) {
            Remove-Item -Recurse -Force $work
        }
        $cleanupOk = -not (Test-Path $work)
        if (-not $cleanupOk) {
            throw 'failed to remove temporary benchmark workspace'
        }
    }
}

if (-not $summaryBuilt -or $null -eq $summary) {
    throw 'benchmark did not complete'
}

$summary.cleanup.temp_workspace_removed = $cleanupOk

# Write summary JSON and human-readable text.
$evidenceNames = @(
    'scan-baseline.json',
    'protect.json',
    'verify.json',
    'benchmark-scan.json',
    'benchmark-protect.json',
    'benchmark-verify.json'
)
$summary.path_hygiene.checked_files = @($evidenceNames + @('summary.json', 'summary.txt'))

$summaryJson = $summary | ConvertTo-Json -Depth 12
Write-Utf8NoBom -Path (Join-Path $raw 'summary.json') -Text $summaryJson

$r = $summary.results
$m = $summary.memory_probe
$lines = New-Object System.Collections.ArrayList
$null = $lines.Add('NREA large-build performance benchmark (MEASURED)')
$null = $lines.Add("Generated UTC: $($summary.generated_utc)")
$null = $lines.Add("Environment: $($summary.environment.os); PowerShell $($summary.environment.powershell); $($summary.environment.processor_count) logical CPUs; $($summary.environment.total_memory_mb) MB RAM; $($summary.environment.nrea_version); branch $($summary.environment.git_branch) @ $($summary.environment.git_commit)")
$null = $lines.Add("Parameters: TotalMB=$($summary.parameters.total_mb), Seed=$($summary.parameters.seed), Runs=$($summary.parameters.runs), Profile=$($summary.parameters.profile)")
$null = $lines.Add("Synthetic tree: $($summary.synthetic_tree.total_files) files, $($summary.synthetic_tree.total_bytes) bytes ($($summary.synthetic_tree.total_mb) MiB), generated in $($summary.synthetic_tree.generation_ms) ms")
foreach ($cat in $summary.synthetic_tree.categories) {
    $null = $lines.Add("  category $($cat.name): $($cat.file_count) files, $($cat.bytes) bytes; examples: $($cat.examples -join ', ')")
}
$null = $lines.Add('')
$null = $lines.Add('Timed operations (wall clock, MEASURED):')
foreach ($op in @('scan', 'protect', 'verify')) {
    $s = $r[$op]
    $w = $s.wall_clock_ms
    $null = $lines.Add("  ${op}: runs=$($w.runs), min=$($w.min_ms) ms, median=$($w.median_ms) ms, max=$($w.max_ms) ms, mean=$($w.mean_ms) ms, raw=[$($w.raw_ms -join ', ')] ms, exit_codes=[$($s.exit_codes -join ', ')]")
}
$null = $lines.Add("  scan findings: total=$($r.scan.findings.total) (critical=$($r.scan.findings.critical), high=$($r.scan.findings.high), medium=$($r.scan.findings.medium), low=$($r.scan.findings.low), info=$($r.scan.findings.info)); files=$($r.scan.files_scanned), bytes=$($r.scan.total_bytes), complete=$($r.scan.completeness_complete)")
$null = $lines.Add("  protect: copied=$($r.protect.files_copied) files/$($r.protect.bytes_copied) bytes, removed=$($r.protect.files_removed), archived=$($r.protect.files_archived), findings $($r.protect.before_findings.total) -> $($r.protect.after_findings.total), manifest_written=$($r.protect.manifest_written)")
$null = $lines.Add("  verify: ok=$($r.verify.ok), expected=$($r.verify.files_expected), verified=$($r.verify.files_verified), missing=$($r.verify.files_missing), modified=$($r.verify.files_modified), unexpected=$($r.verify.files_unexpected)")
$null = $lines.Add('')
$null = $lines.Add('Memory probes (nrea benchmark --command, sysinfo 5 ms sampling, one child run):')
foreach ($op in @('scan', 'protect', 'verify')) {
    $p = $m[$op]
    $null = $lines.Add("  ${op}: memory_peak_kb=$($p.memory_peak_kb) [$($p.memory_measurement)], child_wall_ms=$($p.child_wall_ms), benchmark_exit=$($p.benchmark_exit_code), functional passed=$($p.functional_passed) failed=$($p.functional_failed), command=$($p.command_label)")
}
$null = $lines.Add('')
$null = $lines.Add("Path hygiene: passed=$($summary.path_hygiene.passed); checked files: $($summary.path_hygiene.checked_files -join ', ')")
$null = $lines.Add("Cleanup: temp_workspace_removed=$($summary.cleanup.temp_workspace_removed), keep_temp_requested=$($summary.cleanup.keep_temp_requested)")
$null = $lines.Add('')
$null = $lines.Add('Caveats:')
foreach ($c in $summary.caveats) { $null = $lines.Add("  - $c") }
$null = $lines.Add('')
Write-Utf8NoBom -Path (Join-Path $raw 'summary.txt') -Text (($lines -join "`n") + "`n")

# Path hygiene checks on every evidence file.
foreach ($name in $evidenceNames) {
    Scrub-AndAssert -Path (Join-Path $raw $name) -WorkPath $work -WorkName $workName -IsJson $true
}
Scrub-AndAssert -Path (Join-Path $raw 'summary.json') -WorkPath $work -WorkName $workName -IsJson $true
Scrub-AndAssert -Path (Join-Path $raw 'summary.txt') -WorkPath $work -WorkName $workName -IsJson $false

Write-Host "== done. Evidence in $OutDir =="
Write-Host ("scan median {0} ms; protect median {1} ms; verify median {2} ms" -f $r.scan.wall_clock_ms.median_ms, $r.protect.wall_clock_ms.median_ms, $r.verify.wall_clock_ms.median_ms)
Write-Host ("memory_peak_kb: scan={0}, protect={1}, verify={2}" -f $m.scan.memory_peak_kb, $m.protect.memory_peak_kb, $m.verify.memory_peak_kb)
