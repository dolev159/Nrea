# Builds a debug-stripped ("hardened") variant of the synthetic NREA Java
# fixture without touching the committed fixtures/java-demo/release/app.jar:
#   - recompiles the same sources with `javac -g:none` (no SourceFile,
#     LineNumberTable, or LocalVariableTable debug attributes),
#   - rebuilds app.jar from those classes while carrying over the intentional
#     non-class archive entries (source/config/docs) byte-for-byte from the
#     baseline release/app.jar so the only archive delta is the class debug
#     attributes,
#   - copies the release layout into the output directory and replaces app.jar,
#   - runs `java -cp <hardened>/app.jar demo.Main --self-test` and requires
#     `PASS 17/17 checks`.
#
# Usage (from fixtures/java-demo):
#   powershell -NoProfile -ExecutionPolicy Bypass -File build-hardened.ps1 [-OutputDir <dir>] [-ReportPath <path>]
# Default output: fixtures/java-demo/build/hardened (git-ignored via build/).
param(
    [string]$OutputDir = '',
    [string]$ReportPath = ''
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $OutputDir) {
    $OutputDir = Join-Path $root 'build\hardened'
}

$javac = Get-Command javac -ErrorAction SilentlyContinue
$jar = Get-Command jar -ErrorAction SilentlyContinue
$java = Get-Command java -ErrorAction SilentlyContinue
if (-not $javac -or -not $jar -or -not $java) {
    throw 'JDK tools (javac, jar, java) were not found on PATH'
}

$rootFull = [System.IO.Path]::GetFullPath($root).TrimEnd('\', '/')
$outFull = [System.IO.Path]::GetFullPath($OutputDir).TrimEnd('\', '/')
$baselineJar = Join-Path $rootFull 'release\app.jar'
if (-not (Test-Path $baselineJar)) {
    throw 'fixtures/java-demo/release/app.jar not found; the committed baseline JAR is required'
}

$forbidden = @(
    $rootFull,
    (Join-Path $rootFull 'release'),
    (Join-Path $rootFull 'src'),
    (Join-Path $rootFull 'build'),
    (Split-Path -Parent $rootFull),
    (Split-Path -Parent (Split-Path -Parent $rootFull))
)
if ($forbidden -contains $outFull -or $outFull -match '^[A-Za-z]:$') {
    throw "refusing to use a protected directory as -OutputDir: $outFull"
}
$tempBase = [System.IO.Path]::GetTempPath().TrimEnd('\', '/')
$buildBase = (Join-Path $rootFull 'build') + '\'
$allowedOut = $outFull.StartsWith($buildBase, [System.StringComparison]::OrdinalIgnoreCase) -or
    $outFull.StartsWith(($tempBase + '\'), [System.StringComparison]::OrdinalIgnoreCase)
if (-not $allowedOut) {
    throw "-OutputDir must be inside fixtures/java-demo/build or the OS temp directory: $outFull"
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) ('nrea-java-hardened-build-' + [guid]::NewGuid().ToString('N'))
$classes = Join-Path $work 'classes'
$stage = Join-Path $work 'stage'
New-Item -ItemType Directory -Force -Path $classes, $stage | Out-Null

try {
    # 1. Compile the same sources with no debug information.
    $sourceFiles = @(Get-ChildItem (Join-Path $rootFull 'src\demo') -Filter '*.java' | Sort-Object Name)
    if ($sourceFiles.Count -eq 0) { throw 'no Java sources found under src/demo' }
    $sourcePaths = @($sourceFiles | ForEach-Object { $_.FullName })
    & javac -g:none -encoding UTF-8 -d $classes $sourcePaths
    if ($LASTEXITCODE -ne 0) { throw "javac -g:none failed with exit code $LASTEXITCODE" }

    # 2. Extract the baseline JAR, drop its classes/manifest, and carry over the
    #    intentional non-class entries (source/config/docs) byte-for-byte.
    Push-Location $stage
    try {
        & jar xf $baselineJar
        if ($LASTEXITCODE -ne 0) { throw "jar xf failed with exit code $LASTEXITCODE" }
    }
    finally {
        Pop-Location
    }
    $metaInf = Join-Path $stage 'META-INF'
    if (Test-Path $metaInf) { Remove-Item -Recurse -Force $metaInf }
    Get-ChildItem -Path $stage -Recurse -File -Filter '*.class' | ForEach-Object { Remove-Item -Force $_.FullName }

    # Copy the -g:none compiled classes into the staged tree.
    Copy-Item -Path (Join-Path $classes '*') -Destination $stage -Recurse -Force

    # Same manifest as fixtures/java-demo/build.ps1.
    $manifest = Join-Path $work 'MANIFEST.MF'
    @(
        'Manifest-Version: 1.0'
        'Main-Class: demo.Main'
        'Created-By: NREA Java Demo Fixture'
        ''
    ) | Set-Content -Path $manifest -Encoding ASCII

    $outJar = Join-Path $work 'app.jar'
    & jar cfm $outJar $manifest -C $stage .
    if ($LASTEXITCODE -ne 0) { throw "jar cfm failed with exit code $LASTEXITCODE" }

    # 3. Copy the baseline release layout and replace app.jar with the hardened JAR.
    if (Test-Path $outFull) { Remove-Item -Recurse -Force $outFull }
    New-Item -ItemType Directory -Force -Path $outFull | Out-Null
    Copy-Item -Path (Join-Path $rootFull 'release\*') -Destination $outFull -Recurse -Force
    Copy-Item -Path $outJar -Destination (Join-Path $outFull 'app.jar') -Force

    $hardenedJar = Join-Path $outFull 'app.jar'

    # 4. Verify the hardened JAR passes the same 17-check self-test.
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $lines = & java -cp $hardenedJar demo.Main --self-test 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    $selfTestOutput = (($lines | Out-String).TrimEnd())
    Write-Output $selfTestOutput
    if ($code -ne 0 -or $selfTestOutput -notmatch 'PASS 17/17 checks') {
        throw "hardened self-test failed (exit code $code): $selfTestOutput"
    }

    # Collect archive inventory for evidence.
    $jarTf = & jar tf $hardenedJar 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { throw "jar tf failed with exit code $LASTEXITCODE" }
    $entries = @($jarTf | Where-Object { $_ -ne '' })
    $classEntries = @($entries | Where-Object { $_ -like '*.class' })
    $exposureEntries = @($entries | Where-Object { $_ -notlike '*.class' -and $_ -notlike 'META-INF/*' -and -not $_.EndsWith('/') })
    $relSources = @($sourceFiles | ForEach-Object {
            $_.FullName.Substring($rootFull.Length + 1).Replace('\', '/')
        })
    $jarSha = (Get-FileHash -Path $hardenedJar -Algorithm SHA256).Hash.ToLower()

    if ($ReportPath) {
        $report = @{
            schema_version = '1.0'
            fixture = 'fixtures/java-demo'
            generated_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            javac_flags = @('-g:none', '-encoding', 'UTF-8')
            jar_flags = @('cfm')
            sources = $relSources
            output_label = (Split-Path -Leaf $outFull)
            preserved_archive_exposures = $exposureEntries
            jar_entries = $entries
            class_entries = $classEntries
            app_jar_bytes = (Get-Item $hardenedJar).Length
            app_jar_sha256 = $jarSha
            self_test = @{
                exit_code = $code
                output = $selfTestOutput
                passed = $true
            }
            valid = $true
        }
        $reportDir = Split-Path -Parent $ReportPath
        if ($reportDir -and -not (Test-Path $reportDir)) {
            New-Item -ItemType Directory -Force -Path $reportDir | Out-Null
        }
        Write-Utf8NoBom -Path $ReportPath -Text (($report | ConvertTo-Json -Depth 12) + "`n")
    }
}
finally {
    if (Test-Path $work) { Remove-Item -Recurse -Force $work }
}
