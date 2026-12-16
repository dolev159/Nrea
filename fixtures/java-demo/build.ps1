# Builds the synthetic NREA Java fixture into release/app.jar and runs its self-test.
# Usage (from this directory): powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $root
try {
    $javac = Get-Command javac -ErrorAction SilentlyContinue
    $jar = Get-Command jar -ErrorAction SilentlyContinue
    $java = Get-Command java -ErrorAction SilentlyContinue
    if (-not $javac -or -not $jar -or -not $java) {
        throw 'JDK tools (javac, jar, java) were not found on PATH'
    }

    $build = Join-Path $root 'build'
    $classes = Join-Path $build 'classes'
    if (Test-Path $build) { Remove-Item -Recurse -Force $build }
    New-Item -ItemType Directory -Force -Path $classes | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $root 'release') | Out-Null

    # Keep the shipped source copy in sync with the fixture source.
    New-Item -ItemType Directory -Force -Path (Join-Path $root 'release\src\demo') | Out-Null
    Copy-Item (Join-Path $root 'src\demo\PricingEngine.java') (Join-Path $root 'release\src\demo\PricingEngine.java') -Force

    # Compile with -g so class files intentionally contain SourceFile,
    # LineNumberTable, and LocalVariableTable debug attributes.
    $sources = Get-ChildItem (Join-Path $root 'src\demo') -Filter '*.java' | ForEach-Object { $_.FullName }
    & javac -g -encoding UTF-8 -d $classes $sources
    if ($LASTEXITCODE -ne 0) { throw "javac failed with exit code $LASTEXITCODE" }

    # Intentional release exposures packaged inside the JAR (synthetic):
    # shipped source, dev config, and internal design notes.
    $leakSource = Join-Path $classes 'source\demo'
    New-Item -ItemType Directory -Force -Path $leakSource | Out-Null
    Copy-Item (Join-Path $root 'release\src\demo\PricingEngine.java') (Join-Path $leakSource 'PricingEngine.java') -Force

    $leakConfig = Join-Path $classes 'config'
    New-Item -ItemType Directory -Force -Path $leakConfig | Out-Null
    Copy-Item (Join-Path $root 'release\config\dev.properties') (Join-Path $leakConfig 'application-dev.properties') -Force

    $leakDocs = Join-Path $classes 'docs'
    New-Item -ItemType Directory -Force -Path $leakDocs | Out-Null
    Copy-Item (Join-Path $root 'release\docs\design-notes.md') (Join-Path $leakDocs 'design-notes.md') -Force

    $manifest = Join-Path $build 'MANIFEST.MF'
    @(
        'Manifest-Version: 1.0'
        'Main-Class: demo.Main'
        'Created-By: NREA Java Demo Fixture'
        ''
    ) | Set-Content -Path $manifest -Encoding ASCII

    $outJar = Join-Path $root 'release\app.jar'
    if (Test-Path $outJar) { Remove-Item -Force $outJar }
    & jar cfm $outJar $manifest -C $classes .
    if ($LASTEXITCODE -ne 0) { throw "jar failed with exit code $LASTEXITCODE" }

    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'self-test.ps1')
    if ($LASTEXITCODE -ne 0) { throw "self-test failed with exit code $LASTEXITCODE" }
}
finally {
    Pop-Location
}
