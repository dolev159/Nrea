# Compiles and runs the Java verifier self-test against the real release nrea binary.
# Usage: powershell -ExecutionPolicy Bypass -File integrations/java/test-verifier.ps1
$ErrorActionPreference = "Stop"

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = (Resolve-Path (Join-Path $here "..\..")).Path
$exeName = if ($IsWindows -or $env:OS -eq "Windows_NT") { "nrea.exe" } else { "nrea" }
$nrea = if ($env:NREA_BIN) { $env:NREA_BIN } else { Join-Path $repoRoot "target\release\$exeName" }
if (-not (Test-Path $nrea)) {
    Write-Host "SKIP: nrea CLI not found at $nrea (build with: cargo build --release -p nrea-cli)"
    exit 0
}

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("nrea-java-verify-build-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    $classes = Join-Path $tmp "classes"
    New-Item -ItemType Directory -Path $classes | Out-Null
    $verifier = Join-Path $here "NreaManifestVerifier.java"
    $selfTest = Join-Path $here "NreaVerifierSelfTest.java"

    & javac -Xlint:all -d $classes $verifier $selfTest
    if ($LASTEXITCODE -ne 0) {
        Write-Error "javac failed with exit code $LASTEXITCODE"
        exit $LASTEXITCODE
    }

    $sourceProp = "-Dnrea.verifier.source=" + (Resolve-Path $verifier).Path
    & java $sourceProp -cp $classes NreaVerifierSelfTest $nrea
    exit $LASTEXITCODE
}
finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
