# Stages a baseline or NREA-protected first-party fixture under a neutral temp directory
# name and runs one human benchmark session with scripts/human-benchmark.py.
#
# Usage (from repository root):
#   powershell -ExecutionPolicy Bypass -File benchmarks\human\run-session.ps1 `
#       -Fixture dotnet-demo -Variant baseline -Participant P01 `
#       -Out benchmarks\raw\human\P01-dotnet-session-01.json
#
#   powershell -ExecutionPolicy Bypass -File benchmarks\human\run-session.ps1 `
#       -Fixture dotnet-demo -Variant protected -Participant P02 `
#       -Out benchmarks\raw\human\P02-dotnet-session-01.json
#
# The participant sees only the neutral staged artifact directory and the task prompts.
# The variant is stored in result metadata as --hidden-variant; it is never printed in prompts.
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("generic-release", "javascript-demo", "dotnet-demo")]
    [string]$Fixture,

    [Parameter(Mandatory = $true)]
    [ValidateSet("baseline", "protected")]
    [string]$Variant,

    [Parameter(Mandatory = $true)]
    [string]$Participant,

    [Parameter(Mandatory = $true)]
    [string]$Out,

    [double]$PerTaskSeconds = 900,

    [string]$NreaPath = "target\release\nrea.exe"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $root

switch ($Fixture) {
    "generic-release" {
        $baseline = Join-Path $root "fixtures\generic-release"
        $tasks = "benchmarks\tasks\generic-release.json"
    }
    "javascript-demo" {
        $baseline = Join-Path $root "fixtures\javascript-demo"
        $tasks = "benchmarks\tasks\javascript-demo.json"
    }
    "dotnet-demo" {
        $baseline = Join-Path $root "fixtures\dotnet-demo\artifacts\release"
        $tasks = "benchmarks\tasks\dotnet-demo.json"
    }
}

if (-not (Test-Path $baseline)) {
    throw "Baseline release not found: $baseline. Build the fixture first (see benchmarks/human/README.md)."
}

$work = Join-Path $env:TEMP ("nrea-human-stage-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $work | Out-Null
$stage = Join-Path $work "artifact"

try {
    if ($Variant -eq "baseline") {
        Copy-Item -Recurse $baseline $stage
    } else {
        if (-not (Test-Path $NreaPath)) {
            throw "nrea binary not found: $NreaPath. Run: cargo build --release -p nrea-cli"
        }
        & $NreaPath protect $baseline --output $stage | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "nrea protect failed" }
    }

    $outDir = Split-Path -Parent $Out
    if ($outDir -and -not (Test-Path $outDir)) {
        New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    }

    python scripts\human-benchmark.py `
        --release $stage `
        --tasks $tasks `
        --participant $Participant `
        --out $Out `
        --per-task-seconds $PerTaskSeconds `
        --hidden-variant $Variant
    if ($LASTEXITCODE -ne 0) { throw "human benchmark session failed" }
} finally {
    if (Test-Path $work) { Remove-Item -Recurse -Force $work }
}
