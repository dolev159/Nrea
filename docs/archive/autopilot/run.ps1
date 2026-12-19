<#
NREA autopilot: runs OpenCode (through Fireworks Nexus) in an endless loop for one lane.
Each iteration is a fresh OpenCode session that reads autopilot/MISSION.md and continues the work.

  powershell -ExecutionPolicy Bypass -File autopilot\run.ps1 -Lane core
  powershell -ExecutionPolicy Bypass -File autopilot\start.ps1          # all lanes, one window each

Stop all lanes after their current iteration: create the file autopilot\STOP (or run autopilot\stop.ps1).
#>
param(
    [ValidateSet('core', 'ai-shield', 'platforms', 'product')]
    [string]$Lane = 'core',
    [double]$Hours = 0,                          # 0 = run until STOP or the deadline
    [string]$Model = 'nexus-fireworks/auto',
    [int]$MinFreeRamGB = 6,
    [int]$MinFreeDiskGB = 160,
    [switch]$DryRun                              # one tiny iteration to check the setup
)
$ErrorActionPreference = 'Continue'
$Repo = Split-Path -Parent $PSScriptRoot
$Deadline = [datetime]::Parse('2026-12-21T07:30:00Z').ToUniversalTime()
$Started = (Get-Date).ToUniversalTime()
$StopFile = Join-Path $Repo 'autopilot\STOP'
$LogDir = Join-Path $Repo 'autopilot\logs'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

# Newest OpenCode CLI: the desktop app's bundled CLI (2.x) first, else `opencode` on PATH.
$Cli = Get-ChildItem "$env:APPDATA\ai.opencode.desktop\cli\*\opencode-cli.exe" -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
if (-not $Cli) { $Cli = (Get-Command opencode -ErrorAction Stop).Source }

# Lane working directory: core works in the repo itself, other lanes in their own git worktree.
if ($Lane -eq 'core') {
    $Work = $Repo
} else {
    $Work = Join-Path (Split-Path -Parent $Repo) "Nrea-lanes\$Lane"
    if (-not (Test-Path $Work)) {
        git -C $Repo fetch origin | Out-Null
        git -C $Repo worktree add -B "lane/$Lane" $Work origin/main
        if ($LASTEXITCODE -ne 0) { throw "could not create worktree $Work" }
    }
}

function Log($msg) {
    $line = "[{0:u}] [{1}] {2}" -f (Get-Date).ToUniversalTime(), $Lane, $msg
    Write-Host $line
    Add-Content -Path (Join-Path $LogDir "$Lane-runner.log") -Value $line
}
function FreeRamGB { [math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB, 1) }
function FreeDiskGB { [math]::Round((Get-PSDrive -Name ($Work.Substring(0, 1))).Free / 1GB, 0) }

Log "start: cli=$Cli work=$Work model=$Model"
$iter = 0; $quickFails = 0
while ($true) {
    $now = (Get-Date).ToUniversalTime()
    if (Test-Path $StopFile) { Log 'STOP file found, exiting'; break }
    if ($now -ge $Deadline) { Log 'deadline reached, exiting'; break }
    if ($Hours -gt 0 -and ($now - $Started).TotalHours -ge $Hours) { Log "time budget $Hours h used, exiting"; break }
    if ((FreeDiskGB) -lt $MinFreeDiskGB) { Log "free disk below $MinFreeDiskGB GB, exiting"; break }
    if ((FreeRamGB) -lt $MinFreeRamGB) { Log "free RAM $(FreeRamGB) GB < $MinFreeRamGB GB, waiting 2 min"; Start-Sleep 120; continue }

    $iter++
    $title = "autopilot $Lane #$iter"
    if ($DryRun) {
        $msg = "Autopilot dry run for lane '$Lane'. Read autopilot/MISSION.md, then reply in one line: your lane name, the first item you would work on, and 'DRY RUN OK'. Do not change any file."
    } else {
        $msg = @"
You are the NREA autopilot, lane '$Lane', iteration $iter, started $($now.ToString('u')).
Working directory: $Work (branch: $(git -C $Work branch --show-current)).
Read autopilot/MISSION.md completely and follow section 2 (iteration loop) for your lane section in 3.
Read your journal autopilot/journal/$Lane.md (create it if missing) and continue from its last handoff.
Work non-stop on your lane's highest-impact items with parallel subagents. Never ask questions.
Only stop when your context is nearly full, after writing the handoff, committing and pushing.
"@
    }
    $log = Join-Path $LogDir ("{0}-{1:yyyyMMdd-HHmmss}.log" -f $Lane, $now)
    Log "iteration $iter -> $log"
    $t0 = Get-Date
    Push-Location $Work
    try {
        & $Cli run --auto -m $Model --title $title $msg *>&1 | Tee-Object -FilePath $log
        $code = $LASTEXITCODE
    } finally { Pop-Location }
    $secs = [int]((Get-Date) - $t0).TotalSeconds
    Log "iteration $iter ended: exit=$code after ${secs}s"
    if ($DryRun) { break }

    # A run that ends within 2 minutes usually means the pass is paused or the service is down: back off.
    if ($secs -lt 120) {
        $quickFails++
        $wait = [math]::Min(60, 5 * [math]::Pow(2, $quickFails - 1))
        Log "quick end #$quickFails, waiting $wait min"
        Start-Sleep -Seconds ([int]($wait * 60))
    } else {
        $quickFails = 0
        Start-Sleep -Seconds 10
    }
}
Log 'runner stopped'
