<#
.SYNOPSIS
  Safe self-modification gate, snapshot backup, deploy, health-check, and automatic rollback
  for Stalwart Corset. Never kills stalwart-window.exe and never overwrites state/corset/state.json.
#>
[CmdletBinding()]
param(
  [ValidateSet("verify", "deploy", "rollback")]
  [string]$Mode = "verify",
  [string]$RepoRoot = "",
  [string]$LiveDir = "",
  [string]$HealthUrl = "http://127.0.0.1:4173/api/status"
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
  $RepoRoot = (Resolve-Path (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) "..")).Path
}
if ([string]::IsNullOrWhiteSpace($LiveDir)) {
  $LiveDir = Join-Path $env:LOCALAPPDATA "Programs\FalconTechnix\Stalwart"
}

$CargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if (Test-Path $CargoBin) {
  $env:PATH = "$CargoBin;" + $env:PATH
}
$env:CARGO_TARGET_DIR = Join-Path $env:LOCALAPPDATA "stalwart-rust-target"

$ValidatorPath = Join-Path $RepoRoot "tools\validate_ui.py"
$RustDir = Join-Path $RepoRoot "stalwart-rust"
$BackupsRoot = Join-Path $LiveDir "backups"
$LatestMarker = Join-Path $BackupsRoot "LATEST.txt"

function Invoke-HealthCheck {
  param([int]$TimeoutSec = 35)
  $deadline = (Get-Date).AddSeconds($TimeoutSec)
  while ((Get-Date) -lt $deadline) {
    try {
      $resp = Invoke-RestMethod -Uri $HealthUrl -Method GET -TimeoutSec 8
      if ($resp -and ($resp.ok -eq $true -or $null -ne $resp.status -or $null -ne $resp.version)) {
        return $true
      }
    } catch {}
    Start-Sleep -Milliseconds 500
  }
  return $false
}

function Stop-CorsetServerOnly {
  Get-Process -Name "stalwart-rust-server","stalwart-corset" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  $waitEnd = (Get-Date).AddSeconds(6)
  while ((Get-Date) -lt $waitEnd) {
    $alive = Get-Process -Name "stalwart-rust-server","stalwart-corset" -ErrorAction SilentlyContinue
    if (-not $alive) { break }
    Start-Sleep -Milliseconds 200
  }
}

function Start-CorsetServerDetached {
  $exe = Join-Path $LiveDir "stalwart-rust-server.exe"
  if (-not (Test-Path $exe)) {
    throw "Live server binary missing: $exe"
  }
  $task = Get-ScheduledTask -TaskName "FalconTechnixStalwartCorset" -ErrorAction SilentlyContinue
  if ($task) {
    Start-ScheduledTask -TaskName "FalconTechnixStalwartCorset" -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 15; $i++) {
      Start-Sleep -Milliseconds 200
      if (Get-Process -Name "stalwart-rust-server" -ErrorAction SilentlyContinue) { break }
    }
  }
  $running = Get-Process -Name "stalwart-rust-server" -ErrorAction SilentlyContinue
  if (-not $running) {
    $uiDirArg = Join-Path $LiveDir "corset-ui"
    Start-Process -FilePath $exe -ArgumentList "--corset --headless --port 4173 --ui-dir `"$uiDirArg`" --workspace `"$RepoRoot`"" -WorkingDirectory $LiveDir -WindowStyle Hidden
  }
}

function Restore-FromBackupDir {
  param([string]$BackupDir)
  if (-not (Test-Path $BackupDir)) {
    throw "Backup directory not found: $BackupDir"
  }
  Stop-CorsetServerOnly
  $bakExe = Join-Path $BackupDir "stalwart-rust-server.exe"
  if (Test-Path $bakExe) {
    Copy-Item $bakExe (Join-Path $LiveDir "stalwart-rust-server.exe") -Force
  }
  $bakUi = Join-Path $BackupDir "corset-ui"
  if (Test-Path $bakUi) {
    $dstUi = Join-Path $LiveDir "corset-ui"
    New-Item -ItemType Directory -Force -Path $dstUi | Out-Null
    Copy-Item (Join-Path $bakUi "*") $dstUi -Recurse -Force
  }
  Start-CorsetServerDetached
  $recovered = Invoke-HealthCheck -TimeoutSec 35
  if ($recovered) {
    try { Invoke-RestMethod -Uri "http://127.0.0.1:4173/api/corset/ui/reload" -Method POST -TimeoutSec 3 | Out-Null } catch {}
  }
  return $recovered
}

if ($Mode -eq "rollback") {
  if (-not (Test-Path $LatestMarker)) {
    throw "No LATEST.txt backup marker found at $LatestMarker"
  }
  $targetBak = (Get-Content $LatestMarker -Raw).Trim()
  $ok = Restore-FromBackupDir -BackupDir $targetBak
  $receipt = [PSCustomObject]@{
    ok = $ok
    mode = "rollback"
    restored_from = $targetBak
    health_ok = $ok
  }
  $receipt | ConvertTo-Json -Compress
  if (-not $ok) { exit 1 }
  exit 0
}

function Invoke-NativeChecked {
  param(
    [string]$Label,
    [scriptblock]$Command
  )
  $prev = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    $out = & $Command 2>&1
    $code = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $prev
  }
  if ($code -ne 0) {
    $msg = "$Label failed (exit $code):`n" + ($out | Out-String)
    throw $msg
  }
  return $out
}

# Gate 1: UI validation (syntax, brace/template balance, duplicate top-level declarations, CSS balance)
if (-not (Test-Path $ValidatorPath)) {
  throw "UI validator not found at $ValidatorPath"
}
Invoke-NativeChecked -Label "UI validation" -Command { python $ValidatorPath (Join-Path $RepoRoot "corset-ui") } | Out-Null

# Gate 2: Rust unit & integration test suite
Push-Location $RustDir
try {
  Invoke-NativeChecked -Label "cargo test --workspace" -Command { cargo test --workspace } | Out-Null
} finally {
  Pop-Location
}

if ($Mode -eq "verify") {
  $receipt = [PSCustomObject]@{
    ok = $true
    mode = "verify"
    ui_valid = $true
    cargo_tests = "passed"
    repo_root = $RepoRoot
  }
  $receipt | ConvertTo-Json -Compress
  exit 0
}

# Gate 3: Release build
Push-Location $RustDir
try {
  Invoke-NativeChecked -Label "cargo build --release" -Command { cargo build --release -p stalwart-server } | Out-Null
} finally {
  Pop-Location
}

$BuiltExe = @(
  (Join-Path $env:CARGO_TARGET_DIR "release\stalwart-server.exe"),
  (Join-Path $RustDir "target\release\stalwart-server.exe")
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $BuiltExe) {
  throw "Built stalwart-server.exe not found after release build."
}

# Gate 4: Snapshot backup of live server + UI before touching anything (never touch state.json or window host)
New-Item -ItemType Directory -Force -Path $BackupsRoot | Out-Null
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$BackupDir = Join-Path $BackupsRoot $stamp
New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null

$LiveExe = Join-Path $LiveDir "stalwart-rust-server.exe"
if (Test-Path $LiveExe) {
  Copy-Item $LiveExe (Join-Path $BackupDir "stalwart-rust-server.exe") -Force
}
$LiveUi = Join-Path $LiveDir "corset-ui"
if (Test-Path $LiveUi) {
  $BakUi = Join-Path $BackupDir "corset-ui"
  New-Item -ItemType Directory -Force -Path $BakUi | Out-Null
  Copy-Item (Join-Path $LiveUi "*") $BakUi -Recurse -Force
}
[System.IO.File]::WriteAllText($LatestMarker, $BackupDir, (New-Object System.Text.UTF8Encoding($false)))

# Keep last 8 snapshots to avoid disk bloat
Get-ChildItem $BackupsRoot -Directory | Sort-Object Name -Descending | Select-Object -Skip 8 | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

# Gate 5: Notify live UI so active turns checkpoint before swap, then swap server binary & UI assets
try {
  Invoke-RestMethod -Uri "http://127.0.0.1:4173/api/corset/maintenance/pre-update" -Method POST -TimeoutSec 2 | Out-Null
  Start-Sleep -Milliseconds 250
} catch {}
Stop-CorsetServerOnly
Copy-Item $BuiltExe $LiveExe -Force

New-Item -ItemType Directory -Force -Path $LiveUi | Out-Null
Copy-Item (Join-Path $RepoRoot "corset-ui\*") $LiveUi -Recurse -Force

$LiveTools = Join-Path $LiveDir "tools"
if (Test-Path (Join-Path $RepoRoot "tools")) {
  New-Item -ItemType Directory -Force -Path $LiveTools | Out-Null
  Copy-Item (Join-Path $RepoRoot "tools\*") $LiveTools -Recurse -Force
}
$SelfSkillSrc = Join-Path $RepoRoot "skills\corset-self-evolution"
if (Test-Path $SelfSkillSrc) {
  $SelfSkillDst = Join-Path $LiveDir "skills\corset-self-evolution"
  New-Item -ItemType Directory -Force -Path $SelfSkillDst | Out-Null
  Copy-Item (Join-Path $SelfSkillSrc "*") $SelfSkillDst -Recurse -Force
}

Start-CorsetServerDetached
$healthy = Invoke-HealthCheck -TimeoutSec 35

if (-not $healthy) {
  $rolledBackOk = Restore-FromBackupDir -BackupDir $BackupDir
  $failReceipt = [PSCustomObject]@{
    ok = $false
    mode = "deploy"
    error = "Health check failed on $HealthUrl after deploy"
    rolled_back = $true
    rollback_healthy = $rolledBackOk
    backup_dir = $BackupDir
  }
  $failReceipt | ConvertTo-Json -Compress
  exit 1
}

# Gate 6: Live WebView2 UI hot-reload without touching stalwart-window.exe
$reloadOk = $false
try {
  $reloadResp = Invoke-RestMethod -Uri "http://127.0.0.1:4173/api/corset/ui/reload" -Method POST -TimeoutSec 4
  $reloadOk = [bool]($reloadResp.ok)
} catch {}

$winCount = @(Get-Process -Name "stalwart-window" -ErrorAction SilentlyContinue).Count

$okReceipt = [PSCustomObject]@{
  ok = $true
  mode = "deploy"
  ui_valid = $true
  cargo_tests = "passed"
  release_built = $true
  backup_dir = $BackupDir
  health_ok = $true
  ui_reloaded = $reloadOk
  stalwart_window_count = $winCount
}
$okReceipt | ConvertTo-Json -Compress
