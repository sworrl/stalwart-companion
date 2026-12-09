<#
.SYNOPSIS
  Packages a self-contained Windows x64 release zip for Stalwart Corset
  (Native Rust Engine + WebView2 Host + Combined Emblem + Animated Installer + Tor Support).
#>
[CmdletBinding()]
param(
  [string]$Version = "2.5.5"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) "..")
$LiveDir = Join-Path $env:LOCALAPPDATA "Programs\FalconTechnix\Stalwart"

$RustExe = @(
  (Join-Path $env:LOCALAPPDATA "stalwart-rust-target\release\stalwart-server.exe"),
  (Join-Path $RepoRoot "stalwart-rust\target\release\stalwart-server.exe"),
  (Join-Path $LiveDir "stalwart-rust-server.exe")
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $RustExe) {
  throw "stalwart-server.exe release binary not found. Run cargo build --release first."
}

$UpdaterExe = @(
  (Join-Path $env:LOCALAPPDATA "stalwart-rust-target\release\stalwart-updater.exe"),
  (Join-Path $RepoRoot "stalwart-rust\target\release\stalwart-updater.exe"),
  (Join-Path $LiveDir "Stalwart-Corset-Updater.exe")
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $UpdaterExe) {
  throw "stalwart-updater.exe release binary not found. Run cargo build --release -p stalwart-server -p stalwart-updater first."
}

$PkgName = "Stalwart-Corset-v$Version-win64"
$DistRoot = Join-Path $RepoRoot "dist"
$StageDir = Join-Path $DistRoot $PkgName
$ZipPath = Join-Path $DistRoot "$PkgName.zip"

if (Test-Path $StageDir) { Remove-Item $StageDir -Recurse -Force }
if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

Copy-Item $RustExe (Join-Path $StageDir "stalwart-rust-server.exe") -Force
Copy-Item $UpdaterExe (Join-Path $StageDir "Stalwart-Corset-Updater.exe") -Force
$StandaloneUpdaterOut = Join-Path $DistRoot "Stalwart-Corset-Updater.exe"
Copy-Item $UpdaterExe $StandaloneUpdaterOut -Force
Copy-Item (Join-Path $RepoRoot "installer\install-stalwart-corset.ps1") (Join-Path $StageDir "install-stalwart-corset.ps1") -Force
Copy-Item (Join-Path $RepoRoot "installer\installer-ui.html") (Join-Path $StageDir "installer-ui.html") -Force
if (Test-Path (Join-Path $RepoRoot "LICENSE")) {
  Copy-Item (Join-Path $RepoRoot "LICENSE") (Join-Path $StageDir "LICENSE") -Force
}

# Stage only runtime assets. Never ship config/backups, memory, virtualenvs,
# development screenshots, or Python caches in the release archive.
$UiSrc = Join-Path $RepoRoot "corset-ui"
$UiDst = Join-Path $StageDir "corset-ui"
if (Test-Path $UiSrc) {
  New-Item -ItemType Directory -Force -Path $UiDst | Out-Null
  Get-ChildItem $UiSrc -Force | Where-Object { $_.Name -notin @('.venv', '__pycache__', '.pytest_cache') } | ForEach-Object {
    Copy-Item $_.FullName (Join-Path $UiDst $_.Name) -Recurse -Force
  }
  if (Test-Path (Join-Path $UiDst ".venv")) {
    Remove-Item (Join-Path $UiDst ".venv") -Recurse -Force
  }
  Get-ChildItem $UiDst -Filter "preview-*.png" -File | Remove-Item -Force
}

$ConfigSrc = Join-Path $RepoRoot "config"
$ConfigDst = Join-Path $StageDir "config"
if (Test-Path $ConfigSrc) {
  New-Item -ItemType Directory -Force -Path $ConfigDst | Out-Null
  foreach ($safeConfig in @("local_models.json")) {
    $p = Join-Path $ConfigSrc $safeConfig
    if (Test-Path $p) { Copy-Item $p (Join-Path $ConfigDst $safeConfig) -Force }
  }
}

$ToolsSrc = Join-Path $RepoRoot "tools"
$ToolsDst = Join-Path $StageDir "tools"
if (Test-Path $ToolsSrc) {
  New-Item -ItemType Directory -Force -Path $ToolsDst | Out-Null
  Get-ChildItem $ToolsSrc -Force | Where-Object { $_.Name -notin @('__pycache__') } | ForEach-Object {
    Copy-Item $_.FullName (Join-Path $ToolsDst $_.Name) -Recurse -Force
  }
}

Get-ChildItem $StageDir -Recurse -Directory -Force -ErrorAction SilentlyContinue |
  Where-Object { $_.Name -in @('__pycache__', '.venv') } |
  Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
Get-ChildItem $StageDir -Recurse -File -Filter "preview-*.png" -ErrorAction SilentlyContinue |
  Remove-Item -Force -ErrorAction SilentlyContinue

function Assert-ReleaseClean {
  param([string]$Root)
  $forbidden = Get-ChildItem $Root -Recurse -Force -ErrorAction SilentlyContinue | Where-Object {
    $_.Name -match '^(stalwart_memory\.json|\.env|.*\.pem|.*\.key|id_rsa|id_ed25519)$' -or
    $_.FullName -match '\\(backups|\.venv|__pycache__|state)\\' -or
    $_.Name -match '^preview-.*\.png$'
  }
  if ($forbidden) {
    throw "Release secret/content gate failed. Forbidden files:`n" + (($forbidden | ForEach-Object FullName) -join "`n")
  }

  $patterns = @(
    'AKIA[0-9A-Z]{16}',
    'ghp_[A-Za-z0-9]{30,}',
    'gho_[A-Za-z0-9]{30,}',
    'sk-[A-Za-z0-9]{24,}',
    'xox[baprs]-[A-Za-z0-9-]{20,}',
    '-----BEGIN (RSA |OPENSSH |EC |PGP )?PRIVATE KEY-----',
    '(?i)(api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|password)\s*[:=]\s*["''][^"'']{8,}["'']',
    '(?i)C:\\Users\\(?!YourName\b|Public\b)[A-Za-z0-9._-]+',
    '(?i)192\.168\.13\.30'
  )
  $textExt = @('.json', '.js', '.ts', '.ps1', '.py', '.md', '.txt', '.toml', '.yaml', '.yml', '.html', '.css', '.rs', '.bat', '.cmd')
  $hits = @()
  foreach ($file in Get-ChildItem $Root -Recurse -File -ErrorAction SilentlyContinue) {
    if ($file.Length -gt 2MB -or $textExt -notcontains $file.Extension.ToLowerInvariant()) { continue }
    foreach ($pattern in $patterns) {
      $m = Select-String -Path $file.FullName -Pattern $pattern -AllMatches -ErrorAction SilentlyContinue
      if ($m) { $hits += "$($file.FullName): $($m[0].Line.Trim())" }
    }
  }
  if ($hits) {
    throw "Release secret scan failed:`n" + (($hits | Select-Object -First 20) -join "`n")
  }
}

Assert-ReleaseClean -Root $StageDir

$SkillsSrc = Join-Path $RepoRoot "skills"
$SkillsDst = Join-Path $StageDir "skills"
if (Test-Path $SkillsSrc) {
  New-Item -ItemType Directory -Force -Path $SkillsDst | Out-Null
  Get-ChildItem $SkillsSrc -Force | ForEach-Object {
    # Exclude user-imported personal Claude/Antigravity skills from the public installer zip
    if ($_.PSIsContainer -and (Test-Path (Join-Path $_.FullName ".stalwart-skill.json"))) { return }
    Copy-Item $_.FullName (Join-Path $SkillsDst $_.Name) -Recurse -Force
  }
}

foreach ($f in @("stalwart-window.exe", "corset-v2.ico", "stalwart-v2.ico", "stalwart-corset.ico", "corset.ico", "stalwart.ico", "WebView2Loader.dll", "Microsoft.Web.WebView2.Core.dll", "Microsoft.Web.WebView2.WinForms.dll")) {
  $cand = @(
    (Join-Path $RepoRoot "corset-ui\assets\$f"),
    (Join-Path $RepoRoot "bin\$f"),
    (Join-Path $LiveDir $f)
  ) | Where-Object { Test-Path $_ } | Select-Object -First 1
  if ($cand) {
    Copy-Item $cand (Join-Path $StageDir $f) -Force
  }
}

$ReadmeTxt = @"
Stalwart Corset v$Version (GNU AGPL-3.0 - Native Rust Engine + WebView2 Host)

Quick Install for Windows Users:
1. Extract this archive to any folder.
2. Double-click Setup-Stalwart-Corset.bat (or run:
   powershell -ExecutionPolicy Bypass -File .\install-stalwart-corset.ps1)

What the installer configures automatically:
- Native Rust server (stalwart-rust-server.exe) with Go toolchain support
- Official Tor Expert Bundle (socks5h remote DNS) + VPN tunnel detection
- Ollama 16K context + GPU/CPU-matched local AI models
- Local BM25 + 3-gram CVE database (CISA KEV + NVD + CIRCL)
- Optional local-only Operator Profile (zero cloud logins required)
"@
Set-Content -Path (Join-Path $StageDir "README-INSTALL.txt") -Value $ReadmeTxt -Encoding UTF8

$BatLauncher = @"
@echo off
powershell -WindowStyle Hidden -ExecutionPolicy Bypass -File "%~dp0install-stalwart-corset.ps1"
"@
Set-Content -Path (Join-Path $StageDir "Setup-Stalwart-Corset.bat") -Value $BatLauncher -Encoding ASCII

Compress-Archive -Path "$StageDir\*" -DestinationPath $ZipPath -Force

$badEntries = tar -tf $ZipPath 2>$null | Where-Object {
  $_ -match '(^|/)(backups|\.venv|__pycache__|state)/' -or
  $_ -match '(^|/)(stalwart_memory\.json|\.env|.*\.pem|.*\.key|preview-.*\.png)$'
}
if ($badEntries) {
  throw "Release archive contains forbidden entries:`n" + (($badEntries | Select-Object -First 20) -join "`n")
}

$hash = (Get-FileHash $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$updHash = (Get-FileHash $StandaloneUpdaterOut -Algorithm SHA256).Hash.ToLowerInvariant()
$sumsBody = @(
  "$hash  $PkgName.zip",
  "$updHash  Stalwart-Corset-Updater.exe"
) -join "`n"
Set-Content -Path (Join-Path $DistRoot "SHA256SUMS.txt") -Value $sumsBody -Encoding ASCII

$item = Get-Item $ZipPath
$updItem = Get-Item $StandaloneUpdaterOut
$repoSlug = "sworrl/stalwart-companion"
$sumsHash = (Get-FileHash (Join-Path $DistRoot "SHA256SUMS.txt") -Algorithm SHA256).Hash.ToLowerInvariant()
$sumsItem = Get-Item (Join-Path $DistRoot "SHA256SUMS.txt")
$manifestObj = [ordered]@{
  version = $Version
  tag = "v$Version"
  channel = "stable"
  published_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  notes = "Stalwart Corset v$Version Windows x64 release + unified Installer & Updater (GNU AGPL-3.0)."
  assets = @(
    [ordered]@{
      name = "$PkgName.zip"
      size = [uint64]$item.Length
      url = "https://github.com/$repoSlug/releases/download/v$Version/$PkgName.zip"
      sha256 = $hash
    },
    [ordered]@{
      name = "Stalwart-Corset-Updater.exe"
      size = [uint64]$updItem.Length
      url = "https://github.com/$repoSlug/releases/download/v$Version/Stalwart-Corset-Updater.exe"
      sha256 = $updHash
    },
    [ordered]@{
      name = "SHA256SUMS.txt"
      size = [uint64]$sumsItem.Length
      url = "https://github.com/$repoSlug/releases/download/v$Version/SHA256SUMS.txt"
      sha256 = $sumsHash
    }
  )
}
$manifestJson = $manifestObj | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText((Join-Path $DistRoot "releases.json"), $manifestJson, (New-Object System.Text.UTF8Encoding($false)))

Write-Host "Built release archive: $($item.FullName) ($([math]::Round($item.Length / 1MB, 2)) MB) SHA256=$hash"
