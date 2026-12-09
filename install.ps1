<#
.SYNOPSIS
  One-line Windows 10/11 installer for Stalwart Corset (AGPL-3.0).
  Usage: irm https://raw.githubusercontent.com/sworrl/stalwart-companion/main/install.ps1 | iex
#>
[CmdletBinding()]
param(
  [string]$Version = "latest",
  [switch]$NoGui,
  [switch]$SkipTorInstall,
  [switch]$SkipModelPull
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$RepoSlug = "sworrl/stalwart-companion"
$FallbackZipUrl = "https://github.com/$RepoSlug/releases/download/v2.5.2/Stalwart-Corset-v2.5.2-win64.zip"

Write-Host ""
Write-Host "Stalwart Corset Installer (GNU AGPL-3.0)" -ForegroundColor Cyan
Write-Host "Resolving release package from GitHub..." -ForegroundColor Gray

$ZipUrl = ""
if ($Version -eq "latest") {
  try {
    $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$RepoSlug/releases/latest" -Headers @{ "User-Agent" = "StalwartCorsetInstaller/2.5" } -TimeoutSec 20
    if ($rel -and $rel.assets) {
      $asset = $rel.assets | Where-Object { $_.name -match '^Stalwart-Corset-.*-win64\.zip$' } | Select-Object -First 1
      if ($asset -and $asset.browser_download_url) {
        $ZipUrl = $asset.browser_download_url
      }
    }
  } catch {
    $ZipUrl = ""
  }
} else {
  $cleanVer = $Version.TrimStart("v")
  $ZipUrl = "https://github.com/$RepoSlug/releases/download/v$cleanVer/Stalwart-Corset-v$cleanVer-win64.zip"
}

if ([string]::IsNullOrWhiteSpace($ZipUrl)) {
  $ZipUrl = $FallbackZipUrl
}

$TempRoot = Join-Path $env:TEMP "StalwartCorsetSetup"
$ZipPath = Join-Path $TempRoot "Stalwart-Corset-win64.zip"
$AppStage = Join-Path $TempRoot "app"

if (Test-Path $TempRoot) {
  Remove-Item $TempRoot -Recurse -Force -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Force -Path $AppStage | Out-Null

Write-Host "Downloading package: $ZipUrl" -ForegroundColor Gray
$ProgressPreference = "SilentlyContinue"
Invoke-WebRequest -Uri $ZipUrl -OutFile $ZipPath -UseBasicParsing -TimeoutSec 300
$ProgressPreference = "Continue"

Write-Host "Extracting files..." -ForegroundColor Gray
Expand-Archive -Path $ZipPath -DestinationPath $AppStage -Force

$InstallerScript = Join-Path $AppStage "install-stalwart-corset.ps1"
if (-not (Test-Path $InstallerScript)) {
  throw "Extracted archive does not contain install-stalwart-corset.ps1"
}

$argList = @(
  "-NoProfile",
  "-ExecutionPolicy", "Bypass",
  "-File", "`"$InstallerScript`""
)
if ($NoGui) { $argList += "-NoGui" }
if ($SkipTorInstall) { $argList += "-SkipTorInstall" }
if ($SkipModelPull) { $argList += "-SkipModelPull" }

Write-Host "Launching Stalwart Corset setup..." -ForegroundColor Green
$proc = Start-Process -FilePath "powershell.exe" -ArgumentList $argList -WorkingDirectory $AppStage -Wait -PassThru
if ($proc.ExitCode -ne 0) {
  throw "Setup exited with code $($proc.ExitCode)"
}
