<#
.SYNOPSIS
  Installs Stalwart Corset (Native Rust Engine + WebView2 Desktop App + Tor Privacy Bundle).
  Supports both an animated WebView2 GUI wizard and headless -NoGui installation.
#>
[CmdletBinding()]
param(
  [switch]$SkipModelPull,
  [switch]$SkipTorInstall,
  [switch]$NoLaunch,
  [switch]$NoGui,
  [int]$Port = 4173,
  [int]$InstallerPort = 4179
)

$ErrorActionPreference = "Stop"
$BundleDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (Test-Path (Join-Path $BundleDir "..\stalwart-rust\Cargo.toml")) {
  $RepoRoot = Resolve-Path (Join-Path $BundleDir "..")
} else {
  $RepoRoot = $BundleDir
}

$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\FalconTechnix\Stalwart"
$StateDir = Join-Path $InstallDir "state"
New-Item -ItemType Directory -Force -Path $InstallDir, $StateDir | Out-Null

function Find-RustSource {
  $cands = @(
    (Join-Path $RepoRoot "stalwart-rust-server.exe"),
    (Join-Path $env:LOCALAPPDATA "stalwart-rust-target\release\stalwart-server.exe"),
    (Join-Path $RepoRoot "stalwart-rust\target\release\stalwart-server.exe"),
    (Join-Path $InstallDir "stalwart-rust-server.exe")
  )
  return ($cands | Where-Object { Test-Path $_ } | Select-Object -First 1)
}

function Invoke-CorsetInstall {
  param(
    [bool]$InstallTor = $true,
    [bool]$PullModels = $true,
    [hashtable]$ProgressRef = $null
  )

  if ($ProgressRef) { $ProgressRef.step = 0; $ProgressRef.pct = 15; $ProgressRef.message = "Deploying Rust server, UI & combined emblem..." }
  $RustSrc = @(
    (Join-Path $RepoRoot "stalwart-rust-server.exe"),
    (Join-Path $env:LOCALAPPDATA "stalwart-rust-target\release\stalwart-server.exe"),
    (Join-Path $RepoRoot "stalwart-rust\target\release\stalwart-server.exe"),
    (Join-Path $InstallDir "stalwart-rust-server.exe")
  ) | Where-Object { Test-Path $_ } | Select-Object -First 1
  if (-not $RustSrc) { throw "stalwart-server.exe release binary not found." }

  $RustDst = Join-Path $InstallDir "stalwart-rust-server.exe"
  Stop-ScheduledTask -TaskName "FalconTechnixStalwartCorset" -ErrorAction SilentlyContinue
  Stop-Process -Name "stalwart-rust-server","stalwart-server","stalwart-corset" -Force -ErrorAction SilentlyContinue
  Start-Sleep -Milliseconds 400

  # Snapshot backup before upgrading an existing install (never overwrite state/)
  $UiDstCheck = Join-Path $InstallDir "corset-ui"
  if ((Test-Path $RustDst) -or (Test-Path $UiDstCheck)) {
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $bakDir = Join-Path $InstallDir "backups\pre-update-$stamp"
    New-Item -ItemType Directory -Force -Path $bakDir | Out-Null
    if (Test-Path $RustDst) { Copy-Item $RustDst (Join-Path $bakDir "stalwart-rust-server.exe") -Force -ErrorAction SilentlyContinue }
    if (Test-Path $UiDstCheck) { Copy-Item $UiDstCheck (Join-Path $bakDir "corset-ui") -Recurse -Force -ErrorAction SilentlyContinue }
  }

  if ($RustSrc -ne $RustDst) {
    Copy-Item $RustSrc $RustDst -Force
  }

  $UpdaterSrc = @(
    (Join-Path $RepoRoot "Stalwart-Corset-Updater.exe"),
    (Join-Path $env:LOCALAPPDATA "stalwart-rust-target\release\stalwart-updater.exe"),
    (Join-Path $InstallDir "Stalwart-Corset-Updater.exe")
  ) | Where-Object { Test-Path $_ } | Select-Object -First 1
  $UpdaterDst = Join-Path $InstallDir "Stalwart-Corset-Updater.exe"
  if ($UpdaterSrc -and $UpdaterSrc -ne $UpdaterDst) {
    try { Copy-Item $UpdaterSrc $UpdaterDst -Force } catch {}
  }

  foreach ($asset in @("stalwart-window.exe", "corset-v2.ico", "stalwart-v2.ico", "stalwart-corset.ico", "corset.ico", "stalwart.ico", "WebView2Loader.dll", "Microsoft.Web.WebView2.Core.dll", "Microsoft.Web.WebView2.WinForms.dll")) {
    $cand = @(
      (Join-Path $RepoRoot $asset),
      (Join-Path $RepoRoot "corset-ui\assets\$asset"),
      (Join-Path $InstallDir $asset)
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($cand -and $cand -ne (Join-Path $InstallDir $asset)) {
      try { Copy-Item $cand $InstallDir -Force } catch {}
    }
  }

  foreach ($sub in @("corset-ui", "config", "tools", "skills")) {
    $srcSub = Join-Path $RepoRoot $sub
    if (Test-Path $srcSub) {
      $dstSub = Join-Path $InstallDir $sub
      New-Item -ItemType Directory -Force -Path $dstSub | Out-Null
      Copy-Item "$srcSub\*" $dstSub -Recurse -Force
    }
  }

  if ($ProgressRef) { $ProgressRef.step = 1; $ProgressRef.pct = 45; $ProgressRef.message = "Configuring Ollama, CVE DB & Tor privacy bundle..." }
  $uiDir = Join-Path $InstallDir "corset-ui"
  $setupArgs = @("--workspace", $InstallDir, "--ui-dir", $uiDir, "--setup")
  if (-not $PullModels) { $setupArgs += "--skip-model-pull" }
  & $RustDst @setupArgs

  if ($ProgressRef) { $ProgressRef.step = 2; $ProgressRef.pct = 72; $ProgressRef.message = "Registering hidden service FalconTechnixStalwartCorset..." }
  try {
    Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "FalconTechnixStalwartService" -ErrorAction SilentlyContinue
  } catch {}
  $taskArg = "--corset --headless --port $Port --ui-dir `"$uiDir`" --workspace `"$InstallDir`""
  $act = New-ScheduledTaskAction -Execute $RustDst -Argument $taskArg -WorkingDirectory $InstallDir
  $trig = New-ScheduledTaskTrigger -AtLogOn
  $sett = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -Hidden -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Seconds 0)
  $autoStartStartupLnk = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup\Stalwart Corset Background.lnk"
  try {
    Register-ScheduledTask -TaskName "FalconTechnixStalwartCorset" -Action $act -Trigger $trig -Settings $sett -Description "Stalwart Corset Native Rust Engine" -Force | Out-Null
    Remove-Item $autoStartStartupLnk -Force -ErrorAction SilentlyContinue
  } catch {
    try {
      $wshAuto = New-Object -ComObject WScript.Shell
      $slnk = $wshAuto.CreateShortcut($autoStartStartupLnk)
      $slnk.TargetPath = $RustDst
      $slnk.Arguments = $taskArg
      $slnk.WorkingDirectory = $InstallDir
      $slnk.WindowStyle = 7
      $slnk.Save()
    } catch {
      Write-Warning "Could not register Scheduled Task or Startup shortcut: $_"
    }
  }

  if ($ProgressRef) { $ProgressRef.step = 3; $ProgressRef.pct = 86; $ProgressRef.message = "Creating Desktop & Start Menu shortcuts with upgraded icons..." }
  try {
    $desktop = [Environment]::GetFolderPath("Desktop")
    $startMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
    $wsh = New-Object -ComObject WScript.Shell
    $winExe = Join-Path $InstallDir "stalwart-window.exe"
    $appUrl = "http://127.0.0.1:$Port/?view=agent&onboarding=1"
    $icoPath = @(
      (Join-Path $InstallDir "corset-v2.ico"),
      (Join-Path $InstallDir "corset.ico"),
      (Join-Path $InstallDir "stalwart-corset.ico")
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
    foreach ($dir in @($desktop, $startMenu)) {
      if (-not (Test-Path $dir)) { continue }
      $lnk = $wsh.CreateShortcut((Join-Path $dir "Stalwart Corset.lnk"))
      if (Test-Path $winExe) {
        $lnk.TargetPath = $winExe
        $lnk.Arguments = $appUrl
      } else {
        $lnk.TargetPath = $RustDst
        $lnk.Arguments = "--launch-window --port $Port --ui-dir `"$uiDir`" --workspace `"$InstallDir`""
      }
      $lnk.WorkingDirectory = $InstallDir
      if ($icoPath) { $lnk.IconLocation = "$icoPath,0" }
      $lnk.Save()
    }
    if ((Test-Path $startMenu) -and (Test-Path (Join-Path $InstallDir "Stalwart-Corset-Updater.exe"))) {
      $ulnk = $wsh.CreateShortcut((Join-Path $startMenu "Stalwart Corset Updater.lnk"))
      $ulnk.TargetPath = (Join-Path $InstallDir "Stalwart-Corset-Updater.exe")
      $ulnk.WorkingDirectory = $InstallDir
      if ($icoPath) { $ulnk.IconLocation = "$icoPath,0" }
      $ulnk.Save()
    }
    Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class ShellRefresh { [DllImport("shell32.dll")] public static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2); }' -ErrorAction SilentlyContinue
    [ShellRefresh]::SHChangeNotify(0x08000000, 0x0000, [IntPtr]::Zero, [IntPtr]::Zero)
  } catch {}

  try {
    $updDir = Join-Path $InstallDir "state\updater"
    New-Item -ItemType Directory -Force -Path $updDir | Out-Null
    $updJson = @{
      current_version = "2.5.8"
      channel = "stable"
      feed_url = "https://github.com/sworrl/stalwart-companion/releases/latest/download/releases.json"
      auto_check = $true
    } | ConvertTo-Json -Depth 3
    [System.IO.File]::WriteAllText((Join-Path $updDir "installed.json"), $updJson, (New-Object System.Text.UTF8Encoding($false)))
  } catch {}

  if (-not $NoLaunch) {
    if ($ProgressRef) { $ProgressRef.step = 4; $ProgressRef.pct = 94; $ProgressRef.message = "Starting hidden background service..." }
    try {
      Start-ScheduledTask -TaskName "FalconTechnixStalwartCorset"
    } catch {
      Start-Process -FilePath $RustDst -ArgumentList $taskArg -WorkingDirectory $InstallDir -WindowStyle Hidden
    }
    Start-Sleep -Seconds 2
    if ($InstallTor) {
      try {
        Invoke-RestMethod -Uri "http://127.0.0.1:$Port/api/corset/privacy/tor/install" -Method Post -TimeoutSec 90 | Out-Null
        Invoke-RestMethod -Uri "http://127.0.0.1:$Port/api/corset/privacy/tor/start" -Method Post -TimeoutSec 30 | Out-Null
      } catch {}
    }
  }

  if ($ProgressRef) {
    $ProgressRef.step = 5
    $ProgressRef.pct = 100
    $ProgressRef.running = $false
    $ProgressRef.done = $true
    $ProgressRef.message = "Installation complete"
    $ProgressRef.app_url = "http://127.0.0.1:$Port/?view=agent&onboarding=1"
  }
}

if ($NoGui -or -not ([Environment]::UserInteractive)) {
  Invoke-CorsetInstall -InstallTor (-not $SkipTorInstall) -PullModels (-not $SkipModelPull)
  if (-not $NoLaunch) {
    $winExe = Join-Path $InstallDir "stalwart-window.exe"
    $appUrl = "http://127.0.0.1:$Port/?view=agent&onboarding=1"
    if (Test-Path $winExe) {
      Stop-Process -Name "stalwart-window" -Force -ErrorAction SilentlyContinue
      Start-Sleep -Milliseconds 250
      Start-Process -FilePath $winExe -ArgumentList $appUrl -WorkingDirectory $InstallDir -ErrorAction SilentlyContinue
    } else {
      Start-Process $appUrl
    }
  }
  Write-Host "Stalwart Corset Native Rust installation complete."
  exit 0
}

# Animated WebView2 Installer GUI
$listener = New-Object System.Net.HttpListener
$prefix = "http://127.0.0.1:$InstallerPort/"
$listener.Prefixes.Add($prefix)
$listener.Start()

$htmlPath = Join-Path $BundleDir "installer-ui.html"
$emblemPath = @(
  (Join-Path $RepoRoot "corset-ui\assets\stalwart-corset-128.png"),
  (Join-Path $InstallDir "corset-ui\assets\stalwart-corset-128.png")
) | Where-Object { Test-Path $_ } | Select-Object -First 1

$winExe = @(
  (Join-Path $RepoRoot "stalwart-window.exe"),
  (Join-Path $InstallDir "stalwart-window.exe")
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($winExe) {
  Stop-Process -Name "stalwart-window" -Force -ErrorAction SilentlyContinue
  Start-Sleep -Milliseconds 250
  Start-Process -FilePath $winExe -ArgumentList $prefix -ErrorAction SilentlyContinue
} else {
  Start-Process $prefix
}

$status = [hashtable]::Synchronized(@{ running = $false; done = $false; step = 0; pct = 0; message = "Ready"; app_url = "http://127.0.0.1:$Port/?view=agent&onboarding=1" })
try {
  while ($listener.IsListening) {
    $ctx = $listener.GetContext()
    $req = $ctx.Request
    $resp = $ctx.Response
    $path = $req.Url.AbsolutePath
    if ($path -eq "/" -or $path -eq "/index.html") {
      $bytes = [System.IO.File]::ReadAllBytes($htmlPath)
      $resp.ContentType = "text/html; charset=utf-8"
      $resp.OutputStream.Write($bytes, 0, $bytes.Length)
    } elseif ($path -eq "/emblem.png" -and $emblemPath) {
      $bytes = [System.IO.File]::ReadAllBytes($emblemPath)
      $resp.ContentType = "image/png"
      $resp.OutputStream.Write($bytes, 0, $bytes.Length)
    } elseif ($path -eq "/status") {
      $json = ($status | ConvertTo-Json -Compress)
      $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
      $resp.ContentType = "application/json"
      $resp.OutputStream.Write($bytes, 0, $bytes.Length)
    } elseif ($path -eq "/install" -and $req.HttpMethod -eq "POST") {
      $sr = New-Object System.IO.StreamReader($req.InputStream)
      $body = $sr.ReadToEnd() | ConvertFrom-Json
      $status.running = $true
      $psBg = [PowerShell]::Create()
      $rs = [RunspaceFactory]::CreateRunspace()
      $rs.Open()
      $psBg.Runspace = $rs
      $psBg.AddScript({
        param($fnFind, $fnDef, $installTor, $pullModels, $st, $RepoRoot, $InstallDir, $Port, $NoLaunch)
        try {
          Invoke-Expression $fnFind
          Invoke-Expression $fnDef
          Invoke-CorsetInstall -InstallTor $installTor -PullModels $pullModels -ProgressRef $st
        } catch {
          $st.running = $false
          $st.done = $false
          $st.message = "Install error: $($_.Exception.Message)"
        }
      }).AddArgument(${function:Find-RustSource}.Ast.Extent.Text).AddArgument(${function:Invoke-CorsetInstall}.Ast.Extent.Text).AddArgument([bool]$body.install_tor).AddArgument([bool]$body.pull_models).AddArgument($status).AddArgument($RepoRoot).AddArgument($InstallDir).AddArgument($Port).AddArgument([bool]$NoLaunch) | Out-Null
      $null = $psBg.BeginInvoke()
      $resp.ContentType = "application/json"
      $okBytes = [System.Text.Encoding]::UTF8.GetBytes('{"ok":true}')
      $resp.OutputStream.Write($okBytes, 0, $okBytes.Length)
    } else {
      $resp.StatusCode = 404
    }
    $resp.Close()
    if ($status.done -and $path -eq "/status") {
      Start-Sleep -Seconds 2
      break
    }
  }
} finally {
  $listener.Stop()
}
