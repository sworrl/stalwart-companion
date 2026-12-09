<#
.SYNOPSIS
  Branded animated Windows 10/11 installer & updater launcher for Stalwart Corset (GNU AGPL-3.0).
  Usage: irm https://raw.githubusercontent.com/sworrl/stalwart-companion/main/install.ps1 | iex
#>
[CmdletBinding()]
param(
  [string]$Version = "latest",
  [switch]$NoGui,
  [switch]$SkipTorInstall,
  [switch]$SkipModelPull,
  [switch]$RelaunchedPwsh
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$RepoSlug = "sworrl/stalwart-companion"
$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\FalconTechnix\Stalwart"
$TempRoot = Join-Path $env:TEMP ("StalwartCorsetSetup-" + $PID)
$FeedLatestUrl = "https://github.com/$RepoSlug/releases/latest/download/releases.json"
$FallbackZipUrl = "https://github.com/$RepoSlug/releases/download/v2.5.7/Stalwart-Corset-v2.5.7-win64.zip"

function Find-PwshExe {
  $cmd = Get-Command pwsh -ErrorAction SilentlyContinue
  if ($cmd -and $cmd.Source -and (Test-Path $cmd.Source)) { return $cmd.Source }
  foreach ($cand in @(
    (Join-Path $env:ProgramFiles "PowerShell\7\pwsh.exe"),
    (Join-Path $env:ProgramFiles "PowerShell\7-preview\pwsh.exe"),
    (Join-Path $env:LOCALAPPDATA "Microsoft\WindowsApps\pwsh.exe")
  )) {
    if ($cand -and (Test-Path $cand)) { return $cand }
  }
  return $null
}

# If launched inside Windows PowerShell 5.1, install/switch to PowerShell 7 (pwsh) automatically.
if ($PSVersionTable.PSVersion.Major -lt 7 -and -not $RelaunchedPwsh) {
  $pwshExe = Find-PwshExe
  if (-not $pwshExe -and (Get-Command winget -ErrorAction SilentlyContinue)) {
    Write-Host "Installing PowerShell 7 (pwsh) via winget..."
    try {
      & winget install --id Microsoft.PowerShell -e --silent --accept-package-agreements --accept-source-agreements | Out-Null
    } catch {}
    $pwshExe = Find-PwshExe
  }
  if ($pwshExe) {
    $tempScript = Join-Path $env:TEMP ("stalwart-install-pwsh-" + $PID + ".ps1")
    $selfText = $MyInvocation.MyCommand.ScriptBlock.ToString()
    if (-not [string]::IsNullOrWhiteSpace($selfText) -and $selfText -match 'Stalwart Corset') {
      [System.IO.File]::WriteAllText($tempScript, $selfText, (New-Object System.Text.UTF8Encoding($false)))
    } else {
      Invoke-WebRequest -Uri "https://raw.githubusercontent.com/$RepoSlug/main/install.ps1" -OutFile $tempScript -UseBasicParsing
    }
    $relaunchArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $tempScript, "-Version", $Version, "-RelaunchedPwsh")
    if ($NoGui) { $relaunchArgs += "-NoGui" }
    if ($SkipTorInstall) { $relaunchArgs += "-SkipTorInstall" }
    if ($SkipModelPull) { $relaunchArgs += "-SkipModelPull" }
    try {
      & $pwshExe @relaunchArgs
      $rc = $LASTEXITCODE
    } finally {
      Remove-Item $tempScript -Force -ErrorAction SilentlyContinue
    }
    exit $rc
  }
}

$E = [char]27
$CReset  = "$E[0m"
$CBold   = "$E[1m"
$CDim    = "$E[2m"
$CGold   = "$E[38;2;241;180;103m"
$CPurple = "$E[38;2;168;85;247m"
$CGreen  = "$E[38;2;16;185;129m"
$CRed    = "$E[38;2;248;113;113m"
$CSlate  = "$E[38;2;166;149;158m"
$CInk    = "$E[38;2;246;239;233m"

function Write-Banner {
  $line = "+==============================================================================+"
  Write-Host ""
  Write-Host "${CGold}$line${CReset}"
  Write-Host "${CGold}|${CReset}  ${CBold}${CGold}STALWART${CReset} ${CPurple}CORSET${CReset}  ${CSlate}| Falcon Technix Native Rust Engine | GNU AGPL-3.0${CReset}     ${CGold}|${CReset}"
  Write-Host "${CGold}|${CReset}  ${CDim}Local AI Agent + Tor Zero-Trace Workbench + Offline CVE Index + Updater${CReset}    ${CGold}|${CReset}"
  Write-Host "${CGold}$line${CReset}"
}

function Compare-DottedVersion {
  param([string]$A, [string]$B)
  if ([string]::IsNullOrWhiteSpace($A) -or [string]::IsNullOrWhiteSpace($B)) { return 0 }
  $pa = @($A.Trim().TrimStart('v','V').Split('.') | ForEach-Object { $n = 0; if ([int]::TryParse($_, [ref]$n)) { $n } else { 0 } })
  $pb = @($B.Trim().TrimStart('v','V').Split('.') | ForEach-Object { $n = 0; if ([int]::TryParse($_, [ref]$n)) { $n } else { 0 } })
  $len = [Math]::Max($pa.Count, $pb.Count)
  for ($i = 0; $i -lt $len; $i++) {
    $va = if ($i -lt $pa.Count) { $pa[$i] } else { 0 }
    $vb = if ($i -lt $pb.Count) { $pb[$i] } else { 0 }
    if ($va -gt $vb) { return 1 }
    if ($va -lt $vb) { return -1 }
  }
  return 0
}

function Get-InstalledEnvironment {
  $srvExe = Join-Path $InstallDir "stalwart-rust-server.exe"
  $winExe = Join-Path $InstallDir "stalwart-window.exe"
  $updExe = Join-Path $InstallDir "Stalwart-Corset-Updater.exe"
  $uiIndex = Join-Path $InstallDir "corset-ui\index.html"
  $updJson = Join-Path $InstallDir "state\updater\installed.json"
  $stateJson = Join-Path $InstallDir "state\corset\state.json"

  $coreVer = $null
  $coreMb = 0.0
  if (Test-Path $srvExe) {
    $coreMb = [Math]::Round(((Get-Item $srvExe).Length / 1MB), 1)
    if (Test-Path $updJson) {
      try {
        $j = Get-Content $updJson -Raw | ConvertFrom-Json
        if ($j.current_version -and $j.current_version -ne "installed") {
          $coreVer = [string]$j.current_version
        }
      } catch {}
    }
    if (-not $coreVer -and (Test-Path $uiIndex)) {
      try {
        $html = Get-Content $uiIndex -Raw
        if ($html -match 'v(\d+\.\d+\.\d+)') { $coreVer = $Matches[1] }
      } catch {}
    }
    if (-not $coreVer) { $coreVer = "Existing" }
  }

  # GPU detection: nvidia-smi first, then 64-bit PCI registry across AMD/NVIDIA/Intel
  $gpuName = "CPU Fallback"
  $gpuVramGb = 0.0
  try {
    $nv = & nvidia-smi --query-gpu=name,memory.total --format=csv,noheader,nounits 2>$null | Select-Object -First 1
    if ($nv -and $nv -match ',') {
      $p = $nv.Split(',')
      $mb = 0.0
      if ([double]::TryParse($p[1].Trim(), [ref]$mb) -and $mb -gt 0) {
        $gpuName = $p[0].Trim()
        $gpuVramGb = [Math]::Round($mb / 1024.0, 1)
      }
    }
  } catch {}
  if ($gpuVramGb -le 0) {
    try {
      $active = Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | Where-Object { $_.PNPDeviceID -match '^PCI\\' }
      $reg = Get-ItemProperty -Path 'HKLM:\SYSTEM\ControlSet001\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\0*' -ErrorAction SilentlyContinue
      $bestBytes = [uint64]0
      foreach ($g in $active) {
        $m = $reg | Where-Object { $_.DriverDesc -eq $g.Name -and $_.'HardwareInformation.qwMemorySize' -gt 0 } | Select-Object -First 1
        $bytes = if ($m) { [uint64]$m.'HardwareInformation.qwMemorySize' } elseif ($g.AdapterRAM) { [uint64]$g.AdapterRAM } else { [uint64]0 }
        if ($bytes -gt $bestBytes) {
          $bestBytes = $bytes
          $gpuName = $g.Name
          $gpuVramGb = [Math]::Round(($bytes / 1GB), 1)
        }
      }
    } catch {}
  }

  # Desktop shell & WebView2
  $wv2Ver = $null
  foreach ($rk in @(
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}',
    'HKCU:\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
  )) {
    try {
      $pv = (Get-ItemProperty $rk -ErrorAction SilentlyContinue).pv
      if ($pv) { $wv2Ver = [string]$pv; break }
    } catch {}
  }
  $winVer = $null
  if (Test-Path $winExe) {
    try { $winVer = (Get-Item $winExe).VersionInfo.FileVersion } catch { $winVer = "installed" }
  }

  # Ollama binary + version + model count
  $olExe = @(
    (Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama.exe"),
    (Join-Path $env:USERPROFILE "AppData\Local\Programs\Ollama\ollama.exe")
  ) | Where-Object { Test-Path $_ } | Select-Object -First 1
  if (-not $olExe) {
    $cmdOl = Get-Command ollama -ErrorAction SilentlyContinue
    if ($cmdOl) { $olExe = $cmdOl.Source }
  }
  $olVer = $null
  $models = @()
  if ($olExe) {
    try {
      $ov = (& $olExe --version 2>$null | Out-String).Trim()
      if ($ov -match '(\d+\.\d+[\.\d]*)') { $olVer = $Matches[1] } else { $olVer = "installed" }
    } catch { $olVer = "installed" }
    try {
      $olList = & $olExe list 2>$null
      $models = @($olList | Select-Object -Skip 1 | Where-Object { $_ -and $_.Trim() } | ForEach-Object { ($_.Trim() -split '\s+')[0] })
    } catch {}
  }

  # Tor version
  $torExe = Join-Path $InstallDir "tor\tor.exe"
  $torVer = $null
  if (Test-Path $torExe) {
    try {
      $tv = (& $torExe --version 2>$null | Out-String)
      if ($tv -match 'Tor version ([^\s\.]+(?:\.[^\s\.]+)*)') { $torVer = $Matches[1].TrimEnd('.') } else { $torVer = "installed" }
    } catch { $torVer = "installed" }
  }

  # CVE DB
  $cveFiles = @(Get-ChildItem (Join-Path $InstallDir "state\cve_db") -File -ErrorAction SilentlyContinue)
  $cveSizeMb = if ($cveFiles.Count -gt 0) { [Math]::Round((($cveFiles | Measure-Object Length -Sum).Sum / 1MB), 1) } else { 0.0 }

  # PowerShell 7 (pwsh)
  $pwshExe = Find-PwshExe
  $pwshVer = $null
  if ($pwshExe) {
    try {
      $pvOut = (& $pwshExe --version 2>$null | Out-String).Trim()
      if ($pvOut -match '(\d+\.\d+[\.\d]*)') { $pwshVer = $Matches[1] } else { $pwshVer = "installed" }
    } catch { $pwshVer = "installed" }
  }

  # User state & task
  $stateKb = if (Test-Path $stateJson) { [Math]::Round(((Get-Item $stateJson).Length / 1KB), 0) } else { 0 }
  $taskState = $null
  try { $taskState = [string](Get-ScheduledTask -TaskName "FalconTechnixStalwartCorset" -ErrorAction SilentlyContinue).State } catch {}

  return [ordered]@{
    core_ver      = $coreVer
    core_mb       = $coreMb
    has_updater   = (Test-Path $updExe)
    win_ver       = $winVer
    wv2_ver       = $wv2Ver
    gpu_name      = $gpuName
    gpu_vram_gb   = $gpuVramGb
    ollama_ver    = $olVer
    models        = $models
    ctx_env       = $env:OLLAMA_CONTEXT_LENGTH
    pwsh_ver      = $pwshVer
    tor_ver       = $torVer
    cve_files     = $cveFiles.Count
    cve_mb        = $cveSizeMb
    state_kb      = $stateKb
    state_exists  = ((Test-Path $stateJson) -or ($null -ne $coreVer))
    task_state    = $taskState
  }
}

function Invoke-AnimatedDownload {
  param([string]$Url, [string]$OutFile, [string]$Label)
  $req = [System.Net.HttpWebRequest]::Create($Url)
  $req.UserAgent = "StalwartCorsetInstaller/2.5.7"
  $req.AllowAutoRedirect = $true
  $req.Timeout = 30000
  $resp = $req.GetResponse()
  try {
    $total = $resp.ContentLength
    $inStream = $resp.GetResponseStream()
    $outStream = [System.IO.File]::Create($OutFile)
    try {
      $buf = New-Object byte[] 65536
      $done = [int64]0
      $sw = [System.Diagnostics.Stopwatch]::StartNew()
      $spin = @('|','/','-','\')
      $tick = 0
      while (($read = $inStream.Read($buf, 0, $buf.Length)) -gt 0) {
        $outStream.Write($buf, 0, $read)
        $done += $read
        $elapsed = [Math]::Max(0.1, $sw.Elapsed.TotalSeconds)
        $mbDone = [Math]::Round($done / 1MB, 2)
        $speed = [Math]::Round(($done / 1MB) / $elapsed, 1)
        $ch = $spin[$tick % 4]
        $tick++
        if ($total -gt 0) {
          $pct = [Math]::Min(100.0, ($done / $total) * 100.0)
          $mbTot = [Math]::Round($total / 1MB, 2)
          $filled = [int]([Math]::Round(($pct / 100.0) * 24))
          $bar = ('#' * $filled) + ('-' * (24 - $filled))
          Write-Host ("`r  ${CGold}[$ch]${CReset} $Label [${CPurple}$bar${CReset}] {0,5:N1}% | {1:N2}/{2:N2} MB | {3:N1} MB/s   " -f $pct, $mbDone, $mbTot, $speed) -NoNewline
        } else {
          Write-Host ("`r  ${CGold}[$ch]${CReset} $Label {0:N2} MB | {1:N1} MB/s   " -f $mbDone, $speed) -NoNewline
        }
      }
      Write-Host ""
    } finally {
      $outStream.Dispose()
      $inStream.Dispose()
    }
  } finally {
    $resp.Close()
  }
}

function Show-ComponentRow {
  param([string]$Name, [string]$Val, [string]$Tag, [string]$TagColor)
  Write-Host ("  {0,-24} {1,-32} {2}[{3}]{4}" -f $Name, $Val, $TagColor, $Tag, $CReset)
}

Write-Banner

Write-Host "  ${CPurple}>>${CReset} Probing installed components, GPU, and GitHub release feed..."
$envInfo = Get-InstalledEnvironment

# Fetch release manifest (resolve latest tag via GitHub API first to bypass /releases/latest CDN lag)
$Manifest = $null
$UpdaterUrl = $null
$UpdaterSha = $null
$ZipUrl = $null
$ZipSha = $null
$TargetVer = $null

try {
  if ($Version -eq "latest") {
    $gh = $null
    try {
      $gh = Invoke-RestMethod -Uri "https://api.github.com/repos/$RepoSlug/releases/latest" -Headers @{ "User-Agent" = "StalwartCorsetInstaller/2.5.7" } -TimeoutSec 15
    } catch { $gh = $null }

    if ($gh -and $gh.tag_name) {
      $tag = [string]$gh.tag_name
      $TargetVer = $tag.TrimStart('v','V')
      $verFeedUrl = "https://github.com/$RepoSlug/releases/download/$tag/releases.json"
      try {
        $Manifest = Invoke-RestMethod -Uri $verFeedUrl -Headers @{ "User-Agent" = "StalwartCorsetInstaller/2.5.7" } -TimeoutSec 15
      } catch { $Manifest = $null }

      if ($Manifest -and $Manifest.assets) {
        $TargetVer = [string]$Manifest.version
        $uA = $Manifest.assets | Where-Object { $_.name -eq "Stalwart-Corset-Updater.exe" } | Select-Object -First 1
        $zA = $Manifest.assets | Where-Object { $_.name -match '^Stalwart-Corset-.*-win64\.zip$' } | Select-Object -First 1
        if ($uA) { $UpdaterUrl = $uA.url; $UpdaterSha = $uA.sha256 }
        if ($zA) { $ZipUrl = $zA.url; $ZipSha = $zA.sha256 }
      } else {
        $uA = $gh.assets | Where-Object { $_.name -eq "Stalwart-Corset-Updater.exe" } | Select-Object -First 1
        $zA = $gh.assets | Where-Object { $_.name -match '^Stalwart-Corset-.*-win64\.zip$' } | Select-Object -First 1
        if ($uA) { $UpdaterUrl = $uA.browser_download_url; if ($uA.digest) { $UpdaterSha = ([string]$uA.digest).Replace("sha256:","") } }
        if ($zA) { $ZipUrl = $zA.browser_download_url; if ($zA.digest) { $ZipSha = ([string]$zA.digest).Replace("sha256:","") } }
      }
    } else {
      $Manifest = Invoke-RestMethod -Uri $FeedLatestUrl -Headers @{ "User-Agent" = "StalwartCorsetInstaller/2.5.7" } -TimeoutSec 15
      if ($Manifest) {
        $TargetVer = [string]$Manifest.version
        $uA = $Manifest.assets | Where-Object { $_.name -eq "Stalwart-Corset-Updater.exe" } | Select-Object -First 1
        $zA = $Manifest.assets | Where-Object { $_.name -match '^Stalwart-Corset-.*-win64\.zip$' } | Select-Object -First 1
        if ($uA) { $UpdaterUrl = $uA.url; $UpdaterSha = $uA.sha256 }
        if ($zA) { $ZipUrl = $zA.url; $ZipSha = $zA.sha256 }
      }
    }
  } else {
    $cleanVer = $Version.TrimStart('v','V')
    $TargetVer = $cleanVer
    $UpdaterUrl = "https://github.com/$RepoSlug/releases/download/v$cleanVer/Stalwart-Corset-Updater.exe"
    $ZipUrl = "https://github.com/$RepoSlug/releases/download/v$cleanVer/Stalwart-Corset-v$cleanVer-win64.zip"
  }
} catch {}

if (-not $TargetVer) { $TargetVer = "2.5.7" }
if (-not $ZipUrl) { $ZipUrl = $FallbackZipUrl }

# Determine mode & print rich detected inventory table
$IsExisting = ($null -ne $envInfo.core_ver)
$CoreTag = "MISSING"
$CoreCol = $CPurple
$CoreDisp = "Not installed"
if ($IsExisting) {
  if ($envInfo.core_ver -eq "Existing" -or (Compare-DottedVersion $TargetVer $envInfo.core_ver) -gt 0) {
    $CoreTag = "UPDATE AVAILABLE"
    $CoreCol = $CGold
    $CoreDisp = "v$($envInfo.core_ver) -> v$TargetVer ($($envInfo.core_mb) MB)"
  } elseif ((Compare-DottedVersion $TargetVer $envInfo.core_ver) -eq 0) {
    $CoreTag = "UP TO DATE"
    $CoreCol = $CGreen
    $CoreDisp = "v$($envInfo.core_ver) ($($envInfo.core_mb) MB)"
  } else {
    $CoreTag = "INSTALLED"
    $CoreCol = $CGreen
    $CoreDisp = "v$($envInfo.core_ver)"
  }
} else {
  $CoreDisp = "Will install v$TargetVer"
}

Write-Host ""
Write-Host "  ${CGold}--- DETECTED ENVIRONMENT & INSTALLED ITEMS ---${CReset}"
Write-Host ("  {0,-24} {1}" -f "Install Directory", $InstallDir)
if ($IsExisting) {
  Write-Host ("  {0,-24} ${CGold}${CBold}UPGRADE EXISTING INSTALL (state/ & chats preserved)${CReset}" -f "Action Mode")
} else {
  Write-Host ("  {0,-24} ${CPurple}${CBold}FRESH WINDOWS INSTALL (v$TargetVer)${CReset}" -f "Action Mode")
}
Show-ComponentRow "Stalwart Core" $CoreDisp $CoreTag $CoreCol
$ShellDisp = if ($envInfo.win_ver) { "v$($envInfo.win_ver) + WV2 $($envInfo.wv2_ver)" } elseif ($envInfo.wv2_ver) { "WebView2 v$($envInfo.wv2_ver)" } else { "WebView2 auto" }
Show-ComponentRow "Desktop & WebView2" $ShellDisp $(if ($envInfo.win_ver) { "INSTALLED" } else { "WILL INSTALL" }) $(if ($envInfo.win_ver) { $CGreen } else { $CPurple })
Show-ComponentRow "GPU / Accelerator" "$($envInfo.gpu_name) ($($envInfo.gpu_vram_gb) GB)" $(if ($envInfo.gpu_vram_gb -gt 0) { "GPU TIER" } else { "CPU FALLBACK" }) $(if ($envInfo.gpu_vram_gb -gt 0) { $CGreen } else { $CGold })

$OlDisp = if ($envInfo.ollama_ver) { "v$($envInfo.ollama_ver) ($($envInfo.models.Count) models)" } else { "Not installed" }
Show-ComponentRow "Ollama & Models" $OlDisp $(if ($envInfo.ollama_ver) { "INSTALLED" } else { "WILL INSTALL" }) $(if ($envInfo.ollama_ver) { $CGreen } else { $CPurple })
if ($envInfo.models.Count -gt 0) {
  $mShow = ($envInfo.models | Select-Object -First 3) -join ", "
  if ($envInfo.models.Count -gt 3) { $mShow += " (+$($envInfo.models.Count - 3) more)" }
  Write-Host ("  {0,-24} ${CSlate}$mShow${CReset}" -f "  Pulled Models")
}

$PwshDisp = if ($envInfo.pwsh_ver) { "v$($envInfo.pwsh_ver) (default shell)" } else { "Not installed" }
Show-ComponentRow "PowerShell 7 (pwsh)" $PwshDisp $(if ($envInfo.pwsh_ver) { "INSTALLED" } else { "WILL INSTALL" }) $(if ($envInfo.pwsh_ver) { $CGreen } else { $CPurple })

$TorDisp = if ($envInfo.tor_ver) { "v$($envInfo.tor_ver) (SOCKS5h 9050)" } else { "Not installed" }
Show-ComponentRow "Tor Expert Bundle" $TorDisp $(if ($envInfo.tor_ver) { "INSTALLED" } else { "WILL INSTALL" }) $(if ($envInfo.tor_ver) { $CGreen } else { $CPurple })

$CveDisp = if ($envInfo.cve_files -gt 0) { "$($envInfo.cve_files) index files ($($envInfo.cve_mb) MB)" } else { "Will sync CISA KEV + NVD" }
Show-ComponentRow "Local CVE + KEV DB" $CveDisp $(if ($envInfo.cve_files -gt 0) { "PRESENT" } else { "WILL SYNC" }) $(if ($envInfo.cve_files -gt 0) { $CGreen } else { $CPurple })

$StateDisp = if ($envInfo.state_exists) { "state.json ($($envInfo.state_kb) KB) + backups/" } else { "New local workspace" }
Show-ComponentRow "User Data & Profile" $StateDisp $(if ($envInfo.state_exists) { "PRESERVED" } else { "NEW" }) $(if ($envInfo.state_exists) { $CGreen } else { $CSlate })
if ($envInfo.task_state) {
  Show-ComponentRow "Background Task" "FalconTechnixStalwartCorset" $envInfo.task_state.ToUpper() $CGreen
}
Write-Host ""

# Stop any stale updater GUI/window before staging so temp downloads never hit a file lock
Stop-Process -Name "Stalwart-Corset-Updater","stalwart-updater" -Force -ErrorAction SilentlyContinue
if (Test-Path $TempRoot) {
  Remove-Item $TempRoot -Recurse -Force -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Force -Path $TempRoot | Out-Null

# Prefer the standalone native Rust Updater EXE (handles GUI + upgrade + prereqs + rollback in one app)
$UseStandalone = -not [string]::IsNullOrWhiteSpace($UpdaterUrl)
if ($UseStandalone) {
  $UpdTempPath = Join-Path $TempRoot "Stalwart-Corset-Updater.exe"
  try {
    Write-Host "  ${CGold}[1/3]${CReset} Downloading unified Installer & Updater v$TargetVer..."
    Invoke-AnimatedDownload -Url $UpdaterUrl -OutFile $UpdTempPath -Label "Updater EXE"
  } catch {
    $UseStandalone = $false
    Write-Host "  ${CGold}[!]${CReset} Standalone updater asset unavailable for v$TargetVer; falling back to zip installer."
  }
}

if ($UseStandalone) {
  if (-not [string]::IsNullOrWhiteSpace($UpdaterSha)) {
    Write-Host "  ${CGold}[2/3]${CReset} Verifying SHA-256 digest..."
    $actual = (Get-FileHash $UpdTempPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $UpdaterSha.ToLowerInvariant()) {
      Remove-Item $UpdTempPath -Force -ErrorAction SilentlyContinue
      throw "SHA-256 mismatch on Stalwart-Corset-Updater.exe (expected $UpdaterSha, got $actual)"
    }
    Write-Host "  ${CGreen}[OK]${CReset} SHA-256 verified: $($actual.Substring(0, 16))..."
  } else {
    Write-Host "  ${CGold}[2/3]${CReset} Checking binary payload..."
    Write-Host "  ${CGreen}[OK]${CReset} Ready ($(([Math]::Round((Get-Item $UpdTempPath).Length / 1MB, 1))) MB)"
  }

  Write-Host "  ${CGold}[3/3]${CReset} Launching Stalwart Corset Updater..."
  $cliArgs = @()
  if ($NoGui) {
    $cliArgs += "--install"
    if ($SkipTorInstall) { $cliArgs += "--skip-tor" }
    $proc = Start-Process -FilePath $UpdTempPath -ArgumentList $cliArgs -WorkingDirectory $TempRoot -Wait -PassThru
    if ($proc.ExitCode -ne 0) {
      throw "Updater exited with code $($proc.ExitCode)"
    }
    Write-Host "  ${CGreen}[DONE]${CReset} Stalwart Corset v$TargetVer installed cleanly."
  } else {
    Start-Process -FilePath $UpdTempPath -WorkingDirectory $TempRoot
    Write-Host ""
    Write-Host "  ${CGreen}+--------------------------------------------------------------------------+${CReset}"
    Write-Host "  ${CGreen}|${CReset}  ${CBold}Updater window launched!${CReset} Review detected items and click Update/Install. ${CGreen}|${CReset}"
    Write-Host "  ${CGreen}|${CReset}  Existing chats, profile, and state/ are backed up and preserved.        ${CGreen}|${CReset}"
    Write-Host "  ${CGreen}+--------------------------------------------------------------------------+${CReset}"
    Write-Host ""
  }
  exit 0
}

# Legacy zip fallback (used if a specific older release tag has no Stalwart-Corset-Updater.exe)
$ZipPath = Join-Path $TempRoot "Stalwart-Corset-win64.zip"
$AppStage = Join-Path $TempRoot "app"
New-Item -ItemType Directory -Force -Path $AppStage | Out-Null

Write-Host "  ${CGold}[1/3]${CReset} Downloading archive: $ZipUrl"
Invoke-AnimatedDownload -Url $ZipUrl -OutFile $ZipPath -Label "Release ZIP"

if (-not [string]::IsNullOrWhiteSpace($ZipSha)) {
  $actualZip = (Get-FileHash $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actualZip -ne $ZipSha.ToLowerInvariant()) {
    Remove-Item $ZipPath -Force -ErrorAction SilentlyContinue
    throw "SHA-256 mismatch on release zip!"
  }
  Write-Host "  ${CGreen}[OK]${CReset} SHA-256 verified: $($actualZip.Substring(0, 16))..."
}

Write-Host "  ${CGold}[2/3]${CReset} Extracting files..."
Expand-Archive -Path $ZipPath -DestinationPath $AppStage -Force

$InstallerScript = Join-Path $AppStage "install-stalwart-corset.ps1"
if (-not (Test-Path $InstallerScript)) {
  throw "Extracted archive does not contain install-stalwart-corset.ps1"
}

$argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$InstallerScript`"")
if ($NoGui) { $argList += "-NoGui" }
if ($SkipTorInstall) { $argList += "-SkipTorInstall" }
if ($SkipModelPull) { $argList += "-SkipModelPull" }

Write-Host "  ${CGold}[3/3]${CReset} Launching Stalwart Corset setup..."
$psShell = Find-PwshExe
if (-not $psShell) { $psShell = "powershell.exe" }
$proc = Start-Process -FilePath $psShell -ArgumentList $argList -WorkingDirectory $AppStage -Wait -PassThru
if ($proc.ExitCode -ne 0) {
  throw "Setup exited with code $($proc.ExitCode)"
}
