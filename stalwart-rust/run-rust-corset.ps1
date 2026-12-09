param(
    [int]$Port = 4174,
    [string]$BindHost = "127.0.0.1",
    [string]$UiDir = "",
    [string]$Workspace = "",
    [string]$OllamaUrl = "http://127.0.0.1:11434",
    [switch]$LaunchWindow,
    [switch]$Release
)

$ErrorActionPreference = "Stop"
$env:PATH = "$env:USERPROFILE\.cargo\bin;" + $env:PATH
if ([string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
    $env:CARGO_TARGET_DIR = Join-Path $env:LOCALAPPDATA "stalwart-rust-target"
}

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $RootDir

if ([string]::IsNullOrWhiteSpace($UiDir)) {
    $UiDir = Join-Path $RepoRoot "corset-ui"
}
if ([string]::IsNullOrWhiteSpace($Workspace)) {
    $Workspace = $RepoRoot
}

$ExePath = if ($Release) {
    Join-Path $RootDir "target\release\stalwart-server.exe"
} else {
    Join-Path $RootDir "target\debug\stalwart-server.exe"
}

if (-not (Test-Path $ExePath)) {
    Push-Location $RootDir
    try {
        if ($Release) {
            cargo build --release
        } else {
            cargo build
        }
    } finally {
        Pop-Location
    }
}

$ArgsList = @(
    "--host", $BindHost,
    "--port", "$Port",
    "--ui-dir", $UiDir,
    "--workspace", $Workspace,
    "--ollama-url", $OllamaUrl
)
if ($LaunchWindow) {
    $ArgsList += "--launch-window"
}

& $ExePath @ArgsList
