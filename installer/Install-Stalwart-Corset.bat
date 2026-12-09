@echo off
setlocal
title Stalwart Corset Installer
echo.
echo Starting Stalwart Corset setup for Windows...
echo Checking PowerShell 7 (pwsh) and downloading latest release installer...
echo.

set "PWSH_EXE="
where pwsh.exe >nul 2>nul
if %errorlevel%==0 set "PWSH_EXE=pwsh.exe"
if not defined PWSH_EXE if exist "%ProgramFiles%\PowerShell\7\pwsh.exe" set "PWSH_EXE=%ProgramFiles%\PowerShell\7\pwsh.exe"
if not defined PWSH_EXE if exist "%LOCALAPPDATA%\Microsoft\WindowsApps\pwsh.exe" set "PWSH_EXE=%LOCALAPPDATA%\Microsoft\WindowsApps\pwsh.exe"

if not defined PWSH_EXE (
  where winget.exe >nul 2>nul
  if %errorlevel%==0 (
    echo Installing PowerShell 7 via winget...
    winget install --id Microsoft.PowerShell -e --silent --accept-package-agreements --accept-source-agreements
    if exist "%ProgramFiles%\PowerShell\7\pwsh.exe" set "PWSH_EXE=%ProgramFiles%\PowerShell\7\pwsh.exe"
    if not defined PWSH_EXE if exist "%LOCALAPPDATA%\Microsoft\WindowsApps\pwsh.exe" set "PWSH_EXE=%LOCALAPPDATA%\Microsoft\WindowsApps\pwsh.exe"
  )
)

set "PS_CMD=[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; irm https://raw.githubusercontent.com/sworrl/stalwart-companion/main/install.ps1 | iex"
if defined PWSH_EXE (
  echo Launching installer in PowerShell 7...
  "%PWSH_EXE%" -NoProfile -ExecutionPolicy Bypass -Command "%PS_CMD%"
) else (
  powershell -NoProfile -ExecutionPolicy Bypass -Command "%PS_CMD%"
)

if errorlevel 1 (
  echo.
  echo Setup hit an error. Check the message above and press any key to close.
  pause
)
