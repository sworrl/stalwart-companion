@echo off
title Stalwart Corset Installer
echo.
echo Starting Stalwart Corset setup for Windows...
echo This will download the latest release, install Ollama + local AI models,
echo configure Tor, and create a Desktop shortcut.
echo.
powershell -NoProfile -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; irm https://raw.githubusercontent.com/sworrl/stalwart-companion/main/install.ps1 | iex"
if errorlevel 1 (
  echo.
  echo Setup hit an error. Check the message above and press any key to close.
  pause
)
