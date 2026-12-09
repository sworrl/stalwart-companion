# Stalwart Corset

Local Windows AI agent and coding harness built in Rust (Axum + Tokio) with a WebView2 desktop window, local Ollama inference, Tor/VPN tools, and a local CVE index.

Licensed under the GNU Affero General Public License v3.0 ([LICENSE](LICENSE)).

## Quick Install (Windows 10/11)

Two ways to set everything up cleanly on a fresh Windows machine with zero manual configuration:

### Option 1: Double-click installer
Download `Install-Stalwart-Corset.bat` from the [GitHub Releases](https://github.com/sworrl/stalwart-companion/releases/latest) page and double-click it.

### Option 2: One-line PowerShell install
1. Press `Win + X` and click **Terminal** (or **Windows PowerShell**).
2. Paste this command and press **Enter**:

```powershell
irm https://raw.githubusercontent.com/sworrl/stalwart-companion/main/install.ps1 | iex
```

What the installer sets up for you:
- Copies the native Rust server (`stalwart-rust-server.exe`) and WebView2 UI to `%LOCALAPPDATA%\Programs\FalconTechnix\Stalwart`.
- Installs Ollama (if missing), configures `OLLAMA_CONTEXT_LENGTH=16384`, and pulls a local model matched to your GPU VRAM or CPU tier.
- Installs and starts the Tor Expert Bundle (`socks5h://127.0.0.1:9050`).
- Syncs the local BM25 + 3-gram CVE + CISA KEV database.
- Registers the logon background task and creates a **Stalwart Corset** Desktop shortcut.
- Opens directly to onboarding (`http://127.0.0.1:4173/?view=agent&onboarding=1`).

## Your Profile and Data

No cloud login or account is required. Any profile details (name, location, role, or API keys) start blank and are stored locally under your `%LOCALAPPDATA%` install directory if you choose to enter them in **Operator Profile**.

## Optional Search API Keys

Public HTML search endpoints often rate-limit or block shared Tor exits. Under **Privacy -> Transports**, you can optionally enter a Brave, Tavily, or Serper API key (or a custom SearXNG URL). Built-in Bing RSS, Google News RSS, and Reddit Atom feeds work out of the box without keys.

## Build from Source

Prerequisites: Windows 10/11, Rust toolchain (`cargo`), and Python 3 (for UI syntax validation).

```powershell
cd stalwart-rust
cargo test --workspace
cargo build --release -p stalwart-server
cd ..
powershell -ExecutionPolicy Bypass -File .\installer\build-release.ps1
```

## License

Copyright (C) 2026 Stalwart Corset contributors.

This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. See [LICENSE](LICENSE).
