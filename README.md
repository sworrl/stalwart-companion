# Stalwart Corset

Stalwart Corset is a local Windows AI chat and coding assistant built in Rust. It runs on your own PC using Ollama, includes a Tor-routed web lookup workbench, tracks software vulnerabilities offline, and requires no cloud accounts or subscriptions.

Licensed under the GNU Affero General Public License v3.0 ([LICENSE](LICENSE)).

![Main agent workspace](docs/screenshots/01-agent-workspace.png)

## Requirements

- Windows 10 or Windows 11 (64-bit)
- ~6 GB to 25 GB of free disk space depending on which local AI model fits your hardware
- Optional NVIDIA GPU (auto-detected across 24 GB+, 16 GB, 12 GB, and 8 GB tiers); PCs without an NVIDIA GPU fall back to CPU automatically

Model sizes picked automatically during setup:
- **22 GB+ VRAM**: Gemma 4 12B (`Q4_K_M`) for fast chat, Qwen 3.8 27B (`Q4_K_M`) for deep reasoning
- **15 GB+ VRAM**: Gemma 4 12B (`Q4_K_M`) for fast chat, Qwen 3.8 27B (`Q3_K_M`) for deep reasoning
- **11 GB+ VRAM**: Gemma 4 12B (`Q4_K_M`)
- **8 GB VRAM or CPU fallback**: Gemma 4 E4B (`Q4_K_M`)

## Quick Install (Windows 10/11)

Two ways to install everything from scratch on a clean Windows machine:

### Option 1: Double-click installer (easiest)

1. Open the [Latest Release](https://github.com/sworrl/stalwart-companion/releases/latest) page.
2. Click `Install-Stalwart-Corset.bat` to download it.
3. Double-click the downloaded `Install-Stalwart-Corset.bat` file in your Downloads folder.
4. If Windows pops up a blue **Windows protected your PC** screen (SmartScreen shows this for unsigned open-source downloads), click **More info**, then click **Run anyway**.
5. Wait for the setup window to finish. It installs the app, Ollama, your local AI model, and Tor, then opens Stalwart Corset for you.

### Option 2: One-line PowerShell install

1. Press `Win + X` on your keyboard and click **Terminal** (or **Windows PowerShell**).
2. Paste this command and press **Enter**:

```powershell
irm https://raw.githubusercontent.com/sworrl/stalwart-companion/main/install.ps1 | iex
```

### What the installer sets up automatically

- Copies `stalwart-rust-server.exe`, the native desktop window (`stalwart-window.exe`), and the UI to `%LOCALAPPDATA%\Programs\FalconTechnix\Stalwart`.
- Installs Ollama if missing, configures `OLLAMA_CONTEXT_LENGTH=16384`, and downloads the local model matched to your GPU VRAM or CPU.
- Installs and starts the Tor Expert Bundle (`socks5h://127.0.0.1:9050`).
- Syncs the local CVE + CISA KEV security database.
- Registers a Windows logon background task (`FalconTechnixStalwartCorset`) and adds a **Stalwart Corset** shortcut on your Desktop and Start Menu.
- Opens directly to `http://127.0.0.1:4173/?view=agent&onboarding=1`.

## First Launch and Setup Walkthrough

When Stalwart Corset opens the first time, the **Corset Setup** screen shows the live status of each local piece (Rust engine, Ollama runtime, fast chat model, deep reasoning model, CVE database, and Tor).

![Setup and prerequisite readiness](docs/screenshots/02-setup-onboarding.png)

- Once the fast chat model finishes downloading, click **Start Talking to Corset** (or **Close**) to enter the workspace.
- You can reopen this readiness screen anytime by clicking the **Setup** chip on the bottom status bar.

### Optional: Set Up Your Own Local Profile

Stalwart Corset has zero cloud logins or accounts, and everything starts blank. If you want the AI to know your preferred name, city, or standing instructions, click **Personalize Profile (Optional)** during setup (or click **Local Operator** in the bottom-left corner of the sidebar).

![Optional local operator profile](docs/screenshots/03-operator-profile.png)

Everything you enter here is optional and saved only on your own PC inside `%LOCALAPPDATA%\Programs\FalconTechnix\Stalwart\state\corset\state.json`.

## Everyday Usage

### Chatting, Models, and Screenshots

- Type any question or task in the message box at the bottom and press **Enter** to send (`Shift + Enter` adds a new line).
- Leave the model dropdown on **Smart Auto-Router** to let Corset pick between the fast chat model and the deep reasoning model, or pick a specific installed Ollama model yourself.
- Paste any image from your clipboard right into the box with `Ctrl + V`, or click the `+` button to attach local files.

### Queueing Follow-up Messages and Send Now

- While Corset is still generating a reply or running commands, you can keep typing new messages and queue them up below the current run.
- Queued messages inject cleanly into the session, or you can click **Send Now** on a queued item to interrupt the active stream and handle that message right away.

### Working with Folders, Files, and Media

- Click the folder name in the top bar (or open the **Workspace** / **IDE** pane) to point Corset at a folder on your PC so it can read files, inspect code, or save outputs there.
- Downloaded or generated images appear in the workspace artifacts/media viewer so you can inspect them directly in the app.

### Slash Commands

Type any of these in the message box:

| Command | What it does |
|---|---|
| `/investigate` | Runs a multi-step investigation workflow using Tor/zero-trace web routes and saves findings into the workspace pane |
| `/cve` | Queries the local offline CVE + CISA KEV vulnerability index |
| `/deep` | Triggers a deeper web search pass across built-in search backends |
| `/dark` | Queries configured Tor / onion search endpoints over `socks5h://127.0.0.1:9050` |
| `/usenet` | Searches Usenet/NNTP when a server account is configured under Privacy settings |
| `/gpu` | Prints live GPU VRAM usage and loaded Ollama models |

### Privacy, Tor, and Optional Search API Keys

Stalwart Corset defaults to **Fail-Closed** outbound routing for anonymous research tasks. Click **Tor** / **Proton/Tor** on the bottom status bar to open the **Anon & Zero-Trace Workbench**.

![Privacy and transports settings](docs/screenshots/04-privacy-transports.png)

- **Transport pills above the message box**: Choose `Tor socks5h` for Tor-routed lookups, `Direct` for normal non-sensitive browsing, `Recon`, `Usenet`, or `Mux 0` for multi-hop/multiplexed routing.
- **Fail-closed banner**: If the red **FAIL-CLOSED** bar appears (for instance if Tor is paused or local DNS filtering like NextDNS blocks the tunnel), click the banner to auto-connect Tor or switch the transport pill to **Direct** when anonymity is not needed.
- **Optional Search API Keys**: Public HTML search engines frequently block or CAPTCHA shared Tor exit IPs. Built-in Bing RSS, Google News RSS, and Reddit Atom feeds work out of the box without any keys. For stronger web search over Tor, you can optionally paste a free API key from **Brave Search**, **Tavily**, or **Serper** (or a private **SearXNG** URL) inside this window.

### Gaming Mode (1-Click VRAM Free)

If you want to play a game and need 100% of your graphics card memory back, click **Game Mode** in the top-right bar (or open **Gaming Mode** in the left sidebar).

![Gaming Mode command center](docs/screenshots/05-gaming-mode.png)

- Clicking **Enable Gaming Mode** unloads local Ollama models from VRAM and pauses background agent jobs so games get full GPU headroom.
- Clicking **AI Mode Active** (or **Game Mode** in the top bar) resumes normal operation.

## Opening Again, Updating, and Troubleshooting

### How to open it later

Double-click the **Stalwart Corset** icon on your Desktop (or open `http://127.0.0.1:4173` in any web browser while the background service is running).

### How to update

Re-run `Install-Stalwart-Corset.bat` or run the PowerShell one-liner again. It updates the binaries and UI while keeping your local chats, CVE database, and optional profile.

### Common fixes

- **First reply feels slow**: Ollama takes a few seconds (usually 5 to 20 seconds depending on hardware) to load model weights into GPU VRAM or system RAM on the first message after boot.
- **Page says link offline or connection refused**: Double-click the **Stalwart Corset** Desktop shortcut, or start the scheduled task manually in PowerShell:
  ```powershell
  Start-ScheduledTask -TaskName "FalconTechnixStalwartCorset"
  ```
- **Web search finds few links over Tor**: Public search sites rate-limit shared Tor nodes. Add a free Brave Search or Tavily API key under **Proton/Tor -> Transports**, or pick the **Direct** pill for ordinary searches.

### Uninstall

Run these commands in **Windows Terminal / PowerShell** to stop the service and remove all program files, tasks, and shortcuts:

```powershell
Stop-Process -Name "stalwart-rust-server","stalwart-window" -Force -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "FalconTechnixStalwartCorset" -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item "$env:USERPROFILE\Desktop\Stalwart Corset.lnk" -Force -ErrorAction SilentlyContinue
Remove-Item "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Stalwart Corset.lnk" -Force -ErrorAction SilentlyContinue
Remove-Item "$env:LOCALAPPDATA\Programs\FalconTechnix\Stalwart" -Recurse -Force -ErrorAction SilentlyContinue
```

To also remove Ollama models if you no longer use Ollama, run `ollama rm` on installed models or uninstall Ollama from Windows **Installed apps**.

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
