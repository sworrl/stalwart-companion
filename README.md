# Stalwart Corset

Stalwart Corset is a local Windows AI chat and coding assistant built in Rust. It runs on your own PC using Ollama, includes a Tor-routed web lookup workbench, tracks software vulnerabilities offline, and requires no cloud accounts or subscriptions.

Licensed under the GNU Affero General Public License v3.0 ([LICENSE](LICENSE)).

![Main agent workspace](docs/screenshots/01-agent-workspace.png)

## Requirements

- Windows 10 or Windows 11 (64-bit)
- ~6 GB to 25 GB of free disk space depending on which local AI model fits your hardware
- **GPU (AMD, NVIDIA, or Intel)**: Works with AMD Radeon GPUs (such as RX 7900 XTX, RX 7800 XT, RX 7700 XT, and RX 9070 XT via Ollama's native Windows ROCm and Vulkan support), NVIDIA GeForce/RTX GPUs (CUDA), and Intel Arc GPUs. Setup queries your active PCI GPU's 64-bit VRAM automatically and selects the matching model tier.
  - CPU-only mode is only a last-resort fallback on PCs with no discrete GPU so the app does not crash; discrete 8 GB to 24 GB+ AMD and NVIDIA cards run inference on the GPU through Ollama.
  - Development and release testing happen on NVIDIA hardware, while Ollama handles AMD ROCm/Vulkan acceleration directly and Stalwart reads AMD VRAM through the Windows adapter registry and WDDM GPU memory counters.

Model sizes picked automatically during setup:
- **22 GB+ VRAM** (e.g. RX 7900 XTX, RTX 3090/4090/5090): Gemma 4 12B (`Q4_K_M`) for fast chat, Qwen 3.8 27B (`Q4_K_M`) for deep reasoning
- **15 GB+ VRAM** (e.g. RX 7800 XT / 9070 XT, RTX 4080 / 5070 Ti): Gemma 4 12B (`Q4_K_M`) for fast chat, Qwen 3.8 27B (`Q3_K_M`) for deep reasoning
- **11 GB+ VRAM** (e.g. RX 7700 XT / 6700 XT, RTX 3060 12G / 4070): Gemma 4 12B (`Q4_K_M`)
- **8 GB VRAM or CPU fallback**: Gemma 4 E4B (`Q4_K_M`)

## Quick Install (Windows 10/11)

Two ways to install everything from scratch on a clean Windows machine:

### Option 1: Standalone Installer & Updater EXE (easiest)

One native Windows app handles first-time install, GPU-matched AI models, Tor/CVE setup, and future updates:

1. Open the [Latest Release](https://github.com/sworrl/stalwart-companion/releases/latest) page.
2. Click `Stalwart-Corset-Updater.exe` to download it (you can also use `Install-Stalwart-Corset.bat` on the same page if you prefer a batch wrapper).
3. Double-click `Stalwart-Corset-Updater.exe` in your Downloads folder.
4. If Windows pops up a blue **Windows protected your PC** screen (SmartScreen shows this for unsigned open-source downloads), click **More info**, then click **Run anyway**.
5. Click **Install Stalwart Corset**. It downloads and SHA-256 checks the package, installs Ollama and your GPU/CPU-matched local models, starts Tor, syncs the CVE index, adds shortcuts, and opens the app. You can keep or re-run the same `Stalwart-Corset-Updater.exe` (or open **Help -> Check for Updates** inside the app) whenever you want to update or repair prerequisites.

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

Stalwart Corset has a built-in SHA-256 updater ported from FOSSBooks:

- It checks the GitHub `releases.json` feed silently at startup (after 5 seconds) and every 6 hours, lighting up the version badge in the bottom-right status bar (or via **Help -> Check for Updates**).
- Clicking **Download & Install** fetches the release archive, checks its SHA-256 digest, snapshots a rollback backup under `backups/`, swaps files safely via `stalwart-updater.exe` without touching `state/` or closing your open window, verifies `/api/status`, and rolls back automatically if health checks fail.
- You can still update manually anytime by re-running `Install-Stalwart-Corset.bat` or the PowerShell one-liner; both preserve your chats, CVE database, and optional profile.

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

## Architecture and Full Stack

Stalwart Corset runs across four local pieces: a thin Windows WebView2 window, a plain HTML/CSS/JS frontend, a native Rust HTTP/SSE server, and Ollama for local inference. Nothing phones home. Every piece talks over loopback (`127.0.0.1`) and flat JSON or JSONL files on disk so you can hot-swap the UI or restart the server without closing your window.

```mermaid
flowchart TD
  winHost["stalwart-window.exe (Windows WebView2 Host)"] -->|"HTTP and SSE on 127.0.0.1:4173"| axumSrv["stalwart-rust-server.exe (Axum and Tokio)"]
  extBrowser["Any Local Browser"] -->|"HTTP and SSE on 127.0.0.1:4173"| axumSrv
  axumSrv -->|"Serves static assets (no-store)"| uiFiles["corset-ui (HTML, CSS, vanilla JS)"]
  axumSrv -->|"Streaming chat, thinking, vision"| ollamaSvc["Ollama (127.0.0.1:11434)"]
  axumSrv -->|"SOCKS5h remote DNS and control"| privMesh["Tor (127.0.0.1:9050), VPN, I2P, Usenet"]
  axumSrv -->|"WebSocket CDP control"| cdpChrome["Headless Chromium Instances"]
  axumSrv -->|"Reads and writes state, skills, CVEs"| localDisk["Local Disk (%LOCALAPPDATA%\\Programs\\FalconTechnix\\Stalwart)"]
  axumSrv -->|"Optional memory and debugger IPC"| assemView["AssemView Daemon (optional)"]
```

### What Is Used Where and Why

- `stalwart-window.exe` wraps Microsoft Edge WebView2 (`WebView2Loader.dll` and `Microsoft.Web.WebView2.WinForms.dll`) instead of bundling Electron or another copy of Chromium. Keeping the window as its own thin process pointing at `http://127.0.0.1:4173` lets `safe_self_modify.ps1` rebuild and restart `stalwart-rust-server.exe` without killing your window, and the page reconnects over SSE when port `4173` comes back.
- `corset-ui/` (`index.html`, `styles.css`, `app.js`, `airframes.js`, `browser-app.html`) is plain HTML, CSS, and vanilla JS with zero Node runtime, zero bundler, and zero external CDN scripts. Axum serves those files straight from `--ui-dir` with `Cache-Control: no-store, no-cache, must-revalidate, max-age=0` so edits show up on reload. `tools/validate_ui.py` checks HTML/CSS/JS brace balance and syntax before deploy, and `/api/corset/ui/reload` pushes a live refresh over `/api/corset/events`.
- `stalwart-rust/` (`stalwart-server`) builds as a `windows_subsystem = "windows"` native Rust binary so scheduled tasks and background spawns never flash console windows (`process.rs` also sets `CREATE_NO_WINDOW = 0x08000000` on child processes). Running in Rust instead of Python or Node keeps idle memory small and handles parallel SSE chat turns and multiplexed Tor lanes without GIL contention.
- Key Rust crates in `stalwart-rust/Cargo.toml`:
  - `tokio`, `axum`, and `tower-http` run the async runtime, 70+ `/api/corset/*` REST/SSE routes, and local UI serving.
  - `reqwest` with `rustls-tls` and `socks` gives pure-Rust TLS (no OpenSSL DLL installs on Windows) plus `socks5h://` remote DNS resolution so DNS queries go through Tor instead of clearnet.
  - `tokio-tungstenite` drives headless Chromium over raw WebSocket Chrome DevTools Protocol (CDP) with zero Puppeteer or Node dependencies.
  - `sysinfo` collects CPU/RAM metrics alongside `nvidia-smi` on NVIDIA cards or Windows 64-bit adapter registry plus WDDM `\GPU Adapter Memory(*)\Dedicated Usage` counters on AMD and Intel cards.
  - `sha2`, `hex`, `regex`, `serde`, `serde_json`, `chrono`, `uuid`, and `clap` handle GGUF hashing, media deduplication, tool parsing, disk JSON state, timestamps, IDs, and CLI flags.
- Ollama (`127.0.0.1:11434`) handles CUDA, ROCm, Vulkan, and CPU model inference, GGUF loading, base64 vision inputs, streaming thinking tokens, and instant VRAM eviction (`keep_alive: 0` for Gaming Mode) without statically linking GPU runtime toolkits into the Rust server.

### How a Chat Turn Works End-to-End

When you send a message, the UI opens an SSE stream on `POST /api/corset/turn` and runs through a tight loop:

1. `routes.rs` gathers the active workspace file tree, optional `operator_profile` from `state/corset/state.json`, active privacy routing mode, matching `skills/*/SKILL.md` guides, and tool definitions via `tools.rs::build_agent_system_prompt`.
2. `ollama.rs` streams reasoning and reply tokens while `tools.rs` tunes the thinking budget dynamically. Every streamed slice passes through `tripwire.rs::inspect_stream_chunk` to catch unprompted remote script-execution injection (`irm ... | iex`, encoded PowerShell, `FromBase64String`) before anything runs.
3. `tools.rs::extract_tool_calls` parses native JSON tool calls or raw `<tool_call>` blocks. `execute_agent_tool` executes the requested tool (files, PowerShell, search, Tor fetch, browser CDP, media download/vision, CVE lookup, or AssemView), feeds output back to the model, and loops until the turn finishes.
4. Messages typed mid-turn queue through `POST /api/corset/turn/queue` (`QueuedTurnMessage`). Clicking **Send Now** triggers a `watch::Sender<bool>` cancel signal on the active stream and runs the queued message right away. Clicking Stop (`POST /api/corset/stop`) halts streaming while keeping partial output.

At startup, `main.rs` also runs three Tokio background loops:

- Every 20 seconds: the transport watchdog checks if `auto_tor` is enabled with no anonymous transport active, calls `privacy.rs::auto_heal_transport`, and pushes `privacy_status` over SSE.
- Three seconds after boot, then every 7,200 seconds (12 times per day): the CVE/KEV daemon syncs updates through `privacy.resolve_outbound_client` (fails closed if no clean transport is up) and skips whenever Gaming Mode is active.
- Eight seconds after boot, then every 90 seconds: `evolution.rs` scans local workspace telemetry and journals purely offline with zero clearnet traffic, also pausing in Gaming Mode.

### Rust Workspace and Module Map

The Cargo workspace in `stalwart-rust/` is organized into four crates:

| Crate | Purpose |
|---|---|
| `crates/stalwart-gguf` | Binary GGUF header/KV/tensor parser, SHA-256 verification, trailing-payload scanner, Jinja chat template risk audit, and publisher blocklist (`BLOCKLISTED_PUBLISHERS`) |
| `crates/stalwart-core` | Core subsystems: Ollama client, privacy/Tor manager, network muxer, multi-tier search, anon/OSINT tools, Usenet NNTP/Newznab, CDP browser controller, media pipeline, CVE DB, telemetry, setup, updater, state store, tripwires, hidden process helper |
| `crates/stalwart-server` | Axum router (`routes.rs`), shared `AppState` (`state.rs`), tool dispatch and prompts (`tools.rs`), multi-phase orchestrator (`orchestrator.rs`), self-tasks (`selftasks.rs`), self-evolution (`evolution.rs`), CLI entry (`main.rs`) |
| `crates/stalwart-updater` | Standalone unified installer, prerequisite manager, and SHA-256 self-updater (`Stalwart-Corset-Updater.exe`) supporting GUI (`127.0.0.1:0` Edge/Chrome window), unattended `--install` / `--update` / `--prereqs-only` / `--check` CLI flags, and `--apply-update` binary swaps |

Inside `stalwart-core`, modules are split cleanly by job:

- `ollama.rs` streams chat/vision completions, queries installed or loaded models (`tags` and `ps`), and unloads VRAM with `keep_alive: 0`.
- `privacy.rs` builds fail-closed `reqwest::Client` instances across modes (`tor_or_proton`, `proton_and_tor`, `tor`, `proton`, `i2p`, `custom_proxy`, `any_anon`), installs and starts the Tor Expert Bundle, checks for NextDNS leaks, verifies exit IPs, rotates circuits, and wipes traces.
- `muxer.rs` manages isolated parallel browser/HTTP lanes so concurrent tasks do not share cookies, tabs, or exit IPs.
- `search.rs` layers optional JSON search APIs, keyless RSS/Atom feeds, privacy engines, and headless Chromium fallback.
- `anon_tools.rs` handles remote DNS-over-HTTPS (`Quad9` and `Cloudflare`), RDAP domain lookups, Certificate Transparency subdomain discovery, `.onion` probes, plus I2P and IPFS fetches.
- `usenet.rs` runs a direct NNTP/NNTPS client (`list_groups`, `group_info`, `search_headers` / XOVER, `read_article`) plus Newznab and public NZB search. Credentials stay inside `state/privacy/usenet.json` and are redacted from prompts, logs, UI payloads, and release zips.
- `browser.rs` launches ephemeral headless Edge/Chrome processes over WebSocket CDP to click, navigate, scroll, run JS, index elements, and capture screenshots.
- `media.rs` scrapes image and video URLs, downloads over privacy or direct clients with bounded concurrency, deduplicates by SHA-256, organizes local galleries, and prepares base64 frames for `inspect_media`.
- `cve_db.rs` keeps a local CVE + CISA KEV store synced from CISA KEV, NVD API 2.0, CIRCL, FIRST EPSS, and OSV, ranked locally with BM25 + 3-gram scoring.
- `setup.rs` detects AMD, NVIDIA, and Intel GPU VRAM (using `nvidia-smi` or Windows 64-bit PCI adapter registry with CPU fallback), checks WebView2 and Ollama, pulls tier-matched models, sets `OLLAMA_CONTEXT_LENGTH=16384`, installs Tor, and streams setup progress.
- `gamemode.rs` and `telemetry.rs` back 1-click Gaming Mode (evicting Ollama VRAM and pausing background sweeps) plus live GPU/RAM/CPU/thermal telemetry (`GET /api/vram`, `GET /api/corset/telemetry`).
- `updater.rs` implements the built-in GitHub/feed self-updater (`UpdaterManager`, `check_now`, `verify_staged_asset`, and `maybe_run_apply_update`) supporting both `releases.json` manifests and GitHub Releases API responses with SHA-256 verification and automatic backup/rollback.
- `workspace.rs`, `state_store.rs`, `weather.rs`, `tripwire.rs`, and `process.rs` handle scoped workspace file operations, `state/corset/state.json` persistence, ambient weather/chroma state, stream safety checks, and zero-console Windows subprocesses.

### Privacy, Search Backends, and Routing Explained

Public HTML search engines routinely block or CAPTCHA shared Tor exit IPs. To avoid breaking silently when one site blocks Tor, `search.rs` falls through four layers:

1. Optional official search APIs (Brave Search, Tavily, Serper, or a self-hosted SearXNG URL configured in the Privacy modal) return clean JSON directly over your chosen transport.
2. Keyless RSS/Atom endpoints (Bing RSS, Google News RSS, and Reddit Atom) need no API keys and survive Tor exit IPs better than JavaScript search pages.
3. Privacy engines and technical registries (Mojeek, Marginalia, OSV, NVD, CIRCL, RDAP, Certificate Transparency) fill in non-JS web and infrastructure queries.
4. Isolated headless Chromium lanes (`browser.rs` + `muxer.rs`) pinned to your SOCKS5h proxy load JavaScript-heavy pages directly, pull rendered DOM text or screenshots, and wipe temp profiles afterward.

### Agent Tool Belt

Inside `stalwart-server/src/tools.rs`, the model can call structured tools across eight groups:

| Group | Tools and Actions |
|---|---|
| Files and Local Shell | `read_file`, `write_file`, `edit_file`, `list_dir`, `grep_search`, `find_files`, `run_shell`, `system_info` |
| Web, Tor, and Recon | `web_search`, `deep_web_search`, `darkweb_search`, `web_fetch`, `investigate_target`, `anon_status`, `anon_dns_lookup`, `anon_rdap_lookup`, `anon_onion_probe`, `anon_ct_subdomains`, `i2p_fetch`, `ipfs_fetch` |
| Usenet / NNTP | `usenet_tool` (`status`, `test`, `list_groups`, `group_info`, `search_headers`, `read_article`, `indexer_search`, `public_search`) |
| Browser CDP and Muxer | `browser_navigate`, `browser_click`, `browser_type`, `browser_scroll`, `browser_eval`, `browser_screenshot`, `mux_status`, `mux_open_lane`, `mux_browse`, `mux_fanout`, `mux_wipe` |
| Media and Local Vision | `media_harvest`, `media_download`, `media_organize`, `inspect_media` |
| Vulnerabilities | `cve_lookup` |
| Debugger (`assemview`) | `health`, `snapshot`, `capture_snapshot`, `freeze`, `thaw`, `registers`, `disasm`, `processes`, `modules`, `breakpoints`, `memory_map`, `memory_read`, `memory_write`, `memory_dump`, `memory_search`, `memory_chain`, `attach`, `command` |
| Orchestration and Window Control | `orchestrate_goal`, `spawn_subagent`, `message_subagent`, `update_focus`, `update_steps`, `update_workspace_pane`, `search_skills`, `read_skill`, `save_skill`, `register_agent_tool`, `sync_agent_toolset`, `invoke_agent_tool`, `capture_window`, `send_window_input`, `safe_self_modify` |

### Guardrails, Self-Update Gate, and Release Pipeline

- `stalwart-gguf` and `tools/gguf_guard.py` (tested by `tools/test_gguf_guard.py`) audit local Ollama GGUF blobs and manifests: publisher blocklists, header/count bounds, trailing bytes after tensor data, Jinja chat template risk checks, and SHA-256 digests.
- `tripwire.rs` monitors live model stream output for unprompted remote script-execution injection (`irm ... | iex`, encoded PowerShell, `FromBase64String`, etc.) outside direct user instructions.
- `tools/safe_self_modify.ps1` (`-Mode verify`, `deploy`, or `rollback`) runs `tools/validate_ui.py` and `cargo test --workspace`, compiles release `stalwart-server.exe`, snapshots a backup under `%LOCALAPPDATA%\Programs\FalconTechnix\Stalwart\backups\`, swaps the binary and UI without touching `state/corset/state.json` or killing `stalwart-window.exe`, checks `http://127.0.0.1:4173/api/status`, pushes `/api/corset/ui/reload`, and rolls back automatically on failure.
- `installer/build-release.ps1` packages the release Rust server, `corset-ui/`, `skills/`, `config/`, and WebView2 host binaries (`stalwart-window.exe` + `WebView2Loader.dll`), scans every staged file for accidental host paths or secrets, writes `Stalwart-Corset-v<ver>-win64.zip`, `SHA256SUMS.txt`, and `releases.json`. `install.ps1` and `installer/Install-Stalwart-Corset.bat` fetch that release and invoke `installer/install-stalwart-corset.ps1` (serving `installer/installer-ui.html` during interactive setup).

### On-Disk Install Layout

After installation on Windows, runtime files live under `%LOCALAPPDATA%\Programs\FalconTechnix\Stalwart\`:

```text
%LOCALAPPDATA%\Programs\FalconTechnix\Stalwart\
+-- stalwart-rust-server.exe      # Native Rust HTTP/SSE backend (runs hidden at logon)
+-- stalwart-window.exe           # Edge WebView2 desktop shell + WebView2Loader.dll
+-- corset-ui\                    # Static HTML/CSS/JS workspace UI (hot-reloadable)
+-- skills\                       # Dynamic markdown skill modules (*/SKILL.md)
+-- config\                       # Model tier defaults (local_models.json)
+-- backups\                      # Pre-deploy rollback snapshots + LATEST.txt
\-- state\
    +-- corset\state.json         # Conversations, workspaces, automations, optional operator_profile
    +-- updater\                  # Self-updater settings, cached releases.json, staged zips
    +-- privacy\                  # Routing config + redacted Usenet config (usenet.json)
    +-- self-improve\             # Offline evolution journal (journal.json)
    \-- cve_db\                   # Synced local CVE + CISA KEV + EPSS index
```

## Build from Source

Prerequisites: Windows 10/11, Rust toolchain (`cargo`), and Python 3 (for UI syntax validation and optional `tools/gguf_guard.py` / helper scripts).

```powershell
python .\tools\validate_ui.py
cd stalwart-rust
cargo test --workspace
cargo build --release -p stalwart-server -p stalwart-updater
cd ..
powershell -ExecutionPolicy Bypass -File .\installer\build-release.ps1
```

To deploy updates safely to a running local install with automatic backup, health verification, and live UI hot-reload:

```powershell
powershell -ExecutionPolicy Bypass -File .\tools\safe_self_modify.ps1 -Mode deploy
```

## License

Copyright (C) 2026 Stalwart Corset contributors.

This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. See [LICENSE](LICENSE).
