# stalwart-rust

Native Rust workspace for the Stalwart Corset backend, GGUF supply-chain scanner, and local Ollama routing engine. Built with pure-Rust crates targeting `stable-x86_64-pc-windows-gnu` (no MSVC `link.exe`, no `openssl-sys`, no `native-tls`).

## Workspace layout

- `crates/stalwart-gguf`: Binary GGUF v2/v3 header, KV metadata, and tensor table parser; trailing-byte polyglot detector (`PK`, `MZ`, `\x7fELF`, scripts, JSON payloads); Jinja chat-template injection scanner; publisher blocklist (`mir2k`, `timdedid`); byte-preserving `sanitize_gguf` with tensor SHA-256 verification; local Ollama store scanner (`scan_ollama_store`).
- `crates/stalwart-core`: Async `reqwest` (`rustls-tls`) Ollama client enforcing `options.num_ctx >= 16384` and abliterated model routing (`STALWART_HEAVY_MODEL`, `STALWART_FAST_MODEL`); runtime output tripwire; `sysinfo` CPU/RAM and hidden-window `nvidia-smi` telemetry; Gaming Mode VRAM eviction and persistence; path-safe workspace file browser/reader/writer and JSON state store.
- `crates/stalwart-server`: `axum` + `tower-http` HTTP and SSE server serving `../corset-ui` with `Cache-Control: no-store` headers and `/api/corset/*` endpoints.

## Build and test

Prepend `$env:USERPROFILE\.cargo\bin` to `PATH` when running from PowerShell, and point `CARGO_TARGET_DIR` outside cloud-synced folders so build-script child processes do not hit `0xC0000142`:

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;" + $env:PATH
$env:CARGO_TARGET_DIR = "$env:LOCALAPPDATA\stalwart-rust-target"
cargo test --workspace
cargo build --release
```

## Run

```powershell
.\run-rust-corset.ps1 -Port 4174
```

CLI flags on `stalwart-server.exe`:

- `--host` (default `127.0.0.1`)
- `--port` (default `4174`, also supports `4173`)
- `--ui-dir` (default `../corset-ui`)
- `--workspace` (default `.`)
- `--ollama-url` (default `http://127.0.0.1:11434`)
- `--launch-window` (optional hidden-console spawn of `stalwart-window.exe`)
