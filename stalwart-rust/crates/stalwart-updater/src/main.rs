#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod gui;
mod tray;

use chrono::Local;
use clap::Parser;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use stalwart_core::{
    check_env_configured, compare_versions, configure_hidden_std, copy_dir_recursive,
    detect_gpu_tier, detect_installed_version, detect_ollama_path, detect_pwsh_path,
    detect_webview2, extract_zip_archive, fetch_latest_manifest, gather_setup_status,
    maybe_run_apply_update, parse_sha256sums_for_asset, pick_preferred_asset,
    recommend_models_for_vram, run_hidden_command, run_setup, verify_staged_asset, CveDatabase,
    OllamaClient, PrivacyManager, ReleaseManifestInfo, SetupLiveProgress, UpdaterSettings,
    DEFAULT_OLLAMA_URL, DEFAULT_UPDATE_FEED_URL,
};
use std::cmp::Ordering;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub(crate) const EMBLEM_PNG: &[u8] =
    include_bytes!("../../../../corset-ui/assets/stalwart-corset-128.png");
pub(crate) const GITHUB_RELEASES_URL: &str =
    "https://github.com/sworrl/stalwart-companion/releases";

#[derive(Parser, Debug, Clone)]
#[command(
    name = "stalwart-updater",
    about = "Stalwart Corset Unified Windows Installer, Prereq Manager & SHA-256 Updater"
)]
struct Cli {
    /// Run unattended install/update + prereq setup cleanly without opening a browser window.
    #[arg(long, default_value_t = false)]
    install: bool,

    /// Alias for --install.
    #[arg(long, default_value_t = false)]
    update: bool,

    /// Install/update prerequisites (Ollama, GPU models, Tor, CVE DB) without replacing core binaries.
    #[arg(long, default_value_t = false)]
    prereqs_only: bool,

    /// Probe installed state and latest release manifest, print JSON to stdout, and exit.
    #[arg(long, default_value_t = false)]
    check: bool,

    /// Custom install directory (defaults to %LOCALAPPDATA%\Programs\FalconTechnix\Stalwart).
    #[arg(long)]
    install_dir: Option<PathBuf>,

    /// Custom release manifest feed URL or local releases.json path.
    #[arg(long)]
    feed_url: Option<String>,

    /// Skip launching Stalwart Corset automatically after finishing.
    #[arg(long, default_value_t = false)]
    no_launch: bool,

    /// Skip Tor & CVE database setup when running unattended.
    #[arg(long, default_value_t = false)]
    skip_tor: bool,

    /// Server port to register and health-check (default 4173).
    #[arg(long, default_value_t = 4173)]
    port: u16,

    /// Uninstall Stalwart Corset cleanly (preserves state/ unless --wipe-data is passed).
    #[arg(long, default_value_t = false)]
    uninstall: bool,

    /// Wipe user state/ and backups/ along with installed binaries during --uninstall.
    #[arg(long, default_value_t = false)]
    wipe_data: bool,

    /// Uninstall while preserving state/ and backups/, then perform a clean reinstall.
    #[arg(long, default_value_t = false)]
    reinstall_keep_data: bool,

    /// Uninstall wiping state/ and backups/, then perform a clean fresh install.
    #[arg(long, default_value_t = false)]
    reinstall_fresh: bool,

    /// Render the native updater window, save a PNG screenshot to this path, and exit.
    #[arg(long)]
    screenshot: Option<PathBuf>,

    /// Start minimized to the Windows system tray, watching GitHub Releases for updates.
    #[arg(long, default_value_t = false)]
    tray: bool,

    /// Verify Windows system tray icon registration (Shell_NotifyIconW) and exit.
    #[arg(long, default_value_t = false)]
    verify_tray: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UninstallMode {
    KeepData,
    WipeAll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallMode {
    FreshInstall,
    UpdateAvailable,
    UpToDate,
}

impl InstallMode {
    pub fn label(self) -> &'static str {
        match self {
            InstallMode::FreshInstall => "FRESH INSTALL",
            InstallMode::UpdateAvailable => "UPDATE AVAILABLE",
            InstallMode::UpToDate => "UP TO DATE",
        }
    }
}

pub fn determine_install_mode(
    installed_version: Option<&str>,
    latest_version: Option<&str>,
) -> InstallMode {
    let Some(cur) = installed_version else {
        return InstallMode::FreshInstall;
    };
    if let Some(latest) = latest_version {
        if cur == "installed" || compare_versions(latest, cur) == Ordering::Greater {
            return InstallMode::UpdateAvailable;
        }
    }
    InstallMode::UpToDate
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StepItem {
    pub id: String,
    pub label: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct RunOptions {
    pub install_core: bool,
    pub install_prereqs: bool,
    pub install_tor_cve: bool,
    pub register_shortcuts: bool,
    #[serde(default)]
    pub feed_url: String,
    #[serde(default = "default_true")]
    pub launch_after: bool,
}

fn default_true() -> bool {
    true
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            install_core: true,
            install_prereqs: true,
            install_tor_cve: true,
            register_shortcuts: true,
            feed_url: DEFAULT_UPDATE_FEED_URL.to_string(),
            launch_after: true,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ComponentInventoryItem {
    pub id: String,
    pub name: String,
    pub status: String,
    pub version: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct AppUiState {
    pub mode: InstallMode,
    pub mode_label: String,
    pub install_dir: String,
    pub feed_url: String,
    pub installed_version: Option<String>,
    pub latest_version: Option<String>,
    pub latest_sha256: String,
    pub gpu_name: String,
    pub gpu_vram_gb: f64,
    pub fast_model: String,
    pub heavy_model: String,
    pub ollama_installed: bool,
    pub ollama_version: String,
    pub installed_models: Vec<String>,
    pub tor_installed: bool,
    pub tor_version: String,
    pub cve_count: usize,
    pub state_preserved: bool,
    pub components: Vec<ComponentInventoryItem>,
    pub running: bool,
    pub done_ok: bool,
    pub pct: u8,
    pub stage_message: String,
    pub steps: Vec<StepItem>,
    pub logs: Vec<String>,
}

pub(crate) struct SharedState {
    pub install_dir: PathBuf,
    pub port: u16,
    pub ui_state: Mutex<AppUiState>,
    pub manifest: Mutex<Option<ReleaseManifestInfo>>,
    pub repaint_ctx: Mutex<Option<egui::Context>>,
    pub probe_done: AtomicBool,
    pub tray_hwnd: AtomicUsize,
    pub last_toasted_version: Mutex<Option<String>>,
}

impl SharedState {
    fn new(install_dir: PathBuf, port: u16, feed_url: String) -> Self {
        Self {
            install_dir: install_dir.clone(),
            port,
            ui_state: Mutex::new(AppUiState {
                mode: InstallMode::FreshInstall,
                mode_label: "CHECKING".into(),
                install_dir: install_dir.to_string_lossy().into_owned(),
                feed_url,
                installed_version: None,
                latest_version: None,
                latest_sha256: String::new(),
                gpu_name: "Probing...".into(),
                gpu_vram_gb: 0.0,
                fast_model: String::new(),
                heavy_model: String::new(),
                ollama_installed: false,
                ollama_version: String::new(),
                installed_models: Vec::new(),
                tor_installed: false,
                tor_version: String::new(),
                cve_count: 0,
                state_preserved: false,
                components: Vec::new(),
                running: false,
                done_ok: false,
                pct: 0,
                stage_message: "Checking local state and release feed...".into(),
                steps: default_steps(),
                logs: Vec::new(),
            }),
            manifest: Mutex::new(None),
            repaint_ctx: Mutex::new(None),
            probe_done: AtomicBool::new(false),
            tray_hwnd: AtomicUsize::new(0),
            last_toasted_version: Mutex::new(None),
        }
    }

    pub(crate) fn maybe_toast_update_available(&self, latest_ver: &str) {
        let hwnd = self.tray_hwnd.load(AtomicOrdering::Relaxed);
        if hwnd == 0 || latest_ver.trim().is_empty() {
            return;
        }
        let mut guard = self.last_toasted_version.lock().unwrap();
        if guard.as_deref() == Some(latest_ver) {
            return;
        }
        *guard = Some(latest_ver.to_string());
        drop(guard);
        tray::notify_balloon_hwnd(
            hwnd,
            "Stalwart Corset Update Ready",
            &format!("v{latest_ver} is available on GitHub Releases. Click here or the tray icon to open Updater and install."),
        );
    }

    pub(crate) fn request_repaint(&self) {
        if let Some(ctx) = self.repaint_ctx.lock().unwrap().as_ref() {
            ctx.request_repaint();
        }
    }

    pub(crate) fn log(&self, msg: impl Into<String>) {
        let mut st = self.ui_state.lock().expect("ui_state mutex");
        let ts = Local::now().format("%H:%M:%S");
        st.logs.push(format!("[{ts}] {}", msg.into()));
        if st.logs.len() > 200 {
            let excess = st.logs.len() - 200;
            st.logs.drain(0..excess);
        }
        drop(st);
        self.request_repaint();
    }

    pub(crate) fn set_step(&self, id: &str, status: &str, detail: impl Into<String>) {
        let mut st = self.ui_state.lock().expect("ui_state mutex");
        if let Some(item) = st.steps.iter_mut().find(|s| s.id == id) {
            item.status = status.to_string();
            item.detail = detail.into();
        }
        drop(st);
        self.request_repaint();
    }
}

fn default_install_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local)
            .join("Programs")
            .join("FalconTechnix")
            .join("Stalwart");
    }
    PathBuf::from(r"C:\ProgramData\FalconTechnix\Stalwart")
}

fn default_steps() -> Vec<StepItem> {
    vec![
        StepItem {
            id: "core".into(),
            label: "Core Package & SHA-256 Verification".into(),
            status: "pending".into(),
            detail: "QUEUED".into(),
        },
        StepItem {
            id: "prereqs".into(),
            label: "Ollama (16K Context) & GPU-Matched Models".into(),
            status: "pending".into(),
            detail: "QUEUED".into(),
        },
        StepItem {
            id: "tor_cve".into(),
            label: "Tor Expert Bundle & Local CVE Index".into(),
            status: "pending".into(),
            detail: "QUEUED".into(),
        },
        StepItem {
            id: "shortcuts".into(),
            label: "Background Service & Desktop Shortcuts".into(),
            status: "pending".into(),
            detail: "QUEUED".into(),
        },
        StepItem {
            id: "verify".into(),
            label: "Service Health & Auto-Rollback Gate".into(),
            status: "pending".into(),
            detail: "QUEUED".into(),
        },
    ]
}

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    if let Some(code) = maybe_run_apply_update(&raw_args) {
        std::process::exit(code);
    }

    if let Ok(cur_exe) = std::env::current_exe() {
        let old_self = cur_exe.with_extension("exe.old");
        if old_self.is_file() {
            let _ = fs::remove_file(&old_self);
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter("info")
        .init();

    let cli = Cli::parse();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let install_dir = cli.install_dir.clone().unwrap_or_else(default_install_dir);
    if cli.verify_tray {
        match tray::verify_tray_registration(&install_dir) {
            Ok(info) => {
                println!(
                    "TRAY VERIFY PASS: hwnd=0x{:x} hicon=0x{:x} nim_add_ok={} shell_tray_found={}",
                    info.hwnd, info.hicon, info.nim_add_ok, info.shell_tray_found
                );
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("TRAY VERIFY FAIL: {e}");
                std::process::exit(1);
            }
        }
    }

    let feed_url = cli
        .feed_url
        .clone()
        .unwrap_or_else(|| DEFAULT_UPDATE_FEED_URL.to_string());
    let shared = Arc::new(SharedState::new(install_dir, cli.port, feed_url.clone()));

    if cli.check
        || cli.install
        || cli.update
        || cli.prereqs_only
        || cli.uninstall
        || cli.reinstall_keep_data
        || cli.reinstall_fresh
    {
        let code = rt.block_on(run_cli_mode(cli, Arc::clone(&shared), &feed_url));
        std::process::exit(code);
    }

    let _single_instance = if cli.screenshot.is_none() {
        match tray::acquire_single_instance(!cli.tray) {
            tray::SingleInstanceResult::Primary(guard) => Some(guard),
            tray::SingleInstanceResult::AlreadyRunning => std::process::exit(0),
        }
    } else {
        None
    };

    // Native custom-decorated Rust GUI mode: kick off initial probe + periodic release watcher.
    let probe_shared = Arc::clone(&shared);
    let probe_feed = feed_url.clone();
    rt.spawn(async move {
        probe_environment(&probe_shared, Some(&probe_feed)).await;
        let (mode, latest) = {
            let st = probe_shared.ui_state.lock().unwrap();
            (st.mode, st.latest_version.clone())
        };
        if mode == InstallMode::UpdateAvailable {
            if let Some(ver) = latest {
                probe_shared.maybe_toast_update_available(&ver);
            }
        }
    });

    if cli.screenshot.is_none() {
        let watch_shared = Arc::clone(&shared);
        let watch_feed = feed_url;
        rt.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(4 * 3600)).await;
                let busy = watch_shared.ui_state.lock().unwrap().running;
                if busy {
                    continue;
                }
                let feed = {
                    let s = watch_shared.ui_state.lock().unwrap().feed_url.clone();
                    if s.trim().is_empty() {
                        watch_feed.clone()
                    } else {
                        s
                    }
                };
                probe_environment(&watch_shared, Some(&feed)).await;
                let (mode, latest) = {
                    let st = watch_shared.ui_state.lock().unwrap();
                    (st.mode, st.latest_version.clone())
                };
                if mode == InstallMode::UpdateAvailable {
                    if let Some(ver) = latest {
                        watch_shared.maybe_toast_update_available(&ver);
                    }
                }
            }
        });
    }

    let code = gui::run_native_gui(shared, rt, cli.tray, cli.screenshot);
    std::process::exit(code);
}

async fn run_cli_mode(cli: Cli, shared: Arc<SharedState>, feed_url: &str) -> i32 {
    probe_environment(&shared, Some(feed_url)).await;

    if cli.check {
        let snap = shared.ui_state.lock().unwrap().clone();
        println!(
            "{}",
            serde_json::to_string_pretty(&snap).unwrap_or_else(|_| "{}".into())
        );
        return 0;
    }

    if cli.uninstall {
        let mode = if cli.wipe_data {
            UninstallMode::WipeAll
        } else {
            UninstallMode::KeepData
        };
        return match run_uninstall(shared, mode, Some(feed_url.to_string()), false).await {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("[UNINSTALL ERROR] {e}");
                1
            }
        };
    }

    let opts = RunOptions {
        install_core: !cli.prereqs_only,
        install_prereqs: true,
        install_tor_cve: !cli.skip_tor,
        register_shortcuts: !cli.prereqs_only,
        feed_url: feed_url.to_string(),
        launch_after: !cli.no_launch,
    };
    if cli.reinstall_keep_data || cli.reinstall_fresh {
        return match run_reinstall_pipeline(shared, cli.reinstall_fresh, opts).await {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("[REINSTALL ERROR] {e}");
                1
            }
        };
    }
    match run_unified_pipeline(shared, opts).await {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("[UPDATER ERROR] {e}");
            1
        }
    }
}

pub fn parse_ollama_version(out: &str) -> String {
    for line in out.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(pos) = lower.find("version is") {
            let tail = line[pos + 10..].trim().trim_matches('.');
            if let Some(tok) = tail.split_whitespace().next() {
                if !tok.is_empty() {
                    return tok.to_string();
                }
            }
        }
    }
    String::new()
}

pub fn parse_tor_version(out: &str) -> String {
    for line in out.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(pos) = lower.find("tor version") {
            let tail = line[pos + 11..].trim().trim_matches('.');
            if let Some(tok) = tail.split_whitespace().next() {
                let clean = tok.trim_end_matches('.');
                if !clean.is_empty() {
                    return clean.to_string();
                }
            }
        }
    }
    String::new()
}

pub fn parse_pwsh_version(out: &str) -> String {
    for line in out.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(pos) = lower.find("powershell") {
            let tail = line[pos + 10..].trim().trim_start_matches('v');
            if let Some(tok) = tail.split_whitespace().next() {
                let clean = tok.trim_end_matches('.');
                if clean.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                    return clean.to_string();
                }
            }
        }
    }
    String::new()
}

pub fn parse_ollama_list_models(out: &str) -> Vec<String> {
    let mut models = Vec::new();
    for (idx, line) in out.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || (idx == 0 && trimmed.to_ascii_uppercase().starts_with("NAME")) {
            continue;
        }
        if let Some(name) = trimmed.split_whitespace().next() {
            if !name.is_empty() {
                models.push(name.to_string());
            }
        }
    }
    models
}

pub(crate) async fn probe_environment(shared: &Arc<SharedState>, override_feed: Option<&str>) {
    let feed = override_feed
        .map(|s| s.to_string())
        .unwrap_or_else(|| shared.ui_state.lock().unwrap().feed_url.clone());

    let installed_ver = detect_installed_version(&shared.install_dir);
    let (gpu_name, gpu_vram_gb) = detect_gpu_tier().await;
    let rec = recommend_models_for_vram(gpu_vram_gb);
    let ollama_path_opt = detect_ollama_path();
    let ollama_installed = ollama_path_opt.is_some();
    let pwsh_path_opt = detect_pwsh_path();
    let pwsh_installed = pwsh_path_opt.is_some();
    let mut pwsh_version = String::new();
    if let Some(pwsh_bin) = &pwsh_path_opt {
        if let Ok((true, out)) = run_hidden_command(
            &pwsh_bin.to_string_lossy(),
            &["--version"],
            None,
            Duration::from_secs(2),
        )
        .await
        {
            pwsh_version = parse_pwsh_version(&out);
        }
    }
    let webview2_ready = detect_webview2().await;
    let win_exe_present = shared.install_dir.join("stalwart-window.exe").is_file();

    let mut ollama_version = String::new();
    if let Some(ol_bin) = &ollama_path_opt {
        if let Ok((true, out)) = run_hidden_command(
            &ol_bin.to_string_lossy(),
            &["--version"],
            None,
            Duration::from_secs(2),
        )
        .await
        {
            ollama_version = parse_ollama_version(&out);
        }
    }

    let ollama = OllamaClient::new(DEFAULT_OLLAMA_URL).ok();
    let cve_db = CveDatabase::new(&shared.install_dir);
    let privacy = PrivacyManager::new(&shared.install_dir);

    let (tor_installed, mut installed_models, cve_count) = if let Some(ol) = &ollama {
        let live = SetupLiveProgress::default();
        let st = gather_setup_status(ol, &cve_db, Some(&privacy), &live, "rust", "Native Rust Engine")
            .await;
        let tor_ok = st
            .components
            .iter()
            .find(|c| c.id == "tor")
            .map(|c| c.status != "missing")
            .unwrap_or(false);
        (tor_ok, st.installed_models, st.cve_db_count)
    } else {
        (false, Vec::new(), cve_db.stats().total_cves)
    };

    if installed_models.is_empty() {
        if let Some(ol_bin) = &ollama_path_opt {
            if let Ok((true, out)) = run_hidden_command(
                &ol_bin.to_string_lossy(),
                &["list"],
                None,
                Duration::from_secs(2),
            )
            .await
            {
                installed_models = parse_ollama_list_models(&out);
            }
        }
    }

    let tor_exe_cand = shared.install_dir.join("tor").join("tor.exe");
    let tor_bin_str = if tor_exe_cand.is_file() {
        Some(tor_exe_cand.to_string_lossy().into_owned())
    } else if tor_installed {
        Some("tor".to_string())
    } else {
        None
    };
    let mut tor_version = String::new();
    if let Some(tb) = tor_bin_str {
        if let Ok((true, out)) =
            run_hidden_command(&tb, &["--version"], None, Duration::from_secs(2)).await
        {
            tor_version = parse_tor_version(&out);
        }
    }

    let state_json = shared.install_dir.join("state").join("corset").join("state.json");
    let state_size_kb = fs::metadata(&state_json).map(|m| m.len() / 1024).unwrap_or(0);
    let state_preserved =
        installed_ver.is_some() || state_json.is_file() || shared.install_dir.join("state").is_dir();

    let server_mb = fs::metadata(shared.install_dir.join("stalwart-rust-server.exe"))
        .map(|m| (m.len() as f64) / (1024.0 * 1024.0))
        .unwrap_or(0.0);

    let task_state = match run_hidden_command(
        "powershell.exe",
        &[
            "-NoProfile",
            "-Command",
            "(Get-ScheduledTask -TaskName 'FalconTechnixStalwartCorset' -ErrorAction SilentlyContinue).State",
        ],
        None,
        Duration::from_secs(2),
    )
    .await
    {
        Ok((true, s)) => s.trim().to_string(),
        _ => String::new(),
    };

    let manifest_res = fetch_latest_manifest(&feed).await;
    let (latest_ver, latest_sha) = match &manifest_res {
        Ok(m) => {
            *shared.manifest.lock().unwrap() = Some(m.clone());
            let sha = pick_preferred_asset(m)
                .map(|a| a.sha256.clone())
                .unwrap_or_default();
            (Some(m.version.clone()), sha)
        }
        Err(e) => {
            shared.log(format!("Feed probe warning: {e}"));
            (None, String::new())
        }
    };

    let mode = determine_install_mode(installed_ver.as_deref(), latest_ver.as_deref());
    let core_status = match mode {
        InstallMode::FreshInstall => "missing",
        InstallMode::UpdateAvailable => "update",
        InstallMode::UpToDate => "installed",
    };
    let core_ver_label = match (&installed_ver, &latest_ver) {
        (Some(cur), Some(lat)) if cur == "installed" => format!("Existing -> v{lat}"),
        (Some(cur), Some(lat)) if mode == InstallMode::UpdateAvailable => {
            format!("v{cur} -> v{lat}")
        }
        (Some(cur), _) if cur == "installed" => "Existing install".to_string(),
        (Some(cur), _) => format!("v{cur}"),
        (None, Some(lat)) => format!("Not installed (v{lat} available)"),
        (None, None) => "Not installed".to_string(),
    };

    let env_ok = check_env_configured();
    let models_summary = if installed_models.is_empty() {
        format!("0 pulled (target: {})", rec.fast_model)
    } else {
        let preview = installed_models
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        if installed_models.len() > 2 {
            format!("{} models ({preview}, ...)", installed_models.len())
        } else {
            format!("{} models ({preview})", installed_models.len())
        }
    };

    let components = vec![
        ComponentInventoryItem {
            id: "core".into(),
            name: "Stalwart Corset Core".into(),
            status: core_status.into(),
            version: core_ver_label,
            detail: if server_mb > 0.0 {
                format!("stalwart-rust-server.exe ({server_mb:.1} MB)")
            } else {
                "Will download & verify via SHA-256".into()
            },
        },
        ComponentInventoryItem {
            id: "desktop".into(),
            name: "Desktop Shell & WebView2".into(),
            status: if win_exe_present && webview2_ready {
                "installed"
            } else {
                "missing"
            }
            .into(),
            version: if win_exe_present {
                if webview2_ready {
                    "stalwart-window + WebView2"
                } else {
                    "stalwart-window (WebView2 missing)"
                }
            } else if webview2_ready {
                "WebView2 Ready"
            } else {
                "Missing"
            }
            .into(),
            detail: if task_state.is_empty() {
                "No scheduled task registered yet".into()
            } else {
                format!("Scheduled task: {task_state}")
            },
        },
        ComponentInventoryItem {
            id: "gpu".into(),
            name: "GPU & Model Tier".into(),
            status: if gpu_vram_gb >= 1.0 { "ready" } else { "fallback" }.into(),
            version: format!("{gpu_name} ({gpu_vram_gb:.1} GB)"),
            detail: format!("Tier: {}", rec.tier),
        },
        ComponentInventoryItem {
            id: "ollama".into(),
            name: "Ollama Runtime".into(),
            status: if ollama_installed { "installed" } else { "missing" }.into(),
            version: if !ollama_version.is_empty() {
                format!("v{ollama_version}")
            } else if ollama_installed {
                "Installed".into()
            } else {
                "Not installed".into()
            },
            detail: format!(
                "{} | 16K ctx {}",
                models_summary,
                if env_ok { "configured" } else { "pending" }
            ),
        },
        ComponentInventoryItem {
            id: "tor".into(),
            name: "Tor Expert Bundle".into(),
            status: if tor_installed || !tor_version.is_empty() {
                "installed"
            } else {
                "missing"
            }
            .into(),
            version: if !tor_version.is_empty() {
                format!("v{tor_version}")
            } else if tor_installed {
                "Installed".into()
            } else {
                "Not installed".into()
            },
            detail: "SOCKS5h 127.0.0.1:9050 remote DNS".into(),
        },
        ComponentInventoryItem {
            id: "pwsh".into(),
            name: "PowerShell 7 (pwsh)".into(),
            status: if pwsh_installed { "installed" } else { "missing" }.into(),
            version: if !pwsh_version.is_empty() {
                format!("v{pwsh_version}")
            } else if pwsh_installed {
                "Installed".into()
            } else {
                "Not installed".into()
            },
            detail: "Default shell for installer & agent tools".into(),
        },
        ComponentInventoryItem {
            id: "cve".into(),
            name: "Local CVE + KEV DB".into(),
            status: if cve_count > 0 { "installed" } else { "missing" }.into(),
            version: if cve_count > 0 {
                format!("{cve_count} CVEs")
            } else {
                "0 CVEs".into()
            },
            detail: "Offline CISA KEV + NVD + CIRCL + OSV index".into(),
        },
        ComponentInventoryItem {
            id: "state".into(),
            name: "User Data & Profile".into(),
            status: if state_preserved { "preserved" } else { "new" }.into(),
            version: if state_json.is_file() {
                format!("{state_size_kb} KB state.json")
            } else if state_preserved {
                "state/ preserved".into()
            } else {
                "Clean setup".into()
            },
            detail: "Never overwritten; pre-update backups saved in backups/".into(),
        },
    ];

    let mut st = shared.ui_state.lock().unwrap();
    st.feed_url = feed;
    st.installed_version = installed_ver;
    st.latest_version = latest_ver;
    st.latest_sha256 = latest_sha;
    st.mode = mode;
    st.mode_label = mode.label().to_string();
    st.gpu_name = gpu_name;
    st.gpu_vram_gb = gpu_vram_gb;
    st.fast_model = rec.fast_model;
    st.heavy_model = rec.heavy_model;
    st.ollama_installed = ollama_installed;
    st.ollama_version = ollama_version;
    st.installed_models = installed_models;
    st.tor_installed = tor_installed || !tor_version.is_empty();
    st.tor_version = tor_version;
    st.cve_count = cve_count;
    st.state_preserved = state_preserved;
    st.components = components;
    if !st.running {
        st.stage_message = match mode {
            InstallMode::FreshInstall => "Ready for fresh installation".into(),
            InstallMode::UpdateAvailable => format!(
                "Update v{} ready to download and verify (existing state/ preserved)",
                st.latest_version.as_deref().unwrap_or("")
            ),
            InstallMode::UpToDate => "Core is up to date; click to verify prereqs or repair".into(),
        };
    }
    drop(st);
    shared.probe_done.store(true, AtomicOrdering::Release);
    shared.request_repaint();
}

pub(crate) async fn run_unified_pipeline(shared: Arc<SharedState>, opts: RunOptions) -> Result<(), String> {
    {
        let mut st = shared.ui_state.lock().unwrap();
        st.running = true;
        st.done_ok = false;
        st.pct = 3;
        st.steps = default_steps();
        st.stage_message = "Starting unified installer and updater...".into();
    }
    fs::create_dir_all(&shared.install_dir)
        .map_err(|e| format!("Failed creating {}: {e}", shared.install_dir.display()))?;
    fs::create_dir_all(shared.install_dir.join("state"))
        .map_err(|e| format!("Failed creating state dir: {e}"))?;

    let mut backup_dir: Option<PathBuf> = None;

    // 1. Core package install/update
    if opts.install_core {
        shared.set_step("core", "active", "FETCHING FEED");
        shared.log(format!("Checking release feed: {}", opts.feed_url));
        let manifest = fetch_latest_manifest(&opts.feed_url).await?;
        let asset = pick_preferred_asset(&manifest)
            .ok_or_else(|| "No win64 zip asset found in release manifest".to_string())?
            .clone();

        {
            let mut st = shared.ui_state.lock().unwrap();
            st.latest_version = Some(manifest.version.clone());
            if !asset.sha256.trim().is_empty() {
                st.latest_sha256 = asset.sha256.trim().to_string();
            }
        }

        let updater_dir = shared.install_dir.join("state").join("updater");
        let dl_dir = updater_dir.join("downloads");
        fs::create_dir_all(&dl_dir).map_err(|e| e.to_string())?;
        let staged_zip = dl_dir.join(&asset.name);

        shared.set_step("core", "active", "DOWNLOADING");
        shared.log(format!("Downloading {}...", asset.name));
        download_asset_with_progress(&asset.url, &staged_zip, &shared).await?;

        let mut expected_sha = asset.sha256.trim().to_string();
        if expected_sha.is_empty() {
            if let Some(sums) = manifest.assets.iter().find(|a| a.name == "SHA256SUMS.txt") {
                if let Ok(sums_raw) = fetch_text_for_sums(&sums.url).await {
                    if let Some(parsed) = parse_sha256sums_for_asset(&sums_raw, &asset.name) {
                        expected_sha = parsed;
                    }
                }
            }
        }
        if !expected_sha.is_empty() {
            shared.ui_state.lock().unwrap().latest_sha256 = expected_sha.clone();
        }
        let is_http = asset.url.starts_with("http://") || asset.url.starts_with("https://");
        if is_http && expected_sha.is_empty() {
            let _ = fs::remove_file(&staged_zip);
            shared.set_step("core", "error", "NO SHA256");
            return Err("Missing SHA-256 verification hash for release archive".into());
        }

        shared.set_step("core", "active", "VERIFYING");
        if let Err(e) = verify_staged_asset(&staged_zip, &expected_sha, None) {
            let _ = fs::remove_file(&staged_zip);
            shared.set_step("core", "error", "HASH FAIL");
            return Err(e);
        }
        shared.log(format!("SHA-256 verified OK for {}", asset.name));

        // Snapshot backup if replacing an existing installation (never touch state/ or stalwart-window.exe)
        stop_running_server_only();
        let existing_exe = shared.install_dir.join("stalwart-rust-server.exe");
        let existing_ui = shared.install_dir.join("corset-ui");
        if existing_exe.is_file() || existing_ui.is_dir() {
            let stamp = Local::now().format("%Y%m%d-%H%M%S").to_string();
            let bdir = shared
                .install_dir
                .join("backups")
                .join(format!("pre-update-{stamp}"));
            let _ = fs::create_dir_all(&bdir);
            if existing_exe.is_file() {
                let _ = fs::copy(&existing_exe, bdir.join("stalwart-rust-server.exe"));
            }
            if existing_ui.is_dir() {
                let _ = copy_dir_recursive(&existing_ui, &bdir.join("corset-ui"));
            }
            backup_dir = Some(bdir);
            shared.log("Backed up existing binary and UI before swapping.");
        }

        shared.set_step("core", "active", "EXTRACTING");
        let stage_dir = updater_dir.join("staging");
        let zip_clone = staged_zip.clone();
        let stage_clone = stage_dir.clone();
        let ext_res = tokio::task::spawn_blocking(move || extract_zip_archive(&zip_clone, &stage_clone))
            .await
            .map_err(|e| format!("Archive extraction join failed: {e}"))?;
        if let Err(e) = ext_res {
            shared.set_step("core", "error", "EXTRACT FAIL");
            return Err(format!("Archive extraction failed: {e}"));
        }

        // Assert core files actually extracted before overwriting anything.
        let src_server = stage_dir.join("stalwart-rust-server.exe");
        let src_ui_index = stage_dir.join("corset-ui").join("index.html");
        if !src_server.is_file() || !src_ui_index.is_file() {
            shared.set_step("core", "error", "BAD ARCHIVE");
            return Err(format!(
                "Extracted archive is missing core payload in {}",
                stage_dir.display()
            ));
        }

        // Copy core executables, assets, and folders cleanly without touching state/
        let dst_server = shared.install_dir.join("stalwart-rust-server.exe");
        let mut copied = false;
        for _ in 0..8 {
            if fs::copy(&src_server, &dst_server).is_ok() {
                copied = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        if !copied {
            shared.set_step("core", "error", "LOCKED EXE");
            return Err("Could not overwrite stalwart-rust-server.exe".into());
        }
        let installed_server_mb = fs::metadata(&dst_server)
            .map(|m| (m.len() as f64) / (1024.0 * 1024.0))
            .unwrap_or(0.0);
        for sub in ["corset-ui", "skills", "config"] {
            let s = stage_dir.join(sub);
            if s.is_dir() {
                copy_dir_recursive(&s, &shared.install_dir.join(sub))?;
            }
        }
        shared.log(format!(
            "Installed stalwart-rust-server.exe ({installed_server_mb:.1} MB) and corset-ui/."
        ));
        for extra in [
            "stalwart-window.exe",
            "WebView2Loader.dll",
            "Microsoft.Web.WebView2.Core.dll",
            "Microsoft.Web.WebView2.WinForms.dll",
            "corset-v2.ico",
            "stalwart-v2.ico",
            "stalwart-corset.ico",
            "corset.ico",
            "stalwart.ico",
        ] {
            let s = stage_dir.join(extra);
            if s.is_file() {
                let _ = fs::copy(&s, shared.install_dir.join(extra));
            }
        }

        // Persist self as Stalwart-Corset-Updater.exe in install_dir (rename-away if locked by running tray)
        let src_upd = stage_dir.join("Stalwart-Corset-Updater.exe");
        let dst_self = shared.install_dir.join("Stalwart-Corset-Updater.exe");
        if src_upd.is_file() {
            let old_backup = shared.install_dir.join("Stalwart-Corset-Updater.exe.old");
            let _ = fs::remove_file(&old_backup);
            let renamed = if dst_self.is_file() {
                fs::rename(&dst_self, &old_backup).is_ok()
            } else {
                false
            };
            if let Err(e) = fs::copy(&src_upd, &dst_self) {
                if renamed {
                    let _ = fs::rename(&old_backup, &dst_self);
                }
                shared.log(format!("Note: could not swap Stalwart-Corset-Updater.exe ({e})"));
            } else if renamed {
                shared.log("Updated Stalwart-Corset-Updater.exe in place (old binary queued for cleanup).");
            }
        } else if let Ok(cur_exe) = std::env::current_exe() {
            if cur_exe != dst_self && !dst_self.is_file() {
                let _ = fs::copy(&cur_exe, &dst_self);
            }
        }

        // Save installed version state
        let settings = UpdaterSettings {
            current_version: manifest.version.clone(),
            channel: manifest.channel.clone(),
            feed_url: opts.feed_url.clone(),
            auto_check: true,
            etag: None,
            pinned_thumbprint: None,
            last_checked: Some(chrono::Utc::now()),
        };
        let _ = fs::create_dir_all(&updater_dir);
        if let Ok(raw) = serde_json::to_string_pretty(&settings) {
            let _ = fs::write(updater_dir.join("installed.json"), raw);
        }

        {
            let mut st = shared.ui_state.lock().unwrap();
            st.installed_version = Some(manifest.version.clone());
            if let Some(comp) = st.components.iter_mut().find(|c| c.id == "core") {
                comp.status = "installed".into();
                comp.version = format!("v{}", manifest.version);
                comp.detail = format!("stalwart-rust-server.exe ({installed_server_mb:.1} MB)");
            }
            st.pct = 32;
            st.stage_message = format!("Installed Stalwart Corset v{}", manifest.version);
        }
        shared.set_step("core", "done", format!("v{}", manifest.version));
    } else {
        shared.set_step("core", "done", "SKIPPED");
    }

    // 2 & 3. Prerequisites: Ollama + GPU-tiered models + Tor + CVE database
    if opts.install_prereqs || opts.install_tor_cve {
        shared.set_step(
            "prereqs",
            if opts.install_prereqs { "active" } else { "done" },
            if opts.install_prereqs { "RUNNING" } else { "SKIPPED" },
        );
        shared.set_step(
            "tor_cve",
            if opts.install_tor_cve { "active" } else { "pending" },
            if opts.install_tor_cve { "QUEUED" } else { "SKIPPED" },
        );
        shared.log("Running prerequisite setup (GPU tier, Ollama, models, Tor, CVE DB)...");

        let ollama = OllamaClient::new(DEFAULT_OLLAMA_URL).map_err(|e| e.to_string())?;
        let cve_db = CveDatabase::new(&shared.install_dir);
        let privacy = PrivacyManager::new(&shared.install_dir);
        let setup_prog = Arc::new(Mutex::new(SetupLiveProgress::default()));

        let poll_prog = Arc::clone(&setup_prog);
        let poll_shared = Arc::clone(&shared);
        let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_ref = Arc::clone(&stop_flag);
        let fwd_handle = tokio::spawn(async move {
            let mut last_step_count = 0usize;
            while !stop_ref.load(std::sync::atomic::Ordering::Relaxed) {
                let snap = poll_prog.lock().unwrap().clone();
                if snap.steps.len() > last_step_count {
                    for s in &snap.steps[last_step_count..] {
                        poll_shared.log(s.clone());
                    }
                    last_step_count = snap.steps.len();
                }
                {
                    let mut st = poll_shared.ui_state.lock().unwrap();
                    if !snap.current_stage.is_empty() {
                        st.stage_message = snap.current_stage.clone();
                    }
                    if snap.pull_pct > 0 {
                        st.pct = 35 + ((snap.pull_pct as u8) * 40 / 100);
                    }
                }
                tokio::time::sleep(Duration::from_millis(450)).await;
            }
        });

        let setup_res = run_setup(
            opts.install_prereqs,
            opts.install_prereqs,
            opts.install_tor_cve,
            &ollama,
            &cve_db,
            Some(&privacy),
            &shared.install_dir,
            Arc::clone(&setup_prog),
            "rust",
            "Native Rust Engine",
        )
        .await;

        stop_flag.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = fwd_handle.await;

        match setup_res {
            Ok(rep) => {
                for w in &rep.warnings {
                    shared.log(format!("Warning: {w}"));
                }
                shared.set_step("prereqs", "done", "READY");
                if opts.install_tor_cve {
                    shared.set_step("tor_cve", "done", format!("{} CVEs", rep.status.cve_db_count));
                }
            }
            Err(e) => {
                shared.log(format!("Prerequisite setup warning: {e}"));
                shared.set_step("prereqs", "error", "WARN");
                if opts.install_tor_cve {
                    shared.set_step("tor_cve", "error", "WARN");
                }
            }
        }
    } else {
        shared.set_step("prereqs", "done", "SKIPPED");
        shared.set_step("tor_cve", "done", "SKIPPED");
    }

    // 4. Register Desktop/Start Menu shortcuts and logon autostart (Scheduled Task or Startup fallback)
    if opts.register_shortcuts {
        shared.set_step("shortcuts", "active", "REGISTERING");
        shared.ui_state.lock().unwrap().pct = 84;
        match register_windows_shortcuts_and_task(&shared.install_dir, shared.port).await {
            Ok(mode_tag) => {
                if mode_tag == "STARTUP" {
                    shared.log("Created Desktop/Start Menu shortcuts + Startup folder autostart (non-admin mode).");
                } else {
                    shared.log("Registered logon task FalconTechnixStalwartCorset and Desktop/Start Menu shortcuts.");
                }
                shared.set_step("shortcuts", "done", mode_tag);
            }
            Err(e) => {
                shared.log(format!("Shortcut registration warning: {e}"));
                shared.set_step("shortcuts", "error", "WARN");
            }
        }
    } else {
        shared.set_step("shortcuts", "done", "SKIPPED");
    }

    // 5. Start background service & verify /api/status (rollback if core update broke startup)
    shared.set_step("verify", "active", "STARTING");
    shared.ui_state.lock().unwrap().pct = 92;
    start_server_service(&shared.install_dir, shared.port);
    let health_ver = wait_for_local_health(shared.port, 30).await;

    if let Some(reported_ver) = health_ver {
        let _ = trigger_local_ui_reload(shared.port).await;
        shared.set_step("verify", "done", "ONLINE");
        {
            let mut st = shared.ui_state.lock().unwrap();
            st.running = false;
            st.done_ok = true;
            st.pct = 100;
            st.mode = InstallMode::UpToDate;
            st.mode_label = "COMPLETE".into();
            st.stage_message = "Stalwart Corset is installed, updated, and running.".into();
        }
        shared.log(format!(
            "Health check passed on http://127.0.0.1:{}/api/status ({reported_ver}).",
            shared.port
        ));
        let tray_hwnd = shared.tray_hwnd.load(AtomicOrdering::Relaxed);
        if tray_hwnd != 0 {
            tray::notify_balloon_hwnd(
                tray_hwnd,
                "Stalwart Corset Ready",
                &format!("Installed & verified ({reported_ver}). Launcher remains active in your system tray."),
            );
        }
        if opts.launch_after {
            launch_installed_corset(&shared.install_dir, shared.port);
        }
        Ok(())
    } else if let Some(bdir) = backup_dir {
        shared.log("Health check failed; rolling back to previous binary & UI...");
        stop_running_server_only();
        let bak_exe = bdir.join("stalwart-rust-server.exe");
        if bak_exe.is_file() {
            let _ = fs::copy(&bak_exe, shared.install_dir.join("stalwart-rust-server.exe"));
        }
        let bak_ui = bdir.join("corset-ui");
        if bak_ui.is_dir() {
            let _ = copy_dir_recursive(&bak_ui, &shared.install_dir.join("corset-ui"));
        }
        start_server_service(&shared.install_dir, shared.port);
        shared.set_step("verify", "error", "ROLLED BACK");
        let mut st = shared.ui_state.lock().unwrap();
        st.running = false;
        st.stage_message = "Update failed health check and was rolled back.".into();
        Err("Update failed /api/status health check and rolled back cleanly".into())
    } else {
        shared.set_step("verify", "done", "INSTALLED");
        let mut st = shared.ui_state.lock().unwrap();
        st.running = false;
        st.done_ok = true;
        st.pct = 100;
        st.stage_message = "Files installed; open Stalwart Corset shortcut to start.".into();
        Ok(())
    }
}

async fn download_asset_with_progress(
    url: &str,
    dst: &Path,
    shared: &Arc<SharedState>,
) -> Result<(), String> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        fs::copy(url, dst).map_err(|e| format!("Copy {url} failed: {e}"))?;
        return Ok(());
    }
    let client = Client::builder()
        .user_agent("StalwartCorset-Updater/2.5")
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("Download HTTP {}", resp.status()));
    }
    let total = resp.content_length().unwrap_or(0);
    let mut stream = resp.bytes_stream();
    let mut file = tokio::fs::File::create(dst).await.map_err(|e| e.to_string())?;
    use futures_util::StreamExt;
    use tokio::io::AsyncWriteExt;
    let mut downloaded: u64 = 0;
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| e.to_string())?;
        file.write_all(&bytes).await.map_err(|e| e.to_string())?;
        downloaded += bytes.len() as u64;
        if total > 0 {
            let pct = ((downloaded as f64 / total as f64) * 24.0).round() as u8;
            shared.ui_state.lock().unwrap().pct = 5 + pct;
        }
    }
    file.flush().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn fetch_text_for_sums(url: &str) -> Result<String, String> {
    if url.starts_with("http://") || url.starts_with("https://") {
        let client = Client::builder()
            .user_agent("StalwartCorset-Updater/2.5")
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| e.to_string())?;
        let resp = client.get(url).send().await.map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status()));
        }
        resp.text().await.map_err(|e| e.to_string())
    } else {
        fs::read_to_string(url).map_err(|e| e.to_string())
    }
}

fn stop_running_server_only() {
    let mut cmd = Command::new("powershell.exe");
    cmd.args([
        "-NoProfile",
        "-Command",
        "Stop-ScheduledTask -TaskName 'FalconTechnixStalwartCorset' -ErrorAction SilentlyContinue; Stop-Process -Name 'stalwart-rust-server','stalwart-server' -Force -ErrorAction SilentlyContinue",
    ]);
    configure_hidden_std(&mut cmd);
    let _ = cmd.output();
}

async fn register_windows_shortcuts_and_task(
    install_dir: &Path,
    port: u16,
) -> Result<&'static str, String> {
    #[cfg(not(windows))]
    {
        let _ = (install_dir, port);
        return Ok("SKIPPED");
    }
    #[cfg(windows)]
    {
        let dir_esc = install_dir.to_string_lossy().replace('\'', "''");
        let ps = format!(
            r#"$ErrorActionPreference='Stop';
$dir = '{dir_esc}';
$uiDir = Join-Path $dir 'corset-ui';
$srvExe = Join-Path $dir 'stalwart-rust-server.exe';
$winExe = Join-Path $dir 'stalwart-window.exe';
$updExe = Join-Path $dir 'Stalwart-Corset-Updater.exe';
$taskArg = "--corset --headless --port {port} --ui-dir `"$uiDir`" --workspace `"$dir`"";
$desktop = [Environment]::GetFolderPath('Desktop');
$startMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs';
$startupDir = Join-Path $startMenu 'Startup';
$wsh = New-Object -ComObject WScript.Shell;
$appUrl = "http://127.0.0.1:{port}/?view=agent&onboarding=1";
$ico = @((Join-Path $dir 'corset-v2.ico'),(Join-Path $dir 'stalwart-corset.ico'),(Join-Path $dir 'corset.ico')) | Where-Object {{ Test-Path $_ }} | Select-Object -First 1;
foreach ($d in @($desktop, $startMenu)) {{
  if (-not (Test-Path $d)) {{ continue }}
  $lnk = $wsh.CreateShortcut((Join-Path $d 'Stalwart Corset.lnk'));
  if (Test-Path $winExe) {{ $lnk.TargetPath = $winExe; $lnk.Arguments = $appUrl }}
  else {{ $lnk.TargetPath = $srvExe; $lnk.Arguments = "--launch-window --port {port} --ui-dir `"$uiDir`" --workspace `"$dir`"" }}
  $lnk.WorkingDirectory = $dir;
  if ($ico) {{ $lnk.IconLocation = "$ico,0" }}
  $lnk.Save();
}}
if (Test-Path $updExe) {{
  if (Test-Path $startMenu) {{
    $ulnk = $wsh.CreateShortcut((Join-Path $startMenu 'Stalwart Corset Updater.lnk'));
    $ulnk.TargetPath = $updExe;
    $ulnk.WorkingDirectory = $dir;
    if ($ico) {{ $ulnk.IconLocation = "$ico,0" }}
    $ulnk.Save();
  }}
  New-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'StalwartCorsetUpdater' -Value "`"$updExe`" --tray" -PropertyType String -Force | Out-Null;
}}
$startupLnk = Join-Path $startupDir 'Stalwart Corset Background.lnk';
try {{
  $act = New-ScheduledTaskAction -Execute $srvExe -Argument $taskArg -WorkingDirectory $dir;
  $trig = New-ScheduledTaskTrigger -AtLogOn;
  $sett = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero);
  Register-ScheduledTask -TaskName 'FalconTechnixStalwartCorset' -Action $act -Trigger $trig -Settings $sett -Description 'Stalwart Corset Native Rust Engine' -Force | Out-Null;
  Remove-Item $startupLnk -Force -ErrorAction SilentlyContinue;
  Write-Output 'AUTOSTART=TASK';
}} catch {{
  if (-not (Test-Path $startupDir)) {{ New-Item -ItemType Directory -Force -Path $startupDir | Out-Null }}
  $slnk = $wsh.CreateShortcut($startupLnk);
  $slnk.TargetPath = $srvExe;
  $slnk.Arguments = $taskArg;
  $slnk.WorkingDirectory = $dir;
  $slnk.WindowStyle = 7;
  if ($ico) {{ $slnk.IconLocation = "$ico,0" }}
  $slnk.Save();
  Write-Output 'AUTOSTART=STARTUP';
}}"#
        );
        let (ok, out) = run_hidden_command(
            "powershell.exe",
            &["-NoProfile", "-Command", &ps],
            None,
            Duration::from_secs(15),
        )
        .await
        .map_err(|e| e.to_string())?;
        if !ok {
            return Err(out);
        }
        if out.contains("AUTOSTART=STARTUP") {
            Ok("STARTUP")
        } else {
            Ok("TASK OK")
        }
    }
}

fn start_server_service(install_dir: &Path, port: u16) {
    let srv_exe = install_dir.join("stalwart-rust-server.exe");
    let ui_dir = install_dir.join("corset-ui");
    if !srv_exe.is_file() {
        return;
    }
    let mut cmd = Command::new(&srv_exe);
    cmd.args([
        "--corset",
        "--headless",
        "--port",
        &port.to_string(),
        "--ui-dir",
        &ui_dir.to_string_lossy(),
        "--workspace",
        &install_dir.to_string_lossy(),
    ]);
    cmd.current_dir(install_dir);
    configure_hidden_std(&mut cmd);
    let _ = cmd.spawn();
}

async fn wait_for_local_health(port: u16, attempts: usize) -> Option<String> {
    let Ok(client) = Client::builder().timeout(Duration::from_secs(2)).build() else {
        return None;
    };
    let url = format!("http://127.0.0.1:{port}/api/status");
    for _ in 0..attempts {
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status().is_success() {
                if let Ok(v) = resp.json::<serde_json::Value>().await {
                    if let Some(ver) = v.get("version").and_then(|x| x.as_str()) {
                        return Some(format!("v{ver}"));
                    }
                }
                return Some("online".into());
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    None
}

async fn trigger_local_ui_reload(port: u16) -> Result<(), String> {
    let client = Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .map_err(|e| e.to_string())?;
    let _ = client
        .post(format!("http://127.0.0.1:{port}/api/corset/ui/reload"))
        .send()
        .await;
    Ok(())
}

pub(crate) fn launch_installed_corset(install_dir: &Path, port: u16) {
    let app_url = format!("http://127.0.0.1:{port}/?view=agent&onboarding=1");
    let win_exe = install_dir.join("stalwart-window.exe");
    if win_exe.is_file() {
        #[cfg(windows)]
        {
            // Clear any stale window holding the single-instance mutex (e.g. an earlier failed launch).
            let mut stop_cmd = Command::new("powershell.exe");
            stop_cmd.args([
                "-NoProfile",
                "-Command",
                "Stop-Process -Name 'stalwart-window' -Force -ErrorAction SilentlyContinue",
            ]);
            configure_hidden_std(&mut stop_cmd);
            let _ = stop_cmd.output();
            std::thread::sleep(Duration::from_millis(250));
        }
        let _ = Command::new(&win_exe)
            .arg(&app_url)
            .current_dir(install_dir)
            .spawn();
        return;
    }
    #[cfg(windows)]
    {
        let mut fallback = Command::new("cmd.exe");
        fallback.args(["/C", "start", "", &app_url]);
        configure_hidden_std(&mut fallback);
        let _ = fallback.spawn();
    }
}

pub(crate) fn clean_install_dir(
    install_dir: &Path,
    wipe_user_data: bool,
    self_exe: Option<&Path>,
) -> Result<(usize, usize), String> {
    if !install_dir.exists() {
        return Ok((0, 0));
    }
    let self_norm = self_exe.map(|p| {
        fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .to_string_lossy()
            .to_ascii_lowercase()
    });
    let is_self = |path: &Path| -> bool {
        let Some(ref me) = self_norm else {
            return false;
        };
        let cand = fs::canonicalize(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .to_string_lossy()
            .to_ascii_lowercase();
        &cand == me
    };

    let mut files_removed = 0usize;
    let mut dirs_removed = 0usize;

    // Always clear updater metadata & staging caches so a fresh/clean state is reflected accurately.
    let updater_dir = install_dir.join("state").join("updater");
    if updater_dir.is_dir() {
        for f in ["installed.json", "self-update.txt", "self-update-done.txt", "releases.json"] {
            let p = updater_dir.join(f);
            if p.is_file() && fs::remove_file(&p).is_ok() {
                files_removed += 1;
            }
        }
        for sub in ["staging", "downloads", "update-helper"] {
            let d = updater_dir.join(sub);
            if d.is_dir() && fs::remove_dir_all(&d).is_ok() {
                dirs_removed += 1;
            }
        }
    }

    let entries = fs::read_dir(install_dir)
        .map_err(|e| format!("Failed reading {}: {e}", install_dir.display()))?;
    for ent in entries.flatten() {
        let path = ent.path();
        let name = ent.file_name().to_string_lossy().to_string();
        if !wipe_user_data && (name.eq_ignore_ascii_case("state") || name.eq_ignore_ascii_case("backups")) {
            continue;
        }
        if is_self(&path) {
            continue;
        }
        if path.is_dir() {
            match fs::remove_dir_all(&path) {
                Ok(()) => dirs_removed += 1,
                Err(e) => return Err(format!("Failed removing {}: {e}", path.display())),
            }
        } else {
            match fs::remove_file(&path) {
                Ok(()) => files_removed += 1,
                Err(e) => return Err(format!("Failed removing {}: {e}", path.display())),
            }
        }
    }

    if wipe_user_data {
        let empty = fs::read_dir(install_dir)
            .map(|mut it| it.next().is_none())
            .unwrap_or(false);
        if empty && fs::remove_dir(install_dir).is_ok() {
            dirs_removed += 1;
        }
    }

    Ok((files_removed, dirs_removed))
}

async fn stop_and_remove_windows_integration(install_dir: &Path) -> Result<(), String> {
    #[cfg(not(windows))]
    {
        let _ = install_dir;
        return Ok(());
    }
    #[cfg(windows)]
    {
        let dir_esc = install_dir.to_string_lossy().replace('\'', "''");
        let ps = format!(
            r#"$ErrorActionPreference='SilentlyContinue';
$dir = '{dir_esc}';
Stop-ScheduledTask -TaskName 'FalconTechnixStalwartCorset';
Unregister-ScheduledTask -TaskName 'FalconTechnixStalwartCorset' -Confirm:$false;
Stop-Process -Name 'stalwart-rust-server','stalwart-server','stalwart-window' -Force;
Get-Process -Name 'tor' | Where-Object {{ $_.Path -and $_.Path.StartsWith($dir, [System.StringComparison]::OrdinalIgnoreCase) }} | Stop-Process -Force;
Start-Sleep -Milliseconds 350;
$desktop = [Environment]::GetFolderPath('Desktop');
$startMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs';
$startupDir = Join-Path $startMenu 'Startup';
foreach ($lnk in @(
  (Join-Path $desktop 'Stalwart Corset.lnk'),
  (Join-Path $startMenu 'Stalwart Corset.lnk'),
  (Join-Path $startMenu 'Stalwart Corset Updater.lnk'),
  (Join-Path $startupDir 'Stalwart Corset Background.lnk')
)) {{
  if (Test-Path $lnk) {{ Remove-Item $lnk -Force }}
}}
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'FalconTechnixStalwartService' -ErrorAction SilentlyContinue;
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'StalwartCorsetUpdater' -ErrorAction SilentlyContinue;
Write-Output 'CLEAN_STOP_OK';"#
        );
        let (ok, out) = run_hidden_command(
            "powershell.exe",
            &["-NoProfile", "-Command", &ps],
            None,
            Duration::from_secs(20),
        )
        .await
        .map_err(|e| format!("Failed cleaning Windows shortcuts/task: {e}"))?;
        if !ok && !out.contains("CLEAN_STOP_OK") {
            return Err(out);
        }
        Ok(())
    }
}

pub(crate) async fn run_uninstall(
    shared: Arc<SharedState>,
    mode: UninstallMode,
    feed_override: Option<String>,
    keep_running_flag: bool,
) -> Result<(), String> {
    let wipe = mode == UninstallMode::WipeAll;
    {
        let mut st = shared.ui_state.lock().unwrap();
        st.running = true;
        st.done_ok = false;
        st.pct = 12;
        st.mode_label = if wipe {
            "WIPING INSTALL".into()
        } else {
            "UNINSTALLING".into()
        };
        st.stage_message = if wipe {
            "Stopping services and wiping install + state/..."
        } else {
            "Stopping services and removing binaries (preserving state/)..."
        }
        .into();
    }
    shared.request_repaint();

    shared.log(if wipe {
        "Starting full clean uninstall (binaries + shortcuts + state/ + backups/)..."
    } else {
        "Starting uninstall (removing binaries + shortcuts; keeping state/ and backups/)..."
    });

    stop_and_remove_windows_integration(&shared.install_dir).await?;
    shared.log("Stopped running Stalwart processes and removed tasks/shortcuts.");
    {
        shared.ui_state.lock().unwrap().pct = 45;
    }
    shared.request_repaint();

    let self_exe = std::env::current_exe().ok();
    let dir_clone = shared.install_dir.clone();
    let (files_rm, dirs_rm) = tokio::task::spawn_blocking(move || {
        clean_install_dir(&dir_clone, wipe, self_exe.as_deref())
    })
    .await
    .map_err(|e| format!("Uninstall worker join error: {e}"))??;

    shared.log(format!(
        "Cleaned install directory ({files_rm} files, {dirs_rm} folders removed{}).",
        if wipe { ", user data wiped" } else { ", state/ preserved" }
    ));

    if !keep_running_flag {
        probe_environment(&shared, feed_override.as_deref()).await;
        let mut st = shared.ui_state.lock().unwrap();
        st.running = false;
        st.done_ok = false;
        st.pct = 100;
        st.mode_label = "UNINSTALLED".into();
        st.stage_message = if wipe {
            "Stalwart Corset uninstalled completely (all data wiped).".into()
        } else {
            "Stalwart Corset uninstalled cleanly (state/ and backups/ preserved).".into()
        };
        drop(st);
        shared.request_repaint();
    } else {
        shared.ui_state.lock().unwrap().pct = 15;
        shared.request_repaint();
    }

    Ok(())
}

pub(crate) async fn run_reinstall_pipeline(
    shared: Arc<SharedState>,
    wipe_user_data: bool,
    opts: RunOptions,
) -> Result<(), String> {
    let mode = if wipe_user_data {
        UninstallMode::WipeAll
    } else {
        UninstallMode::KeepData
    };
    run_uninstall(Arc::clone(&shared), mode, Some(opts.feed_url.clone()), true).await?;
    let res = run_unified_pipeline(Arc::clone(&shared), opts.clone()).await;
    if res.is_ok() {
        let feed_opt = if opts.feed_url.trim().is_empty() {
            None
        } else {
            Some(opts.feed_url.as_str())
        };
        probe_environment(&shared, feed_opt).await;
        let mut st = shared.ui_state.lock().unwrap();
        st.done_ok = true;
        st.pct = 100;
        st.mode_label = "COMPLETE".into();
        st.stage_message = "Reinstall complete; Stalwart Corset is running.".into();
        drop(st);
        shared.request_repaint();
    } else if let Err(ref e) = res {
        let mut st = shared.ui_state.lock().unwrap();
        st.running = false;
        st.stage_message = format!("Reinstall failed: {e}");
        drop(st);
        shared.request_repaint();
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_mode_classification_works() {
        assert_eq!(
            determine_install_mode(None, Some("2.5.3")),
            InstallMode::FreshInstall
        );
        assert_eq!(
            determine_install_mode(Some("2.5.2"), Some("2.5.3")),
            InstallMode::UpdateAvailable
        );
        assert_eq!(
            determine_install_mode(Some("2.5.3"), Some("2.5.3")),
            InstallMode::UpToDate
        );
        assert_eq!(
            determine_install_mode(Some("installed"), Some("2.5.3")),
            InstallMode::UpdateAvailable
        );
    }

    #[test]
    fn cli_flags_parse_cleanly() {
        let cli = Cli::try_parse_from([
            "stalwart-updater",
            "--install",
            "--no-launch",
            "--tray",
            "--feed-url",
            "https://example.test/releases.json",
        ])
        .unwrap();
        assert!(cli.install);
        assert!(cli.no_launch);
        assert!(cli.tray);
        assert!(!cli.verify_tray);
        assert_eq!(
            cli.feed_url.as_deref(),
            Some("https://example.test/releases.json")
        );

        let v = Cli::try_parse_from(["stalwart-updater", "--verify-tray"]).unwrap();
        assert!(v.verify_tray);
    }

    #[test]
    fn parse_prereq_versions_and_models() {
        assert_eq!(parse_ollama_version("ollama version is 0.6.8\n"), "0.6.8");
        assert_eq!(parse_tor_version("Tor version 0.4.8.13.\n"), "0.4.8.13");
        assert_eq!(parse_pwsh_version("PowerShell 7.5.0\n"), "7.5.0");
        let list_out = "NAME                                  ID              SIZE      MODIFIED\nhf.co/TrevorJS/gemma-4-12B:Q4_K_M     abc123          7.4 GB    2 days ago\nhf.co/bartowski/Qwen3.8-27B:Q4_K_M    def456          16.8 GB   2 days ago\n";
        let mods = parse_ollama_list_models(list_out);
        assert_eq!(mods.len(), 2);
        assert_eq!(mods[0], "hf.co/TrevorJS/gemma-4-12B:Q4_K_M");
    }

    #[test]
    fn clean_install_dir_keep_data_preserves_state_and_backups() {
        let root = std::env::temp_dir().join(format!("st_uninst_keep_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("corset-ui")).unwrap();
        fs::create_dir_all(root.join("state").join("corset")).unwrap();
        fs::create_dir_all(root.join("state").join("updater").join("staging")).unwrap();
        fs::create_dir_all(root.join("backups").join("pre-1")).unwrap();
        fs::write(root.join("stalwart-rust-server.exe"), b"exe").unwrap();
        fs::write(root.join("corset-ui").join("index.html"), b"ui").unwrap();
        fs::write(root.join("state").join("corset").join("state.json"), b"{\"keep\":true}").unwrap();
        fs::write(root.join("state").join("updater").join("installed.json"), b"{\"v\":\"2.5.7\"}").unwrap();
        fs::write(root.join("backups").join("pre-1").join("old.exe"), b"bak").unwrap();

        let (f_rm, d_rm) = clean_install_dir(&root, false, None).unwrap();
        assert!(f_rm >= 2);
        assert!(d_rm >= 2);
        assert!(!root.join("stalwart-rust-server.exe").exists());
        assert!(!root.join("corset-ui").exists());
        assert!(!root.join("state").join("updater").join("installed.json").exists());
        assert!(!root.join("state").join("updater").join("staging").exists());
        assert_eq!(
            fs::read_to_string(root.join("state").join("corset").join("state.json")).unwrap(),
            "{\"keep\":true}"
        );
        assert!(root.join("backups").join("pre-1").join("old.exe").is_file());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn clean_install_dir_wipe_all_removes_state_and_backups() {
        let root = std::env::temp_dir().join(format!("st_uninst_wipe_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("state").join("corset")).unwrap();
        fs::create_dir_all(root.join("backups").join("pre-1")).unwrap();
        fs::write(root.join("stalwart-rust-server.exe"), b"exe").unwrap();
        fs::write(root.join("state").join("corset").join("state.json"), b"{\"wipe\":true}").unwrap();
        fs::write(root.join("backups").join("pre-1").join("old.exe"), b"bak").unwrap();

        let (f_rm, d_rm) = clean_install_dir(&root, true, None).unwrap();
        assert!(f_rm >= 1);
        assert!(d_rm >= 2);
        assert!(!root.exists());
    }
}
