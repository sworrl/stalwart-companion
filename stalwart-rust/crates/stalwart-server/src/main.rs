#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use clap::Parser;
use stalwart_core::{run_setup, CVE_SYNC_INTERVAL_SECS, DEFAULT_OLLAMA_URL};
use stalwart_server::routes::build_router;
use stalwart_server::state::{spawn_hidden_window, AppState, ServerConfig};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "stalwart-server", about = "Stalwart Corset native Rust HTTP and SSE backend")]
struct Cli {
    #[arg(long, default_value = "127.0.0.1")]
    host: String,

    #[arg(long, default_value_t = 4174)]
    port: u16,

    #[arg(long, default_value = "../corset-ui")]
    ui_dir: PathBuf,

    #[arg(long, default_value = ".")]
    workspace: PathBuf,

    #[arg(long, default_value = DEFAULT_OLLAMA_URL)]
    ollama_url: String,

    #[arg(long, default_value_t = false)]
    launch_window: bool,

    #[arg(long, default_value_t = false)]
    corset: bool,

    #[arg(long, default_value_t = false)]
    headless: bool,

    #[arg(long, default_value_t = false)]
    setup: bool,

    #[arg(long, default_value_t = false)]
    skip_model_pull: bool,
}

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    if let Some(code) = stalwart_core::maybe_run_apply_update(&raw_args) {
        std::process::exit(code);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to start Tokio runtime");
    rt.block_on(async_main());
}

async fn async_main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let workspace = fs::canonicalize(&cli.workspace).unwrap_or(cli.workspace);
    let ui_dir = fs::canonicalize(&cli.ui_dir).unwrap_or(cli.ui_dir);
    let repo_dir = workspace.clone();

    let config = ServerConfig {
        host: cli.host.clone(),
        port: cli.port,
        ui_dir,
        workspace,
        repo_dir,
        ollama_url: cli.ollama_url,
        launch_window: cli.launch_window,
    };

    let state = AppState::new(config).expect("failed to initialize AppState");

    if cli.setup {
        tracing::info!("Running Stalwart Corset prerequisite setup...");
        match run_setup(
            true,
            !cli.skip_model_pull,
            false,
            &state.ollama,
            &state.cve_db,
            Some(&state.privacy),
            &state.config.repo_dir,
            Arc::clone(&state.setup_progress),
            "rust",
            "Native Rust Engine",
        )
        .await
        {
            Ok(rep) => {
                for step in &rep.steps {
                    println!("[SETUP] {step}");
                }
                for w in &rep.warnings {
                    eprintln!("[WARN] {w}");
                }
                println!("Setup finished (cves={}, ollama_installed={}, models={:?})",
                    rep.status.cve_db_count, rep.status.ollama_installed, rep.status.installed_models);
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("[SETUP ERROR] {e}");
                std::process::exit(1);
            }
        }
    }

    // Self-healing zero-trace transport watchdog: auto-installs/starts Tor on boot and recovers if dropped
    let tor_boot_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut last_online: Option<bool> = None;
        loop {
            if tor_boot_state.privacy.config().auto_tor {
                let st_before = tor_boot_state.privacy.status().await;
                let vpn_up = st_before.proton_vpn.full_tunnel && !st_before.proton_vpn.nextdns_detected;
                let any_up = st_before.tor_running
                    || vpn_up
                    || st_before.i2p_running
                    || !st_before.custom_socks_proxy.trim().is_empty();
                if !any_up || !st_before.tor_running {
                    match tor_boot_state.privacy.auto_heal_transport().await {
                        Ok(res) => {
                            if res.get("healed").and_then(|v| v.as_bool()).unwrap_or(false) {
                                tracing::info!(
                                    "Anon transport auto-healed: {}",
                                    res.get("active_exit_label").and_then(|v| v.as_str()).unwrap_or("ready")
                                );
                            }
                        }
                        Err(e) => {
                            if last_online != Some(false) {
                                tracing::warn!("Anon transport watchdog standby: {e}");
                            }
                        }
                    }
                }
                let st_after = tor_boot_state.privacy.status().await;
                let now_up = st_after.tor_running
                    || (st_after.proton_vpn.full_tunnel && !st_after.proton_vpn.nextdns_detected)
                    || st_after.i2p_running
                    || !st_after.custom_socks_proxy.trim().is_empty();
                if last_online != Some(now_up) {
                    last_online = Some(now_up);
                    let mut val = serde_json::json!(st_after);
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("usenet".into(), serde_json::json!(tor_boot_state.usenet.public_config()));
                    }
                    tor_boot_state.broadcast_event(serde_json::json!({
                        "type": "privacy_status",
                        "status": val,
                    }));
                }
            }
            tokio::time::sleep(Duration::from_secs(20)).await;
        }
    });

    // Background CVE database daemon: initial sync 3s after boot, then every 2 hours (ONLY via Proton VPN / Tor).
    let bg_state = Arc::clone(&state);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(3)).await;
        loop {
            if !bg_state.gamemode.is_active() {
                match bg_state.privacy.resolve_outbound_client(Some("cve_sync")).await {
                    Ok(transport) => match bg_state.cve_db.sync_now_with_client(&transport.client).await {
                        Ok(res) => {
                            tracing::info!(
                                "CVE DB background sync complete ({}): total={} kev={} added_or_updated={}",
                                transport.route_label,
                                res.total_cves,
                                res.kev_count,
                                res.added_or_updated
                            );
                        }
                        Err(e) => {
                            tracing::warn!("CVE DB background sync warning: {e}");
                        }
                    },
                    Err(e) => {
                        tracing::info!("CVE DB background sync paused (fail-closed privacy): {e}");
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(CVE_SYNC_INTERVAL_SECS)).await;
        }
    });

    // Background Self-Evolution loop: pure local AST & telemetry inspection (zero clearnet)
    let evo_state = Arc::clone(&state);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(8)).await;
        loop {
            if !evo_state.gamemode.is_active() && !evo_state.evolution.is_paused() {
                let wd = evo_state.runtime.lock().unwrap().work_dir.clone();
                let snap = evo_state.evolution.step_once(&wd);
                evo_state.broadcast_event(serde_json::json!({ "type": "self_improve", "state": snap }));
            }
            tokio::time::sleep(Duration::from_secs(90)).await;
        }
    });

    // Background Auto-Location & Local OSINT starter: detects location immediately on boot and refreshes every 30 min.
    let osint_state = Arc::clone(&state);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        loop {
            if !osint_state.gamemode.is_active() {
                let _ = stalwart_server::routes::refresh_local_osint(&osint_state, None).await;
            }
            tokio::time::sleep(Duration::from_secs(1800)).await;
        }
    });

    // Background Release Updater check: silent startup check after 5s, then every 6 hours
    let upd_state = Arc::clone(&state);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        loop {
            let auto_on = upd_state.updater.status_snapshot().settings.auto_check;
            if auto_on && !upd_state.gamemode.is_active() {
                if let Ok(st) = upd_state.updater.check_now().await {
                    if st.update_available {
                        upd_state.broadcast_event(serde_json::json!({
                            "type": "updater_status",
                            "updater": st,
                        }));
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(21_600)).await;
        }
    });

    let app = build_router(state);

    let bind_addr: SocketAddr = format!("{}:{}", cli.host, cli.port)
        .parse()
        .expect("invalid host:port");
    let url = format!("http://{bind_addr}");

    tracing::info!("stalwart-server listening on {url}");
    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .expect("failed to bind TCP listener");

    if cli.launch_window {
        let _ = spawn_hidden_window(&url);
    }

    axum::serve(listener, app)
        .await
        .expect("server exited with error");
}
