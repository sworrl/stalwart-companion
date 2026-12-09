use crate::cve_db::CveDatabase;
use crate::error::CoreError;
use crate::ollama::OllamaClient;
use crate::privacy::PrivacyManager;
use crate::process::{configure_hidden_std, detect_pwsh_path, run_hidden_command};
use chrono::Utc;
use futures_util::StreamExt;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use stalwart_gguf::{check_publisher, scan_ollama_store};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

pub const OLLAMA_SETUP_URL: &str = "https://ollama.com/download/OllamaSetup.exe";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelRecommendation {
    pub tier: String,
    pub heavy_model: String,
    pub fast_model: String,
    pub min_context: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetupComponentStatus {
    pub id: String,
    pub label: String,
    pub category: String,
    pub status: String, // "ready" | "active" | "queued" | "missing" | "optional"
    pub progress_pct: u8,
    pub detail: String,
    pub blocks_chat: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SetupLiveProgress {
    pub running: bool,
    pub current_stage: String,
    pub active_component: String,
    pub active_pct: u8,
    pub pull_model: String,
    pub pull_pct: u8,
    pub steps: Vec<String>,
    pub warnings: Vec<String>,
}

impl SetupLiveProgress {
    pub fn push_step(&mut self, msg: impl Into<String>) {
        let s = msg.into();
        self.current_stage = s.clone();
        self.steps.push(s);
        if self.steps.len() > 80 {
            let excess = self.steps.len() - 80;
            self.steps.drain(..excess);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetupStatus {
    pub ok: bool,
    pub engine: String,
    pub engine_label: String,
    pub ollama_installed: bool,
    pub ollama_path: String,
    pub ollama_running: bool,
    pub webview2_installed: bool,
    pub gpu_name: String,
    pub gpu_vram_gb: f64,
    pub recommended_tier: String,
    pub recommended_heavy_model: String,
    pub recommended_fast_model: String,
    pub installed_models: Vec<String>,
    pub missing_models: Vec<String>,
    pub env_configured: bool,
    pub cve_db_count: usize,
    pub cve_syncs_per_day: u32,
    pub running_setup: bool,
    pub overall_pct: u8,
    pub current_stage: String,
    pub can_chat_now: bool,
    pub chat_ready_reason: String,
    pub components: Vec<SetupComponentStatus>,
    pub warnings: Vec<String>,
    pub last_log: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetupRunReport {
    pub ok: bool,
    pub status: SetupStatus,
    pub steps: Vec<String>,
    pub warnings: Vec<String>,
    pub finished_at: String,
}

pub fn recommend_models_for_vram(vram_gb: f64) -> ModelRecommendation {
    if vram_gb >= 22.0 {
        ModelRecommendation {
            tier: "24GB+ Ultra (RX 7900 XTX / RTX 3090 / 4090 / 5090)".into(),
            heavy_model: "hf.co/bartowski/orcarouter_Qwen3.8-27B-Uncensored-GGUF:Q4_K_M".into(),
            fast_model: "hf.co/TrevorJS/gemma-4-12B-it-uncensored-GGUF:Q4_K_M".into(),
            min_context: 16384,
        }
    } else if vram_gb >= 15.0 {
        ModelRecommendation {
            tier: "16GB Mid-High (RX 7800 XT / 9070 XT / RTX 4080 / 5070 Ti)".into(),
            heavy_model: "hf.co/bartowski/orcarouter_Qwen3.8-27B-Uncensored-GGUF:Q3_K_M".into(),
            fast_model: "hf.co/TrevorJS/gemma-4-12B-it-uncensored-GGUF:Q4_K_M".into(),
            min_context: 16384,
        }
    } else if vram_gb >= 11.0 {
        ModelRecommendation {
            tier: "12GB Balanced (RX 7700 XT / 6700 XT / RTX 3060 12G / 4070)".into(),
            heavy_model: "hf.co/TrevorJS/gemma-4-12B-it-uncensored-GGUF:Q4_K_M".into(),
            fast_model: "hf.co/TrevorJS/gemma-4-12B-it-uncensored-GGUF:Q4_K_M".into(),
            min_context: 16384,
        }
    } else {
        ModelRecommendation {
            tier: "8GB Compact / CPU (RX 7600 / RTX 3070 / 4060 / 5060)".into(),
            heavy_model: "hf.co/coder3101/gemma-4-E4B-it-heretic-GGUF:Q4_K_M".into(),
            fast_model: "hf.co/coder3101/gemma-4-E4B-it-heretic-GGUF:Q4_K_M".into(),
            min_context: 16384,
        }
    }
}

pub fn detect_ollama_path() -> Option<PathBuf> {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let p = PathBuf::from(local).join("Programs").join("Ollama").join("ollama.exe");
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let p = PathBuf::from(profile)
            .join("AppData")
            .join("Local")
            .join("Programs")
            .join("Ollama")
            .join("ollama.exe");
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("ollama.exe");
            if cand.is_file() {
                return Some(cand);
            }
            let cand_unix = dir.join("ollama");
            if cand_unix.is_file() {
                return Some(cand_unix);
            }
        }
    }
    None
}

/// Parses `AdapterName|Bytes` output lines and returns `(name, vram_mb)` for the largest-VRAM adapter.
pub fn parse_windows_gpu_adapter_lines(out: &str) -> Option<(String, f64)> {
    let mut best: Option<(String, f64)> = None;
    for line in out.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((name_raw, bytes_raw)) = trimmed.rsplit_once('|') else {
            continue;
        };
        let name = name_raw.trim();
        if name.is_empty() {
            continue;
        }
        let Ok(bytes) = bytes_raw.trim().parse::<u64>() else {
            continue;
        };
        if bytes == 0 {
            continue;
        }
        let mb = (bytes as f64) / (1024.0 * 1024.0);
        if best.as_ref().map_or(true, |(_, best_mb)| mb > *best_mb) {
            best = Some((name.to_string(), mb));
        }
    }
    best
}

/// Detects active Windows PCI GPU adapter name and 64-bit dedicated VRAM (in MB) across AMD, NVIDIA, and Intel.
pub async fn detect_windows_gpu_adapter() -> Option<(String, f64)> {
    #[cfg(not(windows))]
    {
        return None;
    }
    #[cfg(windows)]
    {
        let script = r#"$active = Get-CimInstance Win32_VideoController | Where-Object { $_.PNPDeviceID -match '^PCI\\' } | Select-Object Name, AdapterRAM; $reg = Get-ItemProperty -Path 'HKLM:\SYSTEM\ControlSet001\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\0*' -ErrorAction SilentlyContinue; foreach ($g in $active) { $m = $reg | Where-Object { $_.DriverDesc -eq $g.Name -and $_.'HardwareInformation.qwMemorySize' -gt 0 } | Select-Object -First 1; $bytes = if ($m) { [uint64]$m.'HardwareInformation.qwMemorySize' } else { [uint64]$g.AdapterRAM }; Write-Output ($g.Name + '|' + $bytes) }"#;
        let (ok, out) = run_hidden_command(
            "powershell.exe",
            &["-NoProfile", "-Command", script],
            None,
            Duration::from_secs(4),
        )
        .await
        .ok()?;
        if !ok {
            return None;
        }
        parse_windows_gpu_adapter_lines(&out)
    }
}

pub async fn detect_gpu_tier() -> (String, f64) {
    let args = ["--query-gpu=name,memory.total", "--format=csv,noheader,nounits"];
    if let Ok((true, out)) = run_hidden_command("nvidia-smi", &args, None, Duration::from_secs(3)).await {
        if let Some(line) = out.lines().next() {
            let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
            if parts.len() >= 2 {
                let name = parts[0].to_string();
                let mb: f64 = parts[1].parse().unwrap_or(0.0);
                if mb > 0.0 {
                    return (name, (mb / 1024.0 * 10.0).round() / 10.0);
                }
            }
        }
    }
    if let Some((name, total_mb)) = detect_windows_gpu_adapter().await {
        let gb = (total_mb / 1024.0 * 10.0).round() / 10.0;
        return (name, gb);
    }
    ("CPU Fallback (No Discrete GPU Detected)".into(), 0.0)
}

pub async fn detect_webview2() -> bool {
    #[cfg(not(windows))]
    {
        return true;
    }
    #[cfg(windows)]
    {
        for key in [
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
            r"HKCU\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        ] {
            if let Ok((true, out)) = run_hidden_command("reg", &["query", key, "/v", "pv"], None, Duration::from_secs(3)).await {
                if out.contains("REG_SZ") {
                    return true;
                }
            }
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let bundled = PathBuf::from(local)
                .join("Programs")
                .join("FalconTechnix")
                .join("Stalwart")
                .join("WebView2Loader.dll");
            if bundled.is_file() {
                return true;
            }
        }
        false
    }
}

pub fn check_env_configured() -> bool {
    let ctx_ok = std::env::var("OLLAMA_CONTEXT_LENGTH")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .map(|n| n >= 16384)
        .unwrap_or(false);
    let heavy_ok = std::env::var("STALWART_HEAVY_MODEL")
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let fast_ok = std::env::var("STALWART_FAST_MODEL")
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    ctx_ok && heavy_ok && fast_ok
}

pub fn compute_readiness_snapshot(
    engine: &str,
    engine_label: &str,
    ollama_installed: bool,
    ollama_path: String,
    ollama_running: bool,
    webview2_installed: bool,
    gpu_name: String,
    gpu_vram_gb: f64,
    installed_models: Vec<String>,
    env_configured: bool,
    cve_db_count: usize,
    cve_syncs_per_day: u32,
    tor_installed: bool,
    tor_running: bool,
    live: &SetupLiveProgress,
) -> SetupStatus {
    let rec = recommend_models_for_vram(gpu_vram_gb);

    let mut missing = Vec::new();
    for want in [&rec.heavy_model, &rec.fast_model] {
        if !installed_models.iter().any(|m| m.eq_ignore_ascii_case(want)) && !missing.contains(want) {
            missing.push(want.clone());
        }
    }

    let fast_ready = installed_models.iter().any(|m| m.eq_ignore_ascii_case(&rec.fast_model));
    let heavy_ready = installed_models.iter().any(|m| m.eq_ignore_ascii_case(&rec.heavy_model));
    let any_usable_model = !installed_models.is_empty();
    let can_chat_now = ollama_running && (fast_ready || any_usable_model);

    let ollama_comp_status = if ollama_running {
        "ready"
    } else if live.running && live.active_component == "ollama" {
        "active"
    } else if ollama_installed {
        "queued"
    } else {
        "missing"
    };
    let ollama_pct = if ollama_running {
        100
    } else if live.running && live.active_component == "ollama" {
        live.active_pct.max(20)
    } else if ollama_installed {
        65
    } else {
        0
    };

    let fast_pulling = live.running
        && (live.active_component == "fast_model"
            || (!live.pull_model.is_empty() && live.pull_model.eq_ignore_ascii_case(&rec.fast_model)));
    let fast_status = if fast_ready {
        "ready"
    } else if fast_pulling {
        "active"
    } else if live.running {
        "queued"
    } else {
        "missing"
    };
    let fast_pct = if fast_ready {
        100
    } else if fast_pulling {
        live.pull_pct.max(live.active_pct).max(5)
    } else {
        0
    };

    let heavy_pulling = live.running
        && (live.active_component == "heavy_model"
            || (!live.pull_model.is_empty() && live.pull_model.eq_ignore_ascii_case(&rec.heavy_model)));
    let heavy_status = if heavy_ready {
        "ready"
    } else if heavy_pulling {
        "active"
    } else if live.running {
        "queued"
    } else {
        "optional"
    };
    let heavy_pct = if heavy_ready {
        100
    } else if heavy_pulling {
        live.pull_pct.max(live.active_pct).max(5)
    } else {
        0
    };

    let cve_pulling = live.running && live.active_component == "cve_db";
    let cve_status = if cve_db_count > 0 {
        "ready"
    } else if cve_pulling {
        "active"
    } else {
        "optional"
    };
    let cve_pct = if cve_db_count > 0 {
        100
    } else if cve_pulling {
        live.active_pct.max(25)
    } else {
        0
    };

    let pwsh_path = detect_pwsh_path();
    let pwsh_installed = pwsh_path.is_some();
    let pwsh_installing = live.running && live.active_component == "powershell7";
    let pwsh_status = if pwsh_installed {
        "ready"
    } else if pwsh_installing {
        "active"
    } else {
        "optional"
    };
    let pwsh_pct = if pwsh_installed {
        100
    } else if pwsh_installing {
        live.active_pct.max(30)
    } else {
        0
    };

    let tor_pulling = live.running && live.active_component == "tor_privacy";
    let tor_status = if tor_running {
        "ready"
    } else if tor_pulling {
        "active"
    } else if tor_installed {
        "ready"
    } else {
        "optional"
    };
    let tor_pct = if tor_running {
        100
    } else if tor_installed {
        85
    } else if tor_pulling {
        live.active_pct.max(25)
    } else {
        0
    };

    let components = vec![
        SetupComponentStatus {
            id: "engine".into(),
            label: format!("{engine_label} & Local UI"),
            category: "Core".into(),
            status: "ready".into(),
            progress_pct: 100,
            detail: format!("HTTP/SSE active ({}, WebView2={})", engine, if webview2_installed { "ready" } else { "browser fallback" }),
            blocks_chat: true,
        },
        SetupComponentStatus {
            id: "ollama".into(),
            label: "Ollama Runtime & 16K Context".into(),
            category: "Runtime".into(),
            status: ollama_comp_status.into(),
            progress_pct: ollama_pct,
            detail: if ollama_running {
                format!("Online ({}, 16K={})", if ollama_path.is_empty() { "loopback" } else { "installed" }, if env_configured { "configured" } else { "runtime default" })
            } else if ollama_installed {
                "Installed, awaiting service start".into()
            } else {
                "Ollama not detected yet".into()
            },
            blocks_chat: true,
        },
        SetupComponentStatus {
            id: "fast_model".into(),
            label: "Fast Chat Model (Unlocks Chat)".into(),
            category: "Required".into(),
            status: fast_status.into(),
            progress_pct: fast_pct,
            detail: if fast_ready {
                format!("{} (ready)", rec.fast_model)
            } else if fast_pulling {
                format!("Downloading {} ({}%)", rec.fast_model, fast_pct)
            } else {
                format!("Missing {}", rec.fast_model)
            },
            blocks_chat: true,
        },
        SetupComponentStatus {
            id: "heavy_model".into(),
            label: "Deep Reasoning Model (Background)".into(),
            category: "Optional".into(),
            status: heavy_status.into(),
            progress_pct: heavy_pct,
            detail: if heavy_ready {
                format!("{} (ready)", rec.heavy_model)
            } else if heavy_pulling {
                format!("Downloading {} ({}%)", rec.heavy_model, heavy_pct)
            } else {
                format!("Not pulled yet ({})", rec.heavy_model)
            },
            blocks_chat: false,
        },
        SetupComponentStatus {
            id: "cve_db".into(),
            label: format!("Local CVE Database ({cve_syncs_per_day}x/day)"),
            category: "Security".into(),
            status: cve_status.into(),
            progress_pct: cve_pct,
            detail: if cve_db_count > 0 {
                format!("{cve_db_count} indexed CVEs (CISA KEV + NVD)")
            } else if cve_pulling {
                "Syncing initial CISA KEV + NVD feeds...".into()
            } else {
                "Pending initial sync (chat still works)".into()
            },
            blocks_chat: false,
        },
        SetupComponentStatus {
            id: "tor_privacy".into(),
            label: "Clandestine Tor & Zero-History Sandbox".into(),
            category: "Privacy".into(),
            status: tor_status.into(),
            progress_pct: tor_pct,
            detail: if tor_running {
                "Tor SOCKS5 online (socks5h remote DNS + no-history)".into()
            } else if tor_installed {
                "Tor Expert Bundle installed (on-demand auto-start)".into()
            } else {
                "Optional Tor bundle (installable inside Privacy panel)".into()
            },
            blocks_chat: false,
        },
        SetupComponentStatus {
            id: "powershell7".into(),
            label: "PowerShell 7 (pwsh) Runtime".into(),
            category: "Runtime".into(),
            status: pwsh_status.into(),
            progress_pct: pwsh_pct,
            detail: match &pwsh_path {
                Some(p) => format!("pwsh ready ({})", p.display()),
                None => "Optional modern shell (auto-installed via winget/MSI)".into(),
            },
            blocks_chat: false,
        },
        SetupComponentStatus {
            id: "tools_browser".into(),
            label: "Full-Access Tools, Muxer & Orchestrator".into(),
            category: "Agent".into(),
            status: "ready".into(),
            progress_pct: 100,
            detail: "Shell, FS, VPN/Tor Muxer, CDP Browser & Antigravity Orchestrator ready".into(),
            blocks_chat: false,
        },
    ];

    let total_sum: u32 = components.iter().map(|c| c.progress_pct as u32).sum();
    let overall_pct = ((total_sum as f64) / (components.len() as f64)).round().clamp(0.0, 100.0) as u8;

    let chat_ready_reason = if can_chat_now && heavy_ready && cve_db_count > 0 {
        "All core, deep reasoning, CVE, and agent systems are online. Ready for full operations.".into()
    } else if can_chat_now {
        if heavy_pulling || live.running {
            "Fast chat model is online — you can start talking to Corset right now while background downloads finish.".into()
        } else {
            "Ollama and a local model are online — you can start talking to Corset right now.".into()
        }
    } else if !ollama_installed {
        "Chat unlocks after Ollama installs and the fast abliterated model finishes downloading.".into()
    } else if !ollama_running {
        "Chat unlocks once Ollama finishes starting up and loads the fast chat model.".into()
    } else if fast_pulling {
        format!("Chat unlocks as soon as {} finishes downloading ({fast_pct}%).", rec.fast_model)
    } else {
        "Click Run Auto-Setup to install prerequisites and pull your first local chat model.".into()
    };

    let current_stage = if !live.current_stage.is_empty() {
        live.current_stage.clone()
    } else if can_chat_now {
        if live.running {
            "Background upgrades in progress (chat ready)".into()
        } else {
            "All prerequisites verified".into()
        }
    } else {
        "Awaiting prerequisite setup".into()
    };

    SetupStatus {
        ok: true,
        engine: engine.into(),
        engine_label: engine_label.into(),
        ollama_installed,
        ollama_path,
        ollama_running,
        webview2_installed,
        gpu_name,
        gpu_vram_gb,
        recommended_tier: rec.tier,
        recommended_heavy_model: rec.heavy_model,
        recommended_fast_model: rec.fast_model,
        installed_models,
        missing_models: missing,
        env_configured,
        cve_db_count,
        cve_syncs_per_day,
        running_setup: live.running,
        overall_pct,
        current_stage,
        can_chat_now,
        chat_ready_reason,
        components,
        warnings: live.warnings.clone(),
        last_log: live.steps.clone(),
    }
}

pub async fn gather_setup_status(
    ollama: &OllamaClient,
    cve_db: &CveDatabase,
    privacy: Option<&PrivacyManager>,
    live_progress: &SetupLiveProgress,
    engine: &str,
    engine_label: &str,
) -> SetupStatus {
    let ollama_path = detect_ollama_path();
    let ollama_installed = ollama_path.is_some();
    let (gpu_name, gpu_vram_gb) = detect_gpu_tier().await;
    let webview2_installed = detect_webview2().await;

    let tags = ollama.list_tags().await;
    let (ollama_running, installed_models) = match tags {
        Ok(list) => (true, list.into_iter().map(|t| t.name).collect::<Vec<_>>()),
        Err(_) => (false, Vec::new()),
    };

    let cve_stats = cve_db.stats();
    let (tor_installed, tor_running) = if let Some(pm) = privacy {
        let st = pm.status().await;
        (st.tor_installed, st.tor_running)
    } else {
        (false, false)
    };

    compute_readiness_snapshot(
        engine,
        engine_label,
        ollama_installed,
        ollama_path.map(|p| p.to_string_lossy().to_string()).unwrap_or_default(),
        ollama_running,
        webview2_installed,
        gpu_name,
        gpu_vram_gb,
        installed_models,
        check_env_configured(),
        cve_stats.total_cves,
        cve_stats.syncs_per_day,
        tor_installed,
        tor_running,
        live_progress,
    )
}

async fn pull_model_streaming_http(
    ollama: &OllamaClient,
    model_id: &str,
    component_id: &str,
    progress: &Arc<Mutex<SetupLiveProgress>>,
) -> Result<(), CoreError> {
    let url = format!("{}/api/pull", ollama.base_url());
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(3600))
        .build()?;
    let resp = client
        .post(&url)
        .json(&json!({ "name": model_id, "stream": true }))
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(CoreError::Upstream(format!("Ollama pull HTTP {}", resp.status())));
    }

    let mut stream = resp.bytes_stream();
    let mut buf = String::new();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk?;
        buf.push_str(&String::from_utf8_lossy(&bytes));
        while let Some(nl) = buf.find('\n') {
            let line = buf[..nl].trim().to_string();
            buf.drain(..=nl);
            if line.is_empty() {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<Value>(&line) {
                if let Some(err) = val.get("error").and_then(|v| v.as_str()) {
                    return Err(CoreError::Upstream(err.to_string()));
                }
                let completed = val.get("completed").and_then(|v| v.as_u64()).unwrap_or(0);
                let total = val.get("total").and_then(|v| v.as_u64()).unwrap_or(0);
                let pct = if total > 0 {
                    (((completed as f64) / (total as f64)) * 100.0).round().clamp(1.0, 99.0) as u8
                } else {
                    15
                };
                let status_msg = val.get("status").and_then(|v| v.as_str()).unwrap_or("pulling");
                let mut pg = progress.lock().unwrap();
                pg.active_component = component_id.to_string();
                pg.active_pct = pct;
                pg.pull_model = model_id.to_string();
                pg.pull_pct = pct;
                pg.current_stage = format!("Pulling {model_id}: {status_msg} ({pct}%)");
            }
        }
    }
    Ok(())
}

/// Runs automated prerequisite installation & configuration for new users:
/// 1. Ensures Ollama is installed (via winget or official OllamaSetup.exe).
/// 2. Sets 16K context + flash attention + Q8 KV cache + model tier User env vars.
/// 3. Starts Ollama service if stopped.
/// 4. Pulls missing GPU-tiered abliterated models (fast model first so chat unlocks early) & GGUF-audits them.
/// 5. Optionally installs Tor Expert Bundle for clandestine searches.
/// 6. Performs initial local CVE database sync.
pub async fn run_setup(
    install_ollama: bool,
    pull_models: bool,
    install_tor: bool,
    ollama: &OllamaClient,
    cve_db: &CveDatabase,
    privacy: Option<&PrivacyManager>,
    repo_dir: &Path,
    progress: Arc<Mutex<SetupLiveProgress>>,
    engine: &str,
    engine_label: &str,
) -> Result<SetupRunReport, CoreError> {
    {
        let mut pg = progress.lock().unwrap();
        pg.running = true;
        pg.steps.clear();
        pg.warnings.clear();
        pg.active_component = "ollama".into();
        pg.active_pct = 5;
        pg.pull_model.clear();
        pg.pull_pct = 0;
        pg.push_step("Detecting GPU VRAM tier & local system state...");
    }

    let (_gpu_name, vram_gb) = detect_gpu_tier().await;
    let rec = recommend_models_for_vram(vram_gb);
    {
        let mut pg = progress.lock().unwrap();
        pg.push_step(format!(
            "Detected GPU VRAM {:.1} GB -> Tier '{}' (Fast: {}, Heavy: {})",
            vram_gb, rec.tier, rec.fast_model, rec.heavy_model
        ));
    }

    // Step 1: Persistent Windows User environment variables
    let env_pairs = [
        ("OLLAMA_CONTEXT_LENGTH", "16384"),
        ("OLLAMA_FLASH_ATTENTION", "1"),
        ("OLLAMA_KV_CACHE_TYPE", "q8_0"),
        ("STALWART_HEAVY_MODEL", rec.heavy_model.as_str()),
        ("STALWART_FAST_MODEL", rec.fast_model.as_str()),
    ];
    for (k, v) in env_pairs {
        std::env::set_var(k, v);
        #[cfg(windows)]
        {
            let _ = run_hidden_command("setx", &[k, v], None, Duration::from_secs(5)).await;
        }
    }
    {
        let mut pg = progress.lock().unwrap();
        pg.push_step("Configured User env vars: OLLAMA_CONTEXT_LENGTH=16384, FlashAttention=1, KV=q8_0");
        pg.active_pct = 20;
    }

    // Step 2: Ensure Ollama installed
    let mut ollama_bin = detect_ollama_path();
    if ollama_bin.is_none() && install_ollama {
        {
            let mut pg = progress.lock().unwrap();
            pg.active_component = "ollama".into();
            pg.active_pct = 30;
            pg.push_step("Ollama not found; installing Ollama cleanly...");
        }
        #[cfg(windows)]
        {
            let winget_ok = run_hidden_command(
                "winget",
                &[
                    "install",
                    "--id",
                    "Ollama.Ollama",
                    "-e",
                    "--silent",
                    "--accept-package-agreements",
                    "--accept-source-agreements",
                ],
                None,
                Duration::from_secs(180),
            )
            .await
            .map(|(ok, _)| ok)
            .unwrap_or(false);

            if !winget_ok {
                let installer_path = std::env::temp_dir().join("OllamaSetup.exe");
                let dl_client = Client::builder().timeout(Duration::from_secs(180)).build()?;
                match dl_client.get(OLLAMA_SETUP_URL).send().await {
                    Ok(resp) if resp.status().is_success() => {
                        if let Ok(bytes) = resp.bytes().await {
                            if let Ok(mut f) = tokio::fs::File::create(&installer_path).await {
                                let _ = f.write_all(&bytes).await;
                                let _ = f.flush().await;
                                let inst = run_hidden_command(
                                    &installer_path.to_string_lossy(),
                                    &["/VERYSILENT", "/NORESTART"],
                                    None,
                                    Duration::from_secs(180),
                                )
                                .await;
                                let mut pg = progress.lock().unwrap();
                                if inst.map(|(ok, _)| ok).unwrap_or(false) {
                                    pg.push_step("Installed Ollama via OllamaSetup.exe /VERYSILENT");
                                } else {
                                    pg.warnings.push("OllamaSetup.exe returned non-zero status".into());
                                }
                            }
                        }
                    }
                    Ok(r) => progress.lock().unwrap().warnings.push(format!("Ollama download HTTP {}", r.status())),
                    Err(e) => progress.lock().unwrap().warnings.push(format!("Ollama download failed: {e}")),
                }
            } else {
                progress.lock().unwrap().push_step("Installed Ollama via winget");
            }
            ollama_bin = detect_ollama_path();
        }
    }

    // Step 2b: Ensure PowerShell 7 (pwsh) is installed on Windows for faster scripts & agent shell
    if install_ollama && detect_pwsh_path().is_none() {
        #[cfg(windows)]
        {
            {
                let mut pg = progress.lock().unwrap();
                pg.active_component = "powershell7".into();
                pg.active_pct = 35;
                pg.push_step("PowerShell 7 (pwsh) not found; installing PowerShell 7 cleanly...");
            }
            let wg_ok = run_hidden_command(
                "winget",
                &[
                    "install",
                    "--id",
                    "Microsoft.PowerShell",
                    "-e",
                    "--silent",
                    "--accept-package-agreements",
                    "--accept-source-agreements",
                ],
                None,
                Duration::from_secs(180),
            )
            .await
            .map(|(ok, _)| ok)
            .unwrap_or(false);

            if wg_ok && detect_pwsh_path().is_some() {
                progress.lock().unwrap().push_step("Installed PowerShell 7 via winget");
            } else if detect_pwsh_path().is_none() {
                let mut msi_installed = false;
                let client_res = Client::builder()
                    .user_agent("StalwartCorset-Setup/2.5")
                    .timeout(Duration::from_secs(120))
                    .build();
                if let Ok(cli) = client_res {
                    if let Ok(resp) = cli
                        .get("https://api.github.com/repos/PowerShell/PowerShell/releases/latest")
                        .send()
                        .await
                    {
                        if let Ok(v) = resp.json::<Value>().await {
                            if let Some(msi_url) = v
                                .get("assets")
                                .and_then(|a| a.as_array())
                                .and_then(|arr| {
                                    arr.iter().find_map(|item| {
                                        let name = item.get("name").and_then(|n| n.as_str()).unwrap_or("");
                                        if name.starts_with("PowerShell-") && name.ends_with("-win-x64.msi") {
                                            item.get("browser_download_url").and_then(|u| u.as_str()).map(str::to_string)
                                        } else {
                                            None
                                        }
                                    })
                                })
                            {
                                let msi_path = std::env::temp_dir().join("PowerShell7.msi");
                                if let Ok(dl) = cli.get(&msi_url).send().await {
                                    if dl.status().is_success() {
                                        if let Ok(bytes) = dl.bytes().await {
                                            if tokio::fs::write(&msi_path, &bytes).await.is_ok() {
                                                let msi_s = msi_path.to_string_lossy().into_owned();
                                                if run_hidden_command(
                                                    "msiexec.exe",
                                                    &["/i", &msi_s, "/qn", "/norestart", "ADD_PATH=1"],
                                                    None,
                                                    Duration::from_secs(180),
                                                )
                                                .await
                                                .map(|(ok, _)| ok)
                                                .unwrap_or(false)
                                                {
                                                    msi_installed = true;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if msi_installed || detect_pwsh_path().is_some() {
                    progress.lock().unwrap().push_step("Installed PowerShell 7 cleanly");
                } else {
                    progress.lock().unwrap().warnings.push(
                        "PowerShell 7 install skipped (optional; Windows PowerShell 5.1 fallback still works)".into(),
                    );
                }
            }
        }
    }

    // Step 3: Start `ollama serve` if offline
    if ollama.list_tags().await.is_err() {
        if let Some(bin) = &ollama_bin {
            let mut cmd = std::process::Command::new(bin);
            cmd.arg("serve");
            configure_hidden_std(&mut cmd);
            match cmd.spawn() {
                Ok(_) => {
                    progress.lock().unwrap().push_step("Started background ollama serve");
                    for _ in 0..12 {
                        tokio::time::sleep(Duration::from_millis(600)).await;
                        if ollama.list_tags().await.is_ok() {
                            break;
                        }
                    }
                }
                Err(e) => progress.lock().unwrap().warnings.push(format!("Failed to start ollama serve: {e}")),
            }
        } else {
            progress.lock().unwrap().warnings.push("Ollama binary missing; skipping model pulls until Ollama is installed".into());
        }
    }

    // Step 4: Pull missing abliterated models (fast model first so chat unlocks early)
    if pull_models && ollama.list_tags().await.is_ok() {
        if let Some(bin) = &ollama_bin {
            let existing: Vec<String> = ollama
                .list_tags()
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|t| t.name)
                .collect();

            let mut to_pull = vec![("fast_model", rec.fast_model.clone())];
            if rec.heavy_model != rec.fast_model {
                to_pull.push(("heavy_model", rec.heavy_model.clone()));
            }

            for (comp_id, model_id) in to_pull {
                if existing.iter().any(|m| m.eq_ignore_ascii_case(&model_id)) {
                    progress.lock().unwrap().push_step(format!("Model already installed: {model_id}"));
                    continue;
                }
                let blk = check_publisher(&model_id);
                if !blk.is_empty() {
                    progress.lock().unwrap().warnings.push(format!("Skipped blocklisted model {model_id}: {:?}", blk));
                    continue;
                }
                {
                    let mut pg = progress.lock().unwrap();
                    pg.active_component = comp_id.into();
                    pg.pull_model = model_id.clone();
                    pg.pull_pct = 5;
                    pg.active_pct = 5;
                    pg.push_step(format!("Pulling abliterated model: {model_id}"));
                }
                match pull_model_streaming_http(ollama, &model_id, comp_id, &progress).await {
                    Ok(_) => progress.lock().unwrap().push_step(format!("Pulled {model_id} cleanly")),
                    Err(_) => {
                        let bin_s = bin.to_string_lossy().to_string();
                        match run_hidden_command(&bin_s, &["pull", &model_id], None, Duration::from_secs(1800)).await {
                            Ok((true, _)) => progress.lock().unwrap().push_step(format!("Pulled {model_id} cleanly")),
                            Ok((false, out)) => progress.lock().unwrap().warnings.push(format!("Pull warning for {model_id}: {}", out.chars().take(240).collect::<String>())),
                            Err(e) => progress.lock().unwrap().warnings.push(format!("Pull error for {model_id}: {e}")),
                        }
                    }
                }
            }
        }
        let report_out = repo_dir.join("state").join("gguf_audit.json");
        if let Ok(rep) = scan_ollama_store(None, Some(&report_out)) {
            progress.lock().unwrap().push_step(format!(
                "GGUF Security Audit: {} clean, {} warned, {} poisoned",
                rep.summary.clean, rep.summary.warn, rep.summary.poisoned
            ));
        }
    }

    // Step 5: Optional Tor Expert Bundle setup for clandestine ISP-blind transport
    if install_tor {
        if let Some(pm) = privacy {
            if pm.find_tor_binary().is_none() {
                {
                    let mut pg = progress.lock().unwrap();
                    pg.active_component = "tor_privacy".into();
                    pg.active_pct = 35;
                    pg.push_step("Installing official Tor Expert Bundle for clandestine routing...");
                }
                match pm.install_tor_bundle().await {
                    Ok(p) => progress.lock().unwrap().push_step(format!("Tor Expert Bundle ready at {}", p.display())),
                    Err(e) => progress.lock().unwrap().warnings.push(format!("Tor bundle optional install skipped: {e}")),
                }
            } else {
                progress.lock().unwrap().push_step("Tor binary already present for clandestine routing");
            }
        }
    }

    // Step 6: Sync Local CVE Database
    {
        let mut pg = progress.lock().unwrap();
        pg.active_component = "cve_db".into();
        pg.active_pct = 45;
        pg.push_step("Syncing local CVE database (CISA KEV + NVD + CIRCL)...");
    }
    match cve_db.sync_now().await {
        Ok(res) => progress.lock().unwrap().push_step(format!(
            "Local CVE DB synced: {} total records ({} CISA KEV)",
            res.total_cves, res.kev_count
        )),
        Err(e) => progress.lock().unwrap().warnings.push(format!("Initial CVE sync warning: {e}")),
    }

    let (steps_snapshot, warnings_snapshot) = {
        let mut pg = progress.lock().unwrap();
        pg.running = false;
        pg.active_component.clear();
        pg.active_pct = 100;
        pg.pull_model.clear();
        pg.pull_pct = 100;
        pg.push_step("Prerequisite readiness verification complete");
        (pg.steps.clone(), pg.warnings.clone())
    };

    let pg_clone = progress.lock().unwrap().clone();
    let status = gather_setup_status(ollama, cve_db, privacy, &pg_clone, engine, engine_label).await;
    Ok(SetupRunReport {
        ok: warnings_snapshot.is_empty(),
        status,
        steps: steps_snapshot,
        warnings: warnings_snapshot,
        finished_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_recommend_models_for_vram_tiers() {
        let ultra = recommend_models_for_vram(24.0);
        assert!(ultra.tier.contains("RX 7900 XTX"));
        assert!(ultra.heavy_model.contains("27B-Uncensored-GGUF:Q4_K_M"));
        assert!(ultra.fast_model.contains("gemma-4-12B-it-uncensored"));
        assert!(recommend_models_for_vram(16.0).heavy_model.contains("27B-Uncensored-GGUF:Q3_K_M"));
        assert!(recommend_models_for_vram(12.0).heavy_model.contains("gemma-4-12B-it-uncensored"));
        assert!(recommend_models_for_vram(8.0).heavy_model.contains("gemma-4-E4B-it-heretic"));
    }

    #[test]
    fn test_parse_windows_gpu_adapter_lines_picks_largest_vram() {
        let sample = "AMD Radeon(TM) Graphics|536870912\nAMD Radeon RX 7900 XTX|25769803776\n";
        let (name, mb) = parse_windows_gpu_adapter_lines(sample).expect("parsed GPU");
        assert_eq!(name, "AMD Radeon RX 7900 XTX");
        assert!((mb - 24576.0).abs() < 1.0);
    }

    #[test]
    fn test_can_chat_unlocks_with_fast_model_before_heavy_and_cve() {
        let live = SetupLiveProgress::default();
        let st = compute_readiness_snapshot(
            "rust",
            "Native Rust Engine",
            true,
            "ollama.exe".into(),
            true,
            true,
            "RTX 5090".into(),
            24.0,
            vec!["hf.co/TrevorJS/gemma-4-12B-it-uncensored-GGUF:Q4_K_M".into()],
            true,
            0,
            12,
            false,
            false,
            &live,
        );
        assert!(st.can_chat_now);
        assert_eq!(st.components.len(), 8);
        assert!(st.chat_ready_reason.contains("right now"));
    }
}
