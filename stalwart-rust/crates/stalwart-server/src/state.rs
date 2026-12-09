use crate::evolution::EvolutionEngine;
use crate::orchestrator::OrchestratorEngine;
use crate::selftasks::SelfTaskEngine;
use chrono::Local;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use stalwart_core::{
    configure_hidden_std, list_git_branches, run_hidden_command, BrowserController,
    CorsetPersistedState, CveDatabase, GameModeManager, HandoffEvent, NetworkMuxer, OllamaClient,
    PrivacyManager, SearchEngine, SetupLiveProgress, StateStore, TelemetryCollector,
    TelemetrySnapshot, UpdaterManager, UsenetManager, WeatherService, DEFAULT_NUM_CTX,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{broadcast, watch};
use tokio::time::timeout;

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub ui_dir: PathBuf,
    pub workspace: PathBuf,
    pub repo_dir: PathBuf,
    pub ollama_url: String,
    pub launch_window: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorsetModel {
    pub id: String,
    pub label: String,
    pub sub: String,
    pub badge: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub family: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub parameter_size: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub quantization: String,
    #[serde(default)]
    pub size_gb: f64,
    pub loaded: bool,
    #[serde(default)]
    pub vram_gb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorsetPort {
    pub port: u16,
    pub proc: String,
    pub url: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedTurnMessage {
    pub id: String,
    pub prompt: String,
    #[serde(default)]
    pub images_b64: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDiagEvent {
    pub ts: String,
    pub tool: String,
    pub failed: bool,
    pub error_tag: String,
    pub elapsed_ms: u64,
    pub round: usize,
    pub scripts_in_turn: u8,
}

pub struct RuntimeState {
    pub work_dir: PathBuf,
    pub preferred_model: String,
    pub active_device: String,
    pub active_task: String,
    pub active_model: String,
    pub last_tok_per_sec: u32,
    pub running_turn: bool,
    pub output_log: Vec<String>,
    pub handoffs: Vec<HandoffEvent>,
    pub persisted: CorsetPersistedState,
    pub active_turns: HashMap<String, watch::Sender<bool>>,
    pub queued_messages: HashMap<String, Vec<QueuedTurnMessage>>,
    pub audit_log: Vec<Value>,
    pub tool_diagnostics: Vec<ToolDiagEvent>,
}

pub struct AppState {
    pub config: ServerConfig,
    pub ollama: OllamaClient,
    pub telemetry: TelemetryCollector,
    pub weather: WeatherService,
    pub cve_db: Arc<CveDatabase>,
    pub search: SearchEngine,
    pub browser: Arc<BrowserController>,
    pub privacy: Arc<PrivacyManager>,
    pub usenet: Arc<UsenetManager>,
    pub muxer: Arc<NetworkMuxer>,
    pub orchestrator: Arc<OrchestratorEngine>,
    pub evolution: Arc<EvolutionEngine>,
    pub selftasks: Arc<SelfTaskEngine>,
    pub gamemode: GameModeManager,
    pub updater: Arc<UpdaterManager>,
    pub store: StateStore,
    pub events_tx: broadcast::Sender<Value>,
    pub setup_running: Arc<AtomicBool>,
    pub setup_log: Mutex<Vec<String>>,
    pub setup_progress: Arc<Mutex<SetupLiveProgress>>,
    pub runtime: Mutex<RuntimeState>,
}

impl AppState {
    pub fn new(config: ServerConfig) -> Result<Arc<Self>, String> {
        let ollama = OllamaClient::new(&config.ollama_url).map_err(|e| e.to_string())?;
        let store = StateStore::new(&config.repo_dir);
        let persisted = store.load_corset_state(config.port);
        let gamemode = GameModeManager::load(&config.repo_dir);
        let cve_db = Arc::new(CveDatabase::new(&config.repo_dir));
        let browser = BrowserController::new(&config.repo_dir);
        let privacy = PrivacyManager::new(&config.repo_dir);
        let usenet = UsenetManager::new(&config.repo_dir);
        // Keep persistent user conversations across restarts; only purge ephemeral Chromium CDP folders on disk
        if let Ok(rd) = std::fs::read_dir(config.repo_dir.join("state")) {
            for ent in rd.flatten() {
                if let Some(n) = ent.file_name().to_str() {
                    if n.starts_with("chromium-cdp-") {
                        let _ = std::fs::remove_dir_all(ent.path());
                    }
                }
            }
        }
        let muxer = NetworkMuxer::new(&config.repo_dir, Arc::clone(&privacy));
        let orchestrator = OrchestratorEngine::new();
        let evolution = Arc::new(EvolutionEngine::new(&config.repo_dir));
        let selftasks = SelfTaskEngine::new(&config.repo_dir);
        let updater = Arc::new(UpdaterManager::new(&config.repo_dir));
        let (events_tx, _) = broadcast::channel(256);

        let now = Local::now().format("%H:%M:%S").to_string();
        let cve_total = cve_db.stats().total_cves;
        let init_line = format!(
            "[{now}] Stalwart Corset Rust server initialized (port={}, num_ctx={DEFAULT_NUM_CTX}, local_cves={cve_total})",
            config.port
        );

        let runtime = RuntimeState {
            work_dir: config.workspace.clone(),
            preferred_model: String::new(),
            active_device: "CPU / Rust Kernel".into(),
            active_task: "Ready".into(),
            active_model: "auto".into(),
            last_tok_per_sec: 0,
            running_turn: false,
            output_log: vec![init_line],
            handoffs: Vec::new(),
            persisted,
            active_turns: HashMap::new(),
            queued_messages: HashMap::new(),
            audit_log: Vec::new(),
            tool_diagnostics: Vec::new(),
        };

        Ok(Arc::new(Self {
            config,
            ollama,
            telemetry: TelemetryCollector::new(),
            weather: WeatherService::new(),
            cve_db,
            search: SearchEngine::new(),
            browser,
            privacy,
            usenet,
            muxer,
            orchestrator,
            evolution,
            selftasks,
            gamemode,
            updater,
            store,
            events_tx,
            setup_running: Arc::new(AtomicBool::new(false)),
            setup_log: Mutex::new(Vec::new()),
            setup_progress: Arc::new(Mutex::new(SetupLiveProgress::default())),
            runtime: Mutex::new(runtime),
        }))
    }

    pub fn wipe_history(&self) {
        let mut rt = self.runtime.lock().expect("runtime mutex");
        rt.output_log.clear();
        rt.audit_log.clear();
        rt.handoffs.clear();
        rt.persisted.sessions.clear();
        rt.persisted.active_session_id.clear();
        rt.queued_messages.clear();
        let _ = self.store.save_corset_state(&rt.persisted);
    }

    pub fn enqueue_turn_message(&self, session_id: &str, msg: QueuedTurnMessage) -> (usize, bool) {
        let mut rt = self.runtime.lock().expect("runtime mutex");
        let turn_active = rt.active_turns.contains_key(session_id);
        let q = rt.queued_messages.entry(session_id.to_string()).or_default();
        if let Some(existing) = q.iter_mut().find(|m| m.id == msg.id) {
            *existing = msg;
        } else {
            q.push(msg);
        }
        (q.len(), turn_active)
    }

    pub fn remove_queued_turn_message(&self, session_id: &str, id: &str) -> bool {
        let mut rt = self.runtime.lock().expect("runtime mutex");
        let Some(q) = rt.queued_messages.get_mut(session_id) else {
            return false;
        };
        if id == "*" {
            let had = !q.is_empty();
            q.clear();
            return had;
        }
        let before = q.len();
        q.retain(|m| m.id != id);
        q.len() != before
    }

    pub fn drain_queued_turn_messages(&self, session_id: &str) -> Vec<QueuedTurnMessage> {
        let mut rt = self.runtime.lock().expect("runtime mutex");
        rt.queued_messages.remove(session_id).unwrap_or_default()
    }

    pub fn append_output_if(&self, line: impl Into<String>, no_history: bool) {
        if no_history {
            return;
        }
        self.append_output(line);
    }

    pub fn append_output(&self, line: impl Into<String>) {
        let ts = Local::now().format("%H:%M:%S").to_string();
        let formatted = format!("[{ts}] {}", line.into());
        {
            let mut rt = self.runtime.lock().expect("runtime mutex");
            rt.output_log.push(formatted.clone());
            if rt.output_log.len() > 250 {
                let excess = rt.output_log.len() - 250;
                rt.output_log.drain(..excess);
            }
        }
        self.broadcast_event(json!({
            "type": "output_log",
            "line": formatted,
        }));
    }

    pub fn record_tool_diag(&self, ev: ToolDiagEvent) {
        let mut rt = self.runtime.lock().expect("runtime mutex");
        rt.tool_diagnostics.push(ev);
        if rt.tool_diagnostics.len() > 80 {
            let excess = rt.tool_diagnostics.len() - 80;
            rt.tool_diagnostics.drain(..excess);
        }
    }

    pub fn tool_diagnostics_snapshot(&self) -> Value {
        let rt = self.runtime.lock().expect("runtime mutex");
        let v = &rt.tool_diagnostics;
        let recent_failures_last_20 = v.iter().rev().take(20).filter(|e| e.failed).count();
        let mut by_tag: HashMap<String, usize> = HashMap::new();
        for ev in v {
            if ev.failed && !ev.error_tag.is_empty() {
                *by_tag.entry(ev.error_tag.clone()).or_insert(0) += 1;
            }
        }
        let recent: Vec<ToolDiagEvent> = v.iter().rev().take(25).cloned().collect();
        json!({
            "ok": true,
            "total_recorded": v.len(),
            "recent_failures_last_20": recent_failures_last_20,
            "failure_counts_by_tag": by_tag,
            "recent": recent,
        })
    }

    pub fn broadcast_event(&self, mut ev: Value) {
        if let Some(obj) = ev.as_object_mut() {
            if !obj.contains_key("timestamp") {
                obj.insert(
                    "timestamp".into(),
                    json!(Local::now().format("%H:%M:%S").to_string()),
                );
            }
        }
        let _ = self.events_tx.send(ev);
    }

    pub fn register_turn(&self, session_id: &str) -> watch::Receiver<bool> {
        let (tx, rx) = watch::channel(false);
        let mut rt = self.runtime.lock().expect("runtime mutex");
        if let Some(prev) = rt.active_turns.insert(session_id.to_string(), tx) {
            let _ = prev.send(true);
        }
        rt.running_turn = true;
        rx
    }

    pub fn cancel_turns(&self, session_id: Option<&str>) -> usize {
        let mut rt = self.runtime.lock().expect("runtime mutex");
        let count = match session_id {
            Some(sid) if !sid.trim().is_empty() => {
                if let Some(tx) = rt.active_turns.remove(sid) {
                    let _ = tx.send(true);
                    1
                } else {
                    0
                }
            }
            _ => {
                let n = rt.active_turns.len();
                for (_, tx) in rt.active_turns.drain() {
                    let _ = tx.send(true);
                }
                n
            }
        };
        if rt.active_turns.is_empty() {
            rt.running_turn = false;
            rt.active_device = "CPU / Rust Kernel".into();
            rt.active_task = "Stopped / Ready".into();
        }
        count
    }

    pub fn finish_turn(&self, session_id: &str) {
        let mut rt = self.runtime.lock().expect("runtime mutex");
        rt.active_turns.remove(session_id);
        if rt.active_turns.is_empty() {
            rt.running_turn = false;
            rt.active_device = "CPU / Rust Kernel".into();
            rt.active_task = "Ready".into();
        }
    }

    pub async fn collect_telemetry(&self) -> TelemetrySnapshot {
        let (active_device, active_task, active_model, tok_per_sec, running_turn, handoffs) = {
            let rt = self.runtime.lock().expect("runtime mutex");
            (
                rt.active_device.clone(),
                rt.active_task.clone(),
                rt.active_model.clone(),
                rt.last_tok_per_sec,
                rt.running_turn,
                rt.handoffs.clone(),
            )
        };
        let gaming_mode = self.gamemode.is_active();
        self.telemetry
            .collect(
                &self.ollama,
                &active_device,
                &active_task,
                &active_model,
                tok_per_sec,
                running_turn,
                gaming_mode,
                handoffs,
            )
            .await
    }

    pub async fn build_corset_models(&self) -> (Vec<CorsetModel>, bool) {
        let (detailed, online) = self.ollama.models_detailed().await;
        let any_loaded = detailed.iter().any(|m| m.loaded);

        let mut out = vec![CorsetModel {
            id: "auto".into(),
            label: "Smart Auto-Router".into(),
            sub: format!(
                "Abliterated router ({} / {})",
                self.ollama.fast_model, self.ollama.heavy_model
            ),
            badge: "AUTO".into(),
            family: String::new(),
            parameter_size: String::new(),
            quantization: String::new(),
            size_gb: 0.0,
            loaded: any_loaded,
            vram_gb: 0.0,
        }];

        let mut seen = std::collections::HashSet::new();
        seen.insert("auto".to_string());

        for m in detailed {
            if m.is_embedding {
                continue;
            }
            let low_name = m.name.to_ascii_lowercase();
            if low_name.contains("qwen3-coder")
                || low_name.contains("qwen2.5-coder")
                || low_name.starts_with("igorls/")
            {
                continue;
            }
            seen.insert(m.name.clone());
            let mut badge = if m.parameter_size.is_empty() {
                "LOCAL".to_string()
            } else {
                m.parameter_size.to_uppercase()
            };
            if m.loaded {
                badge = "WARM".to_string();
            }
            let mut sub_parts = Vec::new();
            if !m.family.is_empty() {
                sub_parts.push(m.family.clone());
            }
            if !m.quantization.is_empty() {
                sub_parts.push(m.quantization.clone());
            }
            if m.size_gb > 0.0 {
                sub_parts.push(format!("{:.1} GB", m.size_gb));
            }
            if m.loaded && m.vram_gb > 0.0 {
                sub_parts.push(format!("{:.1} GB VRAM", m.vram_gb));
            }
            let sub = if sub_parts.is_empty() {
                "Local Ollama model".to_string()
            } else {
                sub_parts.join(" | ")
            };
            out.push(CorsetModel {
                id: m.name.clone(),
                label: m.name,
                sub,
                badge,
                family: m.family,
                parameter_size: m.parameter_size,
                quantization: m.quantization,
                size_gb: m.size_gb,
                loaded: m.loaded,
                vram_gb: m.vram_gb,
            });
        }

        for (id, sub, badge) in [
            (
                self.ollama.heavy_model.clone(),
                "Heavy local abliterated model | Ollama loopback",
                "27B",
            ),
            (
                self.ollama.fast_model.clone(),
                "Fast local abliterated model | Ollama loopback",
                "12B",
            ),
        ] {
            if !id.is_empty() && seen.insert(id.clone()) {
                out.push(CorsetModel {
                    id: id.clone(),
                    label: id,
                    sub: sub.into(),
                    badge: badge.into(),
                    family: String::new(),
                    parameter_size: String::new(),
                    quantization: String::new(),
                    size_gb: 0.0,
                    loaded: false,
                    vram_gb: 0.0,
                });
            }
        }

        (out, online)
    }

    pub async fn probe_local_ports(&self) -> Vec<CorsetPort> {
        let targets = [
            (
                self.config.port,
                "stalwart-server (Rust Corset UI)",
                format!("http://{}:{}", self.config.host, self.config.port),
            ),
            (
                4173u16,
                "stalwart --corset (Legacy Port)",
                "http://127.0.0.1:4173".into(),
            ),
            (
                11434u16,
                "ollama serve (Local LLM)",
                self.config.ollama_url.clone(),
            ),
            (
                47830u16,
                "stalwart-companion (HUD API)",
                "http://127.0.0.1:47830".into(),
            ),
        ];

        let mut out = Vec::with_capacity(targets.len());
        for (port, proc_name, url) in targets {
            let addr = format!("127.0.0.1:{port}");
            let listening = timeout(Duration::from_millis(180), TcpStream::connect(&addr))
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false);
            out.push(CorsetPort {
                port,
                proc: proc_name.into(),
                url,
                status: if listening { "listening" } else { "idle" }.into(),
            });
        }
        out
    }
}

/// Spawns `stalwart-window.exe` visibly (`SW_SHOWNORMAL` on Windows even when the parent service runs hidden).
pub fn spawn_hidden_window(url: &str) -> bool {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("stalwart-window.exe"));
        }
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        candidates.push(
            PathBuf::from(local_app_data)
                .join("Programs")
                .join("FalconTechnix")
                .join("Stalwart")
                .join("stalwart-window.exe"),
        );
    }

    for bin in candidates {
        if bin.is_file() {
            #[cfg(windows)]
            {
                let mut cmd = std::process::Command::new("cmd.exe");
                cmd.args(["/C", "start", ""]);
                if let Some(dir) = bin.parent() {
                    cmd.arg("/D").arg(dir);
                }
                cmd.arg(&bin).arg(format!("--url={url}"));
                configure_hidden_std(&mut cmd);
                if cmd.spawn().is_ok() {
                    return true;
                }
            }
            #[cfg(not(windows))]
            {
                let mut cmd = std::process::Command::new(&bin);
                cmd.arg(format!("--url={url}"));
                if let Some(dir) = bin.parent() {
                    cmd.current_dir(dir);
                }
                if cmd.spawn().is_ok() {
                    return true;
                }
            }
        }
    }
    false
}

pub async fn run_git_checkout(work_dir: &Path, branch: &str, create: bool) -> (bool, String, Vec<String>, String) {
    let dir_str = work_dir.to_string_lossy().into_owned();
    let mut args = vec!["-C", &dir_str, "checkout"];
    if create {
        args.push("-b");
    }
    args.push(branch);
    let out = match run_hidden_command("git", &args, None, Duration::from_secs(5)).await {
        Ok((_, text)) => text,
        Err(e) => e,
    };
    stalwart_core::invalidate_git_status_cache(work_dir);
    let (branches, cur) = list_git_branches(work_dir);
    (cur == branch, out, branches, cur)
}
