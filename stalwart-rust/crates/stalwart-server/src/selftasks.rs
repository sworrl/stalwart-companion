use crate::orchestrator::OrchestratorStep;
use crate::state::AppState;
use crate::tools::{
    build_agent_system_prompt, classify_tool_route, compute_dynamic_thinking_budget,
    detect_repetition_loop, execute_agent_tool, extract_tool_calls, has_incomplete_tool_call,
    looks_like_stalled_tool_announcement, parse_value_to_tool_calls,
    strip_incomplete_tool_call_tail, ParsedToolCall,
};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use chrono::Local;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use stalwart_core::{
    configure_hidden_std, discover_skills, inspect_stream_chunk, preferred_powershell_exe,
    run_hidden_command, ChatMessage, ChatOptions, CorsetSkill,
};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RegisteredTool {
    pub id: String,
    pub name: String,
    pub description: String,
    pub command_template: String,
    #[serde(default)]
    pub workdir: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub window_title_hint: String,
    #[serde(default)]
    pub installed_by_task: String,
    #[serde(default)]
    pub registered_at: String,
    #[serde(default = "default_true")]
    pub verified: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SelfTaskStep {
    pub timestamp: String,
    pub tool: String,
    pub status: String,
    pub route: Value,
    pub primary: String,
    pub output: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SelfTask {
    pub id: String,
    pub title: String,
    pub instructions: String,
    pub status: String, // queued | running | watching | done | failed | stopped
    pub phase: String,
    #[serde(default)]
    pub window_target: String,
    #[serde(default)]
    pub auto_vision: bool,
    #[serde(default)]
    pub registered_tools: Vec<String>,
    #[serde(default)]
    pub steps: Vec<SelfTaskStep>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub error: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VisionFrameMeta {
    pub seq: u64,
    pub task_id: String,
    pub title: String,
    pub width: u32,
    pub height: u32,
    pub updated_at: String,
    pub has_frame: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct CreateSelfTaskReq {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub instructions: String,
    #[serde(default)]
    pub window_target: String,
    #[serde(default)]
    pub auto_vision: bool,
    #[serde(default)]
    pub run_immediately: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SelfTaskActionReq {
    #[serde(default)]
    pub action: String, // start | stop | delete | capture | send_input
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub mode: String, // window | screen
    #[serde(default)]
    pub keys: String,
    #[serde(default)]
    pub click_x: Option<i32>,
    #[serde(default)]
    pub click_y: Option<i32>,
    #[serde(default)]
    pub hold_ms: Option<u64>,
}

struct VisionBuffer {
    seq: u64,
    meta: VisionFrameMeta,
    png: Vec<u8>,
}

pub struct SelfTaskEngine {
    tasks_path: PathBuf,
    tools_path: PathBuf,
    tasks: Mutex<Vec<SelfTask>>,
    tools: Mutex<Vec<RegisteredTool>>,
    cancels: Mutex<HashMap<String, Arc<AtomicBool>>>,
    vision: Mutex<HashMap<String, VisionBuffer>>,
    seq: AtomicU64,
}

impl SelfTaskEngine {
    pub fn new(repo_dir: &Path) -> Arc<Self> {
        let state_dir = repo_dir.join("state");
        let _ = fs::create_dir_all(&state_dir);
        let tasks_path = state_dir.join("self_tasks.json");
        let tools_path = state_dir.join("agent_tools.json");

        let mut tasks: Vec<SelfTask> = fs::read_to_string(&tasks_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        // Reset interrupted in-flight tasks cleanly on restart
        for t in &mut tasks {
            if t.status == "running" || t.status == "watching" {
                t.status = "stopped".into();
                t.phase = "interrupted on restart".into();
            }
        }

        let tools: Vec<RegisteredTool> = fs::read_to_string(&tools_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();

        Arc::new(Self {
            tasks_path,
            tools_path,
            tasks: Mutex::new(tasks),
            tools: Mutex::new(tools),
            cancels: Mutex::new(HashMap::new()),
            vision: Mutex::new(HashMap::new()),
            seq: AtomicU64::new(1),
        })
    }

    fn persist_tasks_locked(&self, list: &[SelfTask]) {
        if let Some(p) = self.tasks_path.parent() {
            let _ = fs::create_dir_all(p);
        }
        if let Ok(raw) = serde_json::to_string_pretty(list) {
            let _ = fs::write(&self.tasks_path, raw);
        }
    }

    fn persist_tools_locked(&self, list: &[RegisteredTool]) {
        if let Some(p) = self.tools_path.parent() {
            let _ = fs::create_dir_all(p);
        }
        if let Ok(raw) = serde_json::to_string_pretty(list) {
            let _ = fs::write(&self.tools_path, raw);
        }
    }

    pub fn list_tasks(&self) -> Vec<SelfTask> {
        self.tasks.lock().expect("self tasks lock").clone()
    }

    pub fn list_tools(&self) -> Vec<RegisteredTool> {
        self.tools.lock().expect("agent tools lock").clone()
    }

    pub fn snapshot(&self) -> Value {
        json!({
            "ok": true,
            "tasks": self.list_tasks(),
            "tools": self.list_tools(),
            "vision": self.latest_vision_meta(""),
        })
    }

    pub fn create_task(&self, req: CreateSelfTaskReq) -> Result<SelfTask, String> {
        let instr = req.instructions.trim().to_string();
        let title = if req.title.trim().is_empty() {
            instr.lines().next().unwrap_or("Untitled Agent Self-Task").chars().take(64).collect()
        } else {
            req.title.trim().to_string()
        };
        if instr.is_empty() && title.is_empty() {
            return Err("Task instructions or title required".into());
        }
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let now = Local::now().format("%H:%M:%S").to_string();
        let task = SelfTask {
            id: format!("st-{}-{seq}", Local::now().timestamp() % 100000),
            title,
            instructions: if instr.is_empty() { req.title.trim().to_string() } else { instr },
            status: "queued".into(),
            phase: "queued".into(),
            window_target: req.window_target.trim().to_string(),
            auto_vision: req.auto_vision,
            registered_tools: Vec::new(),
            steps: Vec::new(),
            summary: String::new(),
            error: String::new(),
            created_at: now.clone(),
            updated_at: now,
        };
        let mut guard = self.tasks.lock().expect("self tasks lock");
        guard.insert(0, task.clone());
        self.persist_tasks_locked(&guard);
        Ok(task)
    }

    pub fn register_tool(&self, mut tool: RegisteredTool) -> Result<RegisteredTool, String> {
        tool.name = tool.name.trim().to_string();
        tool.command_template = tool.command_template.trim().to_string();
        if tool.name.is_empty() || tool.command_template.is_empty() {
            return Err("Tool name and command_template are required".into());
        }
        if tool.id.trim().is_empty() {
            let slug: String = tool
                .name
                .to_ascii_lowercase()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect();
            tool.id = slug.trim_matches('_').to_string();
        } else {
            tool.id = tool.id.trim().to_ascii_lowercase();
        }
        if tool.category.trim().is_empty() {
            tool.category = "custom-suite".into();
        }
        if tool.registered_at.trim().is_empty() {
            tool.registered_at = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        }

        let mut guard = self.tools.lock().expect("agent tools lock");
        guard.retain(|t| t.id != tool.id);
        guard.insert(0, tool.clone());
        self.persist_tools_locked(&guard);

        if !tool.installed_by_task.is_empty() {
            let mut tguard = self.tasks.lock().expect("self tasks lock");
            if let Some(st) = tguard.iter_mut().find(|t| t.id == tool.installed_by_task) {
                if !st.registered_tools.contains(&tool.id) {
                    st.registered_tools.push(tool.id.clone());
                    self.persist_tasks_locked(&tguard);
                }
            }
        }
        Ok(tool)
    }

    pub fn get_tool(&self, id: &str) -> Option<RegisteredTool> {
        let needle = id.trim().to_ascii_lowercase();
        self.tools
            .lock()
            .expect("agent tools lock")
            .iter()
            .find(|t| t.id == needle || t.name.eq_ignore_ascii_case(id.trim()))
            .cloned()
    }

    pub fn remove_tool(&self, id: &str) -> bool {
        let needle = id.trim();
        let mut guard = self.tools.lock().expect("agent tools lock");
        let before = guard.len();
        guard.retain(|t| t.id != needle && !t.name.eq_ignore_ascii_case(needle));
        let changed = guard.len() != before;
        if changed {
            self.persist_tools_locked(&guard);
        }
        changed
    }

    pub fn default_toolset_scan_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = vec![
            PathBuf::from(r"C:\opt\tools\bin"),
            PathBuf::from(r"C:\opt\tools\src"),
        ];
        if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            let h = PathBuf::from(home);
            dirs.push(h.join(".local").join("bin"));
            dirs.push(h.join("tools"));
            dirs.push(h.join("go").join("bin"));
        }
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            let la = PathBuf::from(&local_app);
            dirs.push(la.join("Programs").join("AssemView"));
            dirs.push(la.join("Programs").join("FalconTechnix").join("AssemView"));
        }
        if let Some(state_dir) = self.tools_path.parent() {
            if let Some(root) = state_dir.parent() {
                dirs.push(root.join("tools"));
            }
        }
        dirs
    }

    pub fn bulk_register_tools(&self, incoming: Vec<RegisteredTool>) -> usize {
        if incoming.is_empty() {
            return 0;
        }
        let now = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let mut guard = self.tools.lock().expect("agent tools lock");
        let mut added_or_updated = 0usize;
        for mut tool in incoming {
            tool.name = tool.name.trim().to_string();
            tool.command_template = tool.command_template.trim().to_string();
            if tool.name.is_empty() || tool.command_template.is_empty() {
                continue;
            }
            tool.id = if tool.id.trim().is_empty() {
                normalize_tool_id(&tool.name)
            } else {
                normalize_tool_id(&tool.id)
            };
            if tool.id.is_empty() {
                continue;
            }
            if tool.category.trim().is_empty() {
                tool.category = infer_tool_category(&tool.name, &tool.command_template).into();
            }
            if tool.description.trim().is_empty() {
                tool.description = format!("Installed {} utility ({})", tool.category, tool.command_template);
            }
            if tool.registered_at.trim().is_empty() {
                tool.registered_at = now.clone();
            }
            if let Some(pos) = guard.iter().position(|t| t.id == tool.id) {
                guard[pos] = tool;
            } else {
                guard.push(tool);
            }
            added_or_updated += 1;
        }
        if added_or_updated > 0 {
            self.persist_tools_locked(&guard);
        }
        added_or_updated
    }

    pub fn sync_toolset_dirs(&self, dirs: &[PathBuf], manifest_path: Option<&Path>) -> (usize, usize) {
        let mut discovered: Vec<RegisteredTool> = Vec::new();
        if let Some(mpath) = manifest_path {
            if let Ok(raw) = fs::read_to_string(mpath) {
                if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                    let arr = val
                        .as_array()
                        .or_else(|| val.get("tools").and_then(|v| v.as_array()));
                    if let Some(items) = arr {
                        for item in items {
                            if let Ok(t) = serde_json::from_value::<RegisteredTool>(item.clone()) {
                                discovered.push(t);
                            }
                        }
                    }
                }
            }
        }
        for dir in dirs {
            if !dir.is_dir() {
                continue;
            }
            // Pick up a tools.json manifest inside the scanned folder if present
            let local_manifest = dir.join("tools.json");
            if local_manifest.is_file() && manifest_path != Some(local_manifest.as_path()) {
                if let Ok(raw) = fs::read_to_string(&local_manifest) {
                    if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                        let arr = val
                            .as_array()
                            .or_else(|| val.get("tools").and_then(|v| v.as_array()));
                        if let Some(items) = arr {
                            for item in items {
                                if let Ok(t) = serde_json::from_value::<RegisteredTool>(item.clone()) {
                                    discovered.push(t);
                                }
                            }
                        }
                    }
                }
            }
            scan_tool_dir_walk(dir, 0, &mut discovered);
        }
        let synced = self.bulk_register_tools(discovered);
        let total = self.tools.lock().expect("agent tools lock").len();
        (synced, total)
    }

    pub fn search_tools(&self, query: &str, category: &str, limit: usize) -> Vec<RegisteredTool> {
        let q = query.trim().to_ascii_lowercase();
        let cat = category.trim().to_ascii_lowercase();
        let max_hits = limit.clamp(1, 100);
        let guard = self.tools.lock().expect("agent tools lock");
        guard
            .iter()
            .filter(|t| {
                let cat_ok = cat.is_empty() || t.category.to_ascii_lowercase().contains(&cat);
                let q_ok = q.is_empty()
                    || t.id.to_ascii_lowercase().contains(&q)
                    || t.name.to_ascii_lowercase().contains(&q)
                    || t.description.to_ascii_lowercase().contains(&q)
                    || t.category.to_ascii_lowercase().contains(&q)
                    || t.command_template.to_ascii_lowercase().contains(&q);
                cat_ok && q_ok
            })
            .take(max_hits)
            .cloned()
            .collect()
    }

    pub fn stop_task(&self, id: &str) -> bool {
        let mut found = false;
        if let Some(flag) = self.cancels.lock().expect("cancel lock").get(id) {
            flag.store(true, Ordering::SeqCst);
            found = true;
        }
        let mut guard = self.tasks.lock().expect("self tasks lock");
        if let Some(t) = guard.iter_mut().find(|x| x.id == id) {
            t.status = "stopped".into();
            t.phase = "stopped by operator".into();
            t.updated_at = Local::now().format("%H:%M:%S").to_string();
            self.persist_tasks_locked(&guard);
            found = true;
        }
        found
    }

    pub fn delete_task(&self, id: &str) -> bool {
        let _ = self.stop_task(id);
        let mut guard = self.tasks.lock().expect("self tasks lock");
        let before = guard.len();
        guard.retain(|t| t.id != id);
        let changed = guard.len() != before;
        if changed {
            self.persist_tasks_locked(&guard);
        }
        changed
    }

    pub fn record_vision(&self, task_id: &str, title: &str, width: u32, height: u32, png: Vec<u8>) -> VisionFrameMeta {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let key = if task_id.trim().is_empty() { "global" } else { task_id.trim() };
        let meta = VisionFrameMeta {
            seq,
            task_id: key.to_string(),
            title: title.to_string(),
            width,
            height,
            updated_at: Local::now().format("%H:%M:%S").to_string(),
            has_frame: !png.is_empty(),
        };
        let mut guard = self.vision.lock().expect("vision lock");
        guard.insert(
            key.to_string(),
            VisionBuffer {
                seq,
                meta: meta.clone(),
                png: png.clone(),
            },
        );
        if key != "global" {
            guard.insert(
                "global".to_string(),
                VisionBuffer {
                    seq,
                    meta: meta.clone(),
                    png,
                },
            );
        }
        meta
    }

    pub fn latest_vision_png(&self, task_id: &str) -> Vec<u8> {
        let key = if task_id.trim().is_empty() { "global" } else { task_id.trim() };
        let guard = self.vision.lock().expect("vision lock");
        guard
            .get(key)
            .or_else(|| guard.get("global"))
            .map(|b| b.png.clone())
            .unwrap_or_default()
    }

    pub fn latest_vision_meta(&self, task_id: &str) -> VisionFrameMeta {
        let key = if task_id.trim().is_empty() { "global" } else { task_id.trim() };
        let guard = self.vision.lock().expect("vision lock");
        guard
            .get(key)
            .or_else(|| guard.get("global"))
            .map(|b| b.meta.clone())
            .unwrap_or_else(|| VisionFrameMeta {
                task_id: key.to_string(),
                ..Default::default()
            })
    }

    fn update_task(&self, id: &str, f: impl FnOnce(&mut SelfTask)) -> Option<SelfTask> {
        let mut guard = self.tasks.lock().expect("self tasks lock");
        let pos = guard.iter().position(|t| t.id == id)?;
        f(&mut guard[pos]);
        guard[pos].updated_at = Local::now().format("%H:%M:%S").to_string();
        let cloned = guard[pos].clone();
        self.persist_tasks_locked(&guard);
        Some(cloned)
    }

    pub fn start_task(&self, app: Arc<AppState>, id: String) -> Result<SelfTask, String> {
        let existing = self
            .update_task(&id, |t| {
                t.status = "running".into();
                t.phase = "initializing".into();
                t.error.clear();
            })
            .ok_or_else(|| format!("Self-task '{id}' not found"))?;

        let cancel_flag = Arc::new(AtomicBool::new(false));
        self.cancels
            .lock()
            .expect("cancel lock")
            .insert(id.clone(), Arc::clone(&cancel_flag));

        app.broadcast_event(json!({
            "type": "self_tasks_updated",
            "tasks": self.list_tasks(),
        }));

        let task_ret = existing.clone();
        tokio::spawn(async move {
            let work_dir = app.runtime.lock().unwrap().work_dir.clone();
            let cve = app.cve_db.stats();
            let tor_addr = app.privacy.detect_tor_socks().await;
            let reg_tools = app.selftasks.list_tools();
            let enabled_skills: Vec<CorsetSkill> = {
                let ds = &app.runtime.lock().unwrap().persisted.disabled_skills;
                discover_skills(&app.config.repo_dir, ds)
                    .into_iter()
                    .filter(|s| s.enabled)
                    .collect()
            };
            let extra_ctx = format!(
                "ACTIVE AGENT SELF-TASK ID: {}\n\
                 Goal Title: {}\n\
                 Target App Window Hint: {}\n\
                 Autonomous Self-Provisioning Directive:\n\
                 - You are executing an assigned Agent Self-Task on the operator's workstation.\n\
                 - Use `run_shell` / `web_fetch` / `go_tool` / `browser_*` (over Proton VPN / Tor only) to find, install, configure, and verify whatever software or suite is requested.\n\
                 - Once installed, call `register_agent_tool` (passing `installed_by_task: \"{}\"` and an accurate `command_template` and `window_title_hint`) so the new capability becomes part of your permanent toolset.\n\
                 - Launch or operate the program via `invoke_agent_tool` (`background: true` for interactive GUI windows), inspect live pixels via `capture_window`, and drive it via `send_window_input` so the operator can watch what you see live.",
                existing.id,
                existing.title,
                if existing.window_target.is_empty() { "(auto-detect)" } else { &existing.window_target },
                existing.id
            );

            let sys_prompt = build_agent_system_prompt(
                "Full access",
                &work_dir,
                &app.config.repo_dir,
                cve.total_cves,
                cve.kev_count,
                tor_addr.as_deref(),
                Some(&extra_ctx),
                true,
                None,
                &reg_tools,
                &enabled_skills,
            );
            let mut messages = vec![
                ChatMessage {
                    role: "system".into(),
                    content: sys_prompt,
                    images: None,
                },
                ChatMessage {
                    role: "user".into(),
                    content: existing.instructions.clone(),
                    images: None,
                },
            ];
            let model = app.ollama.select_model("auto", &existing.instructions, false);
            let mut final_summary = String::new();
            let mut failed_err = String::new();
            let mut active_model = model.clone();
            let mut degen_retries: u8 = 0;
            let mut image_fallback_retries: u8 = 0;
            let mut consecutive_stall_nudges: u8 = 0;
            let mut total_stall_nudges: u8 = 0;
            let mut total_tools_executed = 0usize;
            let mut retry_num_predict_boost: i32 = 0;
            let mut context_overflow_retries: u8 = 0;
            let mut chat_opts = ChatOptions::default();

            for round in 0..60 {
                if cancel_flag.load(Ordering::SeqCst) {
                    break;
                }
                let has_images = messages
                    .iter()
                    .any(|m| m.images.as_ref().is_some_and(|v| !v.is_empty()));
                if has_images && !app.ollama.model_supports_vision(&active_model).await {
                    if let Some(vm) = app.ollama.find_vision_model().await {
                        if vm != active_model {
                            active_model = vm;
                        } else {
                            stalwart_core::OllamaClient::strip_images_with_note(&mut messages);
                        }
                    } else {
                        stalwart_core::OllamaClient::strip_images_with_note(&mut messages);
                    }
                }
                let _ = app.selftasks.update_task(&id, |t| {
                    t.phase = format!("round {} · reasoning", round + 1);
                });
                app.broadcast_event(json!({ "type": "self_tasks_updated", "tasks": app.selftasks.list_tasks() }));

                let (max_thinking_chars, round_num_predict) = compute_dynamic_thinking_budget(
                    &existing.instructions,
                    round,
                    total_tools_executed,
                    true,
                );
                let mut round_opts = chat_opts.clone();
                round_opts.num_predict = (round_num_predict + retry_num_predict_boost).min(16384);
                let _ = stalwart_core::OllamaClient::compact_messages_for_context(
                    &mut messages,
                    round_opts.num_ctx,
                );
                let (tx, mut rx) = tokio::sync::mpsc::channel(64);
                let ollama = app.ollama.clone();
                let m = active_model.clone();
                let msgs = messages.clone();
                let stream_task = tokio::spawn(async move {
                    let _ = ollama.chat_stream_with_options(&m, msgs, round_opts, None, tx).await;
                });

                let mut raw = String::new();
                let mut round_thinking = String::new();
                let mut degen_reason: Option<String> = None;
                let mut native_calls: Vec<ParsedToolCall> = Vec::new();
                let mut round_done_reason = String::new();
                while let Some(item) = rx.recv().await {
                    if cancel_flag.load(Ordering::SeqCst) {
                        stream_task.abort();
                        break;
                    }
                    match item {
                        Ok(ch) => {
                            for raw_tc in ch.tool_calls {
                                native_calls.extend(parse_value_to_tool_calls(raw_tc));
                            }
                            if !ch.thinking.is_empty() {
                                round_thinking.push_str(&ch.thinking);
                                if round_thinking.len() > max_thinking_chars {
                                    degen_reason = Some(format!(
                                        "thinking exceeded dynamic job guard ({max_thinking_chars} chars)"
                                    ));
                                    stream_task.abort();
                                    break;
                                }
                                if let Some(pat) = detect_repetition_loop(&round_thinking) {
                                    degen_reason = Some(pat);
                                    stream_task.abort();
                                    break;
                                }
                            }
                            if !ch.content.is_empty() {
                                raw.push_str(&ch.content);
                                if inspect_stream_chunk(&raw, "selftask", &existing.instructions).is_some() {
                                    failed_err = "Runtime tripwire stopped self-task stream".into();
                                    stream_task.abort();
                                    break;
                                }
                                if let Some(pat) = detect_repetition_loop(&raw) {
                                    degen_reason = Some(pat);
                                    stream_task.abort();
                                    break;
                                }
                            }
                            if ch.done {
                                if !ch.done_reason.is_empty() {
                                    round_done_reason = ch.done_reason.clone();
                                }
                                break;
                            }
                        }
                        Err(e) => {
                            let err_str = e.to_string();
                            if stalwart_core::OllamaClient::is_context_overflow_error(&err_str)
                                && context_overflow_retries < 3
                            {
                                context_overflow_retries += 1;
                                let cur_est =
                                    stalwart_core::OllamaClient::estimate_messages_tokens(&messages);
                                let reported_ctx =
                                    stalwart_core::OllamaClient::parse_context_limit_from_error(
                                        &err_str,
                                    );
                                let target_tokens = match reported_ctx {
                                    Some(lim) => ((lim as usize) * 55) / 100,
                                    None => ((cur_est * 55) / 100).max(4096),
                                }
                                .min(((cur_est * 65) / 100).max(3072));
                                let trimmed =
                                    stalwart_core::OllamaClient::compact_messages_to_token_budget(
                                        &mut messages,
                                        target_tokens,
                                    );
                                let _ = app.selftasks.update_task(&id, |t| {
                                    t.phase = format!(
                                        "compacted {trimmed} chars (retry {context_overflow_retries}/3)"
                                    );
                                });
                                app.broadcast_event(
                                    json!({ "type": "self_tasks_updated", "tasks": app.selftasks.list_tasks() }),
                                );
                                degen_reason = Some("context_compacted".into());
                                break;
                            }
                            if stalwart_core::OllamaClient::is_image_unsupported_error(&err_str)
                                && image_fallback_retries < 2
                            {
                                image_fallback_retries += 1;
                                if image_fallback_retries == 1 {
                                    if let Some(vm) = app.ollama.find_vision_model().await {
                                        if vm != active_model {
                                            active_model = vm;
                                        } else {
                                            stalwart_core::OllamaClient::strip_images_with_note(&mut messages);
                                        }
                                    } else {
                                        stalwart_core::OllamaClient::strip_images_with_note(&mut messages);
                                    }
                                } else {
                                    stalwart_core::OllamaClient::strip_images_with_note(&mut messages);
                                }
                                degen_reason = Some("vision_fallback".into());
                                break;
                            }
                            failed_err = err_str;
                            break;
                        }
                    }
                }

                if cancel_flag.load(Ordering::SeqCst) || !failed_err.is_empty() {
                    break;
                }
                if let Some(reason) = degen_reason {
                    if reason == "vision_fallback" || reason == "context_compacted" {
                        continue;
                    }
                    if degen_retries < 2 {
                        degen_retries += 1;
                        chat_opts.repeat_penalty = 1.22;
                        chat_opts.temperature = 0.45;
                        let _ = app.selftasks.update_task(&id, |t| {
                            t.phase = format!("retry {degen_retries} · broke repetition ({reason})");
                        });
                        app.broadcast_event(json!({ "type": "self_tasks_updated", "tasks": app.selftasks.list_tasks() }));
                        messages.push(ChatMessage {
                            role: "user".into(),
                            content: "Previous generation entered a token repetition loop. Keep thinking under 150 words, avoid escaping giant one-liners, write scripts to disk with write_file instead, and emit your <tool_call> immediately.".into(),
                            images: None,
                        });
                        continue;
                    }
                    failed_err = format!("Aborted after {degen_retries} repetition-loop retries ({reason})");
                    break;
                }

                let (clean, text_calls) = extract_tool_calls(&raw);
                let mut calls = native_calls;
                for tc in text_calls {
                    if !calls.iter().any(|c| c.name == tc.name && c.args == tc.args) {
                        calls.push(tc);
                    }
                }
                let mut rescued_from_thinking = false;
                if calls.is_empty() && !round_thinking.trim().is_empty() {
                    let (_, thinking_calls) = extract_tool_calls(&round_thinking);
                    for tc in thinking_calls {
                        if !calls.iter().any(|c| c.name == tc.name && c.args == tc.args) {
                            calls.push(tc);
                        }
                    }
                    if !calls.is_empty() {
                        rescued_from_thinking = true;
                        let _ = app.selftasks.update_task(&id, |t| {
                            t.phase = format!("rescued {} tool call(s) from reasoning", calls.len());
                        });
                        app.broadcast_event(json!({ "type": "self_tasks_updated", "tasks": app.selftasks.list_tasks() }));
                    }
                }
                if calls.is_empty() {
                    let incomplete_tc = has_incomplete_tool_call(&raw)
                        || (clean.trim().is_empty() && has_incomplete_tool_call(&round_thinking));
                    let cut_by_length = round_done_reason.eq_ignore_ascii_case("length");
                    let empty_after_thinking = clean.trim().is_empty()
                        && (!round_thinking.trim().is_empty() || total_tools_executed > 0);
                    let safe_visible = strip_incomplete_tool_call_tail(&raw);
                    if (consecutive_stall_nudges < 4 && total_stall_nudges < 12)
                        && (incomplete_tc
                            || empty_after_thinking
                            || cut_by_length
                            || looks_like_stalled_tool_announcement(&clean))
                    {
                        consecutive_stall_nudges += 1;
                        total_stall_nudges += 1;
                        if incomplete_tc || cut_by_length {
                            retry_num_predict_boost = (retry_num_predict_boost + 2048).min(8192);
                        }
                        let _ = app.selftasks.update_task(&id, |t| {
                            t.phase = if incomplete_tc {
                                format!("truncated tool call; retrying with larger budget (nudge {consecutive_stall_nudges}/4)")
                            } else if empty_after_thinking {
                                format!("empty content after reasoning; auto-continuing (nudge {consecutive_stall_nudges}/4)")
                            } else if cut_by_length {
                                format!("token limit cutoff; auto-continuing (nudge {consecutive_stall_nudges}/4)")
                            } else {
                                format!("auto-continuing announced step (nudge {consecutive_stall_nudges}/4)")
                            };
                        });
                        app.broadcast_event(json!({ "type": "self_tasks_updated", "tasks": app.selftasks.list_tasks() }));
                        if incomplete_tc || empty_after_thinking {
                            if !safe_visible.is_empty() {
                                messages.push(ChatMessage {
                                    role: "assistant".into(),
                                    content: safe_visible,
                                    images: None,
                                });
                            }
                        } else {
                            messages.push(ChatMessage {
                                role: "assistant".into(),
                                content: raw,
                                images: None,
                            });
                        }
                        let nudge_msg = if incomplete_tc {
                            "Your previous <tool_call> was cut off mid-JSON before closing </tool_call>. Keep thinking brief (under 120 words), split large scripts or host lists into smaller write_file/run_shell chunks if needed, and emit one complete valid <tool_call>...</tool_call> now."
                        } else if empty_after_thinking {
                            "You finished reasoning inside your thinking block without outputting any visible answer or <tool_call> in the response content. Emit your <tool_call>{\"name\":\"...\",\"args\":{...}}</tool_call> block(s) or your final summary directly in the response content now."
                        } else if cut_by_length {
                            "Your previous response hit the token limit and cut off before finishing. Continue right where you left off and emit the required <tool_call> block(s) until the entire job is complete."
                        } else {
                            "Do NOT stop for a progress update or announcement. Immediately emit the actual <tool_call>{\"name\":\"...\",\"args\":{...}}</tool_call> block(s) for the next step and keep executing until the entire job is finished."
                        };
                        messages.push(ChatMessage {
                            role: "user".into(),
                            content: nudge_msg.into(),
                            images: None,
                        });
                        continue;
                    }
                    final_summary = strip_incomplete_tool_call_tail(&clean);
                    break;
                }
                consecutive_stall_nudges = 0;
                retry_num_predict_boost = 0;
                total_tools_executed += calls.len();

                let assistant_record = if rescued_from_thinking && raw.trim().is_empty() {
                    calls
                        .iter()
                        .map(|tc| {
                            format!(
                                "<tool_call>{{\"name\":{},\"args\":{}}}</tool_call>",
                                serde_json::to_string(&tc.name).unwrap_or_default(),
                                serde_json::to_string(&tc.args).unwrap_or_else(|_| "{}".into())
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                } else {
                    raw
                };
                messages.push(ChatMessage {
                    role: "assistant".into(),
                    content: assistant_record,
                    images: None,
                });

                let mut summary_for_model = String::new();
                let mut next_images = Vec::new();
                let cur_tor = app.privacy.detect_tor_socks().await;
                for tc in &calls {
                    if cancel_flag.load(Ordering::SeqCst) {
                        break;
                    }
                    let _route = classify_tool_route(&tc.name, true, cur_tor.as_deref(), None, None);
                    let _ = app.selftasks.update_task(&id, |t| {
                        t.phase = format!("running {}", tc.name);
                    });
                    app.broadcast_event(json!({ "type": "self_tasks_updated", "tasks": app.selftasks.list_tasks() }));

                    let mut outcome = execute_agent_tool(&app, tc, "Full access", true).await;
                    let done_route = classify_tool_route(&tc.name, true, cur_tor.as_deref(), None, Some(&outcome.result_text));
                    let st_label = if outcome.result_text.contains("CLANDESTINE_FAIL_CLOSED") {
                        "blocked"
                    } else if outcome.result_text.starts_with("Error") {
                        "failed"
                    } else {
                        "ok"
                    };
                    let step_rec = SelfTaskStep {
                        timestamp: Local::now().format("%H:%M:%S").to_string(),
                        tool: tc.name.clone(),
                        status: st_label.into(),
                        route: done_route,
                        primary: tc.args.to_string().chars().take(120).collect(),
                        output: outcome.result_text.chars().take(2400).collect(),
                    };
                    let _ = app.selftasks.update_task(&id, |t| {
                        t.steps.push(step_rec);
                        if t.steps.len() > 60 {
                            let excess = t.steps.len() - 60;
                            t.steps.drain(..excess);
                        }
                    });
                    app.broadcast_event(json!({ "type": "self_tasks_updated", "tasks": app.selftasks.list_tasks() }));
                    let bounded_for_model = stalwart_core::OllamaClient::truncate_head_tail(
                        &outcome.result_text,
                        3400,
                        900,
                        "\n...[tool output truncated for model context]...\n",
                    );
                    summary_for_model.push_str(&format!("\n[{}]\n{}\n", tc.name, bounded_for_model));
                    if let Some(img) = outcome.image_b64.take() {
                        next_images.push(img);
                    }
                }

                // Auto-capture target window if requested
                if existing.auto_vision && !existing.window_target.is_empty() {
                    if let Ok((png, wtitle, w, h)) = capture_window_png(&existing.window_target, "window").await {
                        let meta = app.selftasks.record_vision(&id, &wtitle, w, h, png);
                        app.broadcast_event(json!({ "type": "vision_frame", "meta": meta }));
                    }
                }

                messages.push(ChatMessage {
                    role: "user".into(),
                    content: format!("Tool results:{summary_for_model}\nIf the requested job still has remaining steps, checks, or verifications, IMMEDIATELY emit the next <tool_call> block(s) now and keep executing without stopping for a status summary. Only write a final summary without <tool_call> once the ENTIRE task is done and verified."),
                    images: if next_images.is_empty() { None } else { Some(next_images) },
                });
            }

            let canceled = cancel_flag.load(Ordering::SeqCst);
            if !canceled {
                let (synced, _total) = app
                    .selftasks
                    .sync_toolset_dirs(&app.selftasks.default_toolset_scan_dirs(), None);
                if synced > 0 {
                    app.broadcast_event(json!({
                        "type": "agent_tools_updated",
                        "tools": app.selftasks.list_tools(),
                    }));
                }
            }
            app.selftasks.cancels.lock().expect("cancel lock").remove(&id);
            let _ = app.selftasks.update_task(&id, |t| {
                if canceled {
                    t.status = "stopped".into();
                    t.phase = "stopped by operator".into();
                } else if !failed_err.is_empty() {
                    t.status = "failed".into();
                    t.phase = "error".into();
                    t.error = failed_err;
                } else {
                    t.status = "done".into();
                    t.phase = "complete".into();
                    t.summary = if final_summary.is_empty() {
                        "Completed autonomous self-task steps.".into()
                    } else {
                        final_summary
                    };
                }
            });
            app.broadcast_event(json!({
                "type": "self_tasks_updated",
                "tasks": app.selftasks.list_tasks(),
            }));
        });

        Ok(task_ret)
    }
}

pub fn encode_ps_utf16_b64(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for u in script.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    BASE64_STD.encode(bytes)
}

/// Captures a matching Windows application window or full primary screen to PNG bytes cleanly (zero visible console).
pub async fn capture_window_png(
    title_contains: &str,
    mode: &str,
) -> Result<(Vec<u8>, String, u32, u32), String> {
    #[cfg(not(windows))]
    {
        let _ = (title_contains, mode);
        return Err("Window capture requires Windows".into());
    }
    #[cfg(windows)]
    {
        let safe_needle = title_contains.replace('\'', "''");
        let want_screen = mode.eq_ignore_ascii_case("screen") || safe_needle.trim().is_empty();
        let tmp_png = std::env::temp_dir().join(format!(
            "corset_vision_{}.png",
            std::process::id()
        ));
        let tmp_str = tmp_png.to_string_lossy().replace('\'', "''");
        let ps = format!(
            r#"
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms
$code = @"
using System;
using System.Runtime.InteropServices;
public class WinCap {{
  [StructLayout(LayoutKind.Sequential)] public struct RECT {{ public int Left; public int Top; public int Right; public int Bottom; }}
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdcBlt, uint nFlags);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
}}
"@
Add-Type -TypeDefinition $code -ErrorAction SilentlyContinue
[WinCap]::SetProcessDPIAware() | Out-Null
$needle = '{safe_needle}'
$useScreen = {use_screen}
$rect = New-Object WinCap+RECT
$matchedTitle = 'Primary Display'
$hwnd = [IntPtr]::Zero
if (-not $useScreen -and $needle -ne '') {{
  $p = Get-Process | Where-Object {{ $_.MainWindowHandle -ne 0 -and ($_.MainWindowTitle -like "*$needle*" -or $_.ProcessName -like "*$needle*") }} | Select-Object -First 1
  if ($p) {{
    $hwnd = $p.MainWindowHandle
    $matchedTitle = $p.MainWindowTitle
    [WinCap]::GetWindowRect($hwnd, [ref]$rect) | Out-Null
  }}
}}
if ($hwnd -eq [IntPtr]::Zero -or ($rect.Right - $rect.Left) -lt 40 -or ($rect.Bottom - $rect.Top) -lt 40) {{
  $bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
  $rect.Left = $bounds.Left; $rect.Top = $bounds.Top; $rect.Right = $bounds.Right; $rect.Bottom = $bounds.Bottom
  $hwnd = [IntPtr]::Zero
}}
$w = [Math]::Max(64, $rect.Right - $rect.Left)
$h = [Math]::Max(64, $rect.Bottom - $rect.Top)
$bmp = New-Object System.Drawing.Bitmap($w, $h)
$gfx = [System.Drawing.Graphics]::FromImage($bmp)
$okPrint = $false
if ($hwnd -ne [IntPtr]::Zero) {{
  $hdc = $gfx.GetHdc()
  try {{ $okPrint = [WinCap]::PrintWindow($hwnd, $hdc, 2) }} finally {{ $gfx.ReleaseHdc($hdc) }}
}}
if (-not $okPrint) {{
  $gfx.CopyFromScreen($rect.Left, $rect.Top, 0, 0, (New-Object System.Drawing.Size($w, $h)))
}}
$gfx.Dispose()
$bmp.Save('{tmp_str}', [System.Drawing.Imaging.ImageFormat]::Png)
$bmp.Dispose()
[PSCustomObject]@{{ title = $matchedTitle; width = $w; height = $h }} | ConvertTo-Json -Compress
"#,
            use_screen = if want_screen { "$true" } else { "$false" },
            safe_needle = safe_needle,
            tmp_str = tmp_str
        );

        let enc = encode_ps_utf16_b64(&ps);
        let (ok, out) = run_hidden_command(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-EncodedCommand", &enc],
            None,
            Duration::from_secs(10),
        )
        .await?;
        if !ok {
            return Err(format!("Capture failed: {out}"));
        }
        let png = fs::read(&tmp_png).map_err(|e| format!("Failed reading screenshot PNG: {e}"))?;
        let _ = fs::remove_file(&tmp_png);
        let meta: Value = serde_json::from_str(out.trim()).unwrap_or_else(|_| json!({}));
        let wtitle = meta.get("title").and_then(|v| v.as_str()).unwrap_or("Display").to_string();
        let w = meta.get("width").and_then(|v| v.as_u64()).unwrap_or(1280) as u32;
        let h = meta.get("height").and_then(|v| v.as_u64()).unwrap_or(720) as u32;
        Ok((png, wtitle, w, h))
    }
}

/// Sends keyboard keys or left mouse clicks to a matching application window cleanly via Win32.
pub async fn send_window_input_win32(
    title_contains: &str,
    keys: &str,
    click_x: Option<i32>,
    click_y: Option<i32>,
    hold_ms: u64,
) -> Result<String, String> {
    #[cfg(not(windows))]
    {
        let _ = (title_contains, keys, click_x, click_y, hold_ms);
        return Err("Window input requires Windows".into());
    }
    #[cfg(windows)]
    {
        let safe_needle = title_contains.replace('\'', "''");
        let safe_keys = keys.replace('\'', "''");
        let cx = click_x.unwrap_or(-1);
        let cy = click_y.unwrap_or(-1);
        let ps = format!(
            r#"
Add-Type -AssemblyName System.Windows.Forms
$code = @"
using System;
using System.Runtime.InteropServices;
public class WinIn {{
  [StructLayout(LayoutKind.Sequential)] public struct RECT {{ public int Left; public int Top; public int Right; public int Bottom; }}
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, int dx, int dy, uint dwData, int dwExtraInfo);
}}
"@
Add-Type -TypeDefinition $code -ErrorAction SilentlyContinue
$needle = '{safe_needle}'
$rect = New-Object WinIn+RECT
$hwnd = [IntPtr]::Zero
if ($needle -ne '') {{
  $p = Get-Process | Where-Object {{ $_.MainWindowHandle -ne 0 -and ($_.MainWindowTitle -like "*$needle*" -or $_.ProcessName -like "*$needle*") }} | Select-Object -First 1
  if ($p) {{
    $hwnd = $p.MainWindowHandle
    [WinIn]::SetForegroundWindow($hwnd) | Out-Null
    [WinIn]::GetWindowRect($hwnd, [ref]$rect) | Out-Null
    Start-Sleep -Milliseconds 80
  }}
}}
$cx = {cx}; $cy = {cy}
if ($cx -ge 0 -and $cy -ge 0) {{
  $absX = if ($hwnd -ne [IntPtr]::Zero) {{ $rect.Left + $cx }} else {{ $cx }}
  $absY = if ($hwnd -ne [IntPtr]::Zero) {{ $rect.Top + $cy }} else {{ $cy }}
  [WinIn]::SetCursorPos($absX, $absY) | Out-Null
  [WinIn]::mouse_event(2, 0, 0, 0, 0)
  Start-Sleep -Milliseconds {hold_ms}
  [WinIn]::mouse_event(4, 0, 0, 0, 0)
}}
$k = '{safe_keys}'
if ($k -ne '') {{
  [System.Windows.Forms.SendKeys]::SendWait($k)
}}
Write-Output ("input ok hwnd=" + $hwnd + " keys=" + $k + " click=" + $cx + "," + $cy)
"#,
            safe_needle = safe_needle,
            cx = cx,
            cy = cy,
            hold_ms = hold_ms.clamp(25, 1000),
            safe_keys = safe_keys
        );
        let enc = encode_ps_utf16_b64(&ps);
        let (ok, out) = run_hidden_command(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-EncodedCommand", &enc],
            None,
            Duration::from_secs(8),
        )
        .await?;
        if !ok {
            return Err(format!("Input failed: {out}"));
        }
        Ok(out.trim().to_string())
    }
}

pub fn launch_detached_command(cmd_line: &str, workdir: &Path) -> Result<u32, String> {
    let mut cmd = Command::new(preferred_powershell_exe());
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", cmd_line])
        .current_dir(workdir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    configure_hidden_std(&mut cmd);
    let child = cmd.spawn().map_err(|e| format!("Failed spawning background tool: {e}"))?;
    Ok(child.id())
}

fn normalize_tool_id(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = false;
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_sep = false;
        } else if (ch == '-' || ch == '_' || ch == '.' || ch == ' ') && !prev_sep && !out.is_empty() {
            out.push('_');
            prev_sep = true;
        }
    }
    out.trim_matches('_').to_string()
}

fn infer_tool_category(name: &str, cmd: &str) -> &'static str {
    let low = format!("{} {}", name, cmd).to_ascii_lowercase();
    if ["amass", "subfinder", "assetfinder", "dns", "gobuster", "feroxbuster", "ffuf", "httpx", "naabu", "nmap", "masscan", "theharvester", "sherlock", "rustscan", "katana", "gau", "nuclei"]
        .iter()
        .any(|k| low.contains(k))
    {
        return "recon";
    }
    if ["burp", "caido", "zap", "sqlmap", "mitmproxy", "dalfox", "wfuzz", "nikto", "wpscan", "dirsearch", "arjun", "commix", "whatweb"]
        .iter()
        .any(|k| low.contains(k))
    {
        return "web";
    }
    if ["wireshark", "tshark", "tcpdump", "responder", "chisel", "ligolo", "netexec", "impacket", "aircrack", "bettercap", "ncrack"]
        .iter()
        .any(|k| low.contains(k))
    {
        return "network";
    }
    if ["metasploit", "msfconsole", "sliver", "adaptix", "bloodhound", "mimikatz", "rubeus", "certipy", "bloodyad", "evil-winrm", "peass"]
        .iter()
        .any(|k| low.contains(k))
    {
        return "exploit";
    }
    if ["ghidra", "radare", "rizin", "cutter", "jadx", "ollydbg", "upx", "yara", "capstone"]
        .iter()
        .any(|k| low.contains(k))
    {
        return "reversing";
    }
    if ["autopsy", "chainsaw", "bulk_extractor", "testdisk", "exiftool", "volatility", "clam"]
        .iter()
        .any(|k| low.contains(k))
    {
        return "forensics";
    }
    if ["gnuradio", "gqrx", "proxmark", "flashrom", "openocd", "rtl", "sdr"]
        .iter()
        .any(|k| low.contains(k))
    {
        return "sdr-hw";
    }
    if ["hashcat", "john", "ophcrack", "openssl", "stunnel"]
        .iter()
        .any(|k| low.contains(k))
    {
        return "crypto";
    }
    "utility"
}

fn scan_tool_dir_walk(dir: &Path, depth: usize, out: &mut Vec<RegisteredTool>) {
    if depth > 2 || out.len() >= 1000 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for ent in rd.flatten() {
        if out.len() >= 1000 {
            break;
        }
        let path = ent.path();
        let fname = ent.file_name().to_string_lossy().to_string();
        let low = fname.to_ascii_lowercase();
        if path.is_dir() {
            if !matches!(low.as_str(), ".git" | "__pycache__" | "node_modules" | "venv" | ".venv") {
                scan_tool_dir_walk(&path, depth + 1, out);
            }
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
        if !matches!(ext.as_str(), "exe" | "bat" | "cmd" | "ps1" | "py") {
            continue;
        }
        if low.starts_with("unins") || low.starts_with("setup") || low.contains("redist") || fname.starts_with('_') {
            continue;
        }
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or(&fname);
        let id = normalize_tool_id(stem);
        if id.is_empty() {
            continue;
        }
        let path_raw = path.to_string_lossy().to_string();
        let path_str = path_raw.strip_prefix(r"\\?\").unwrap_or(&path_raw).to_string();
        let wd_raw = dir.to_string_lossy().to_string();
        let wd_str = wd_raw.strip_prefix(r"\\?\").unwrap_or(&wd_raw).to_string();
        let cmd = match ext.as_str() {
            "py" => format!("python \"{path_str}\" {{{{args}}}}"),
            "ps1" => format!("{} -File \"{path_str}\" {{{{args}}}}", preferred_powershell_exe()),
            _ => format!("\"{path_str}\" {{{{args}}}}"),
        };
        let category = infer_tool_category(stem, &path_str).to_string();
        out.push(RegisteredTool {
            id,
            name: stem.to_string(),
            description: format!("Discovered {category} tool at {path_str}"),
            command_template: cmd,
            workdir: wd_str,
            category,
            verified: true,
            ..Default::default()
        });
    }
}

pub fn format_registered_tools_prompt(tools: &[RegisteredTool]) -> String {
    if tools.is_empty() {
        return "None yet (use `register_agent_tool` or `sync_agent_toolset` after installing any suite so it persists across restarts).".into();
    }
    if tools.len() <= 24 {
        return tools
            .iter()
            .map(|t| {
                format!(
                    "- `{}` ({}): {} | cmd=`{}` | window_hint=`{}`",
                    t.id, t.category, t.description, t.command_template, t.window_title_hint
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
    }
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for t in tools {
        let key = if t.category.trim().is_empty() {
            "utility".to_string()
        } else {
            t.category.trim().to_string()
        };
        *counts.entry(key).or_insert(0) += 1;
    }
    let cat_summary = counts
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join(", ");
    let sample_ids = tools
        .iter()
        .take(20)
        .map(|t| t.id.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "{} tools installed and indexed in state/agent_tools.json ({cat_summary}).\nSample IDs (first 20): {sample_ids}\nUse `search_agent_tools` {{\"query\":\"<name>\"}} to look up exact commands for any tool before calling `invoke_agent_tool`.",
        tools.len()
    )
}

/// Ensures OrchestratorStep stays referenced when selftasks module is compiled cleanly.
pub fn _step_marker(s: &str) -> OrchestratorStep {
    OrchestratorStep {
        id: 1,
        title: s.into(),
        status: "done".into(),
        assigned_role: "executor".into(),
        notes: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_self_tasks_and_tools_persistence() {
        let dir = std::env::temp_dir().join("stalwart_selftasks_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let eng = SelfTaskEngine::new(&dir);
        assert!(eng.list_tasks().is_empty());
        assert!(eng.list_tools().is_empty());

        let task = eng
            .create_task(CreateSelfTaskReq {
                title: "Provision Sample Utility".into(),
                instructions: "Find, install, register, and test utility".into(),
                window_target: "SampleWindow".into(),
                auto_vision: true,
                run_immediately: false,
            })
            .unwrap();
        assert_eq!(task.status, "queued");
        assert!(task.auto_vision);

        let tool = eng
            .register_tool(RegisteredTool {
                id: "sample_cli".into(),
                name: "Sample CLI".into(),
                description: "Custom tool added by agent".into(),
                command_template: "sample.exe {{args}}".into(),
                installed_by_task: task.id.clone(),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(tool.id, "sample_cli");

        // Verify persistence on reload
        let eng2 = SelfTaskEngine::new(&dir);
        assert_eq!(eng2.list_tasks().len(), 1);
        assert_eq!(eng2.list_tools().len(), 1);
        assert_eq!(eng2.list_tasks()[0].registered_tools, vec!["sample_cli".to_string()]);
        assert!(format_registered_tools_prompt(&eng2.list_tools()).contains("sample_cli"));
        assert!(eng2.remove_tool("sample_cli"));
        assert!(eng2.delete_task(&task.id));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_sync_toolset_dirs_and_compact_prompt() {
        let dir = std::env::temp_dir().join("stalwart_sync_tools_test");
        let bin_dir = dir.join("bin");
        let state_dir = dir.join("state");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        fs::write(bin_dir.join("amass.exe"), b"").unwrap();
        fs::write(bin_dir.join("sqlmap.py"), b"print(1)").unwrap();
        fs::write(bin_dir.join("unins000.exe"), b"").unwrap();

        let eng = SelfTaskEngine::new(&state_dir);
        let (synced, total) = eng.sync_toolset_dirs(&[bin_dir.clone()], None);
        assert_eq!(synced, 2);
        assert_eq!(total, 2);
        assert!(eng.get_tool("amass").is_some());
        assert!(eng.get_tool("unins000").is_none());

        let hits = eng.search_tools("sql", "web", 10);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "sqlmap");

        let mut many = Vec::new();
        for i in 0..30 {
            many.push(RegisteredTool {
                id: format!("tool_{i}"),
                name: format!("Tool {i}"),
                description: format!("Desc {i}"),
                command_template: format!("tool_{i}.exe {{{{args}}}}"),
                category: "recon".into(),
                ..Default::default()
            });
        }
        eng.bulk_register_tools(many);
        let summary = format_registered_tools_prompt(&eng.list_tools());
        assert!(summary.contains("32 tools installed"));
        assert!(summary.contains("search_agent_tools"));

        let _ = fs::remove_dir_all(&dir);
    }
}
