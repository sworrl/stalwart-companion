use crate::orchestrator::{OrchestratorApproveReq, OrchestratorStartReq, OrchestratorSubagentReq};
use crate::selftasks::{
    capture_window_png, encode_ps_utf16_b64, send_window_input_win32, CreateSelfTaskReq,
    SelfTaskActionReq,
};
use crate::state::{run_git_checkout, spawn_hidden_window, AppState, QueuedTurnMessage, ToolDiagEvent};
use crate::tools::{
    auto_cve_posture_sweep, auto_recall_skills_for_prompt, build_agent_system_prompt,
    classify_tool_error_tag, classify_tool_route, compute_dynamic_thinking_budget,
    detect_repetition_loop, execute_agent_tool, extract_tool_calls, find_tool_call_tag_start,
    format_cve_records_for_model, format_search_report_for_model, has_incomplete_tool_call,
    investigate_target_multi, looks_like_stalled_tool_announcement, parse_value_to_tool_calls,
    strip_incomplete_tool_call_tail, tool_result_looks_failed, ParsedToolCall,
};
use async_stream::stream;
use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Local, Utc};
use futures_util::Stream;
use serde::Deserialize;
use serde_json::{json, Value};
use stalwart_core::{
    anon_ct_subdomains, anon_dns_lookup, anon_onion_probe, anon_rdap_lookup,
    build_media_workspace_patch, build_workspace_tree, classify_research_intent,
    classify_viewer_and_mime, compute_onboarding_status, delete_managed_skill, detect_auto_geo,
    discover_skills, discover_workspaces, expand_user, geocode_place_name, import_external_skills,
    inspect_stream_chunk, is_clandestine_intent, list_git_branches, organize_media_dir,
    preferred_powershell_exe, preload_workspace_files, read_rich_file_sync, read_skill_markdown,
    resolve_safe_path, resolve_viewable_path, run_hidden_command, run_setup, save_managed_skill,
    scan_workspace_problems, usenet_provider_presets, write_workspace_file_sync, BrowserActionReq,
    ChatMessage, ChatOptions, CorsetAutomation, CorsetJob, CorsetOperatorProfile, CorsetSkill,
    CorsetWorkspace, MuxActionReq, MuxOpenReq, OnboardingStatus, ResearchIntent,
    UsenetConfigUpdate, WeatherSnapshot, gather_setup_status, launch_standalone_updater,
    DEFAULT_NUM_CTX, STALWART_VERSION,
};
use stalwart_gguf::{sanitize_gguf, scan_ollama_store};
use std::collections::HashMap;
use std::convert::Infallible;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tower_http::cors::CorsLayer;

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/status", get(handle_status))
        .route("/api/vram", get(handle_vram_get).post(handle_vram_post))
        .route("/api/corset/bootstrap", get(handle_bootstrap))
        .route("/api/corset/turn", post(handle_turn_sse))
        .route("/api/corset/turn/queue", post(handle_turn_queue_post))
        .route("/api/corset/turn/queue/remove", post(handle_turn_queue_remove))
        .route("/api/corset/stop", post(handle_stop))
        .route("/api/corset/media/list", get(handle_media_list))
        .route("/api/corset/media/organize", post(handle_media_organize))
        .route("/api/corset/model", post(handle_model))
        .route("/api/corset/telemetry", get(handle_telemetry))
        .route("/api/corset/weather", get(handle_weather))
        .route("/api/corset/location", get(handle_weather))
        .route(
            "/api/corset/gamemode",
            get(handle_gamemode_get).post(handle_gamemode_post),
        )
        .route("/api/corset/events", get(handle_events_sse))
        .route("/api/corset/files", get(handle_files))
        .route("/api/corset/file", get(handle_file_get).post(handle_file_post))
        .route("/api/corset/file/raw", get(handle_file_raw))
        .route("/api/corset/file/open", post(handle_file_open_os))
        .route("/api/corset/file/pick", post(handle_file_pick_dialog))
        .route(
            "/api/corset/workspace",
            get(handle_workspace_get).post(handle_workspace_post),
        )
        .route("/api/corset/workspace/pick", post(handle_workspace_pick))
        .route(
            "/api/corset/branch",
            get(handle_branch_get).post(handle_branch_post),
        )
        .route(
            "/api/corset/state",
            get(handle_state_get).post(handle_state_post),
        )
        .route("/api/corset/problems", get(handle_problems))
        .route("/api/corset/ports", get(handle_ports))
        .route("/api/corset/jobs", get(handle_jobs_get).post(handle_jobs_post))
        .route(
            "/api/corset/automations",
            get(handle_automations_get).post(handle_automations_post),
        )
        .route(
            "/api/corset/activity",
            get(handle_activity_get).post(handle_activity_post),
        )
        .route(
            "/api/corset/coop",
            get(handle_activity_get).post(handle_activity_post),
        )
        .route("/api/corset/audit", get(handle_audit))
        .route("/api/corset/diagnostics", get(handle_diagnostics))
        .route(
            "/api/corset/gguf-audit",
            get(handle_gguf_audit_get).post(handle_gguf_audit_post),
        )
        .route(
            "/api/corset/osint",
            get(handle_osint_get).post(handle_osint_post),
        )
        .route(
            "/api/corset/onboarding",
            get(handle_onboarding_get).post(handle_onboarding_post),
        )
        .route("/api/corset/tactical", get(handle_tactical).post(handle_tactical))
        .route("/api/corset/national-metrics", get(handle_national_metrics))
        .route("/api/corset/window", post(handle_window))
        .route("/api/corset/ui/reload", post(handle_ui_reload))
        .route("/api/corset/maintenance/pre-update", post(handle_pre_update))
        .route("/api/corset/updater/status", get(handle_updater_status))
        .route("/api/corset/updater/check", post(handle_updater_check))
        .route("/api/corset/updater/settings", post(handle_updater_settings))
        .route("/api/corset/updater/install", post(handle_updater_install))
        .route("/api/corset/updater/launch-gui", post(handle_updater_launch_gui))
        .route("/api/corset/terminal", post(handle_terminal))
        .route("/api/corset/approve", post(handle_approve))
        .route("/api/corset/search", post(handle_search))
        .route("/api/corset/cve/stats", get(handle_cve_stats))
        .route("/api/corset/cve/search", get(handle_cve_search))
        .route("/api/corset/cve/sync", post(handle_cve_sync))
        .route("/api/corset/cve/reload", post(handle_cve_reload))
        .route("/api/corset/setup/status", get(handle_setup_status))
        .route("/api/corset/setup/run", post(handle_setup_run))
        .route("/api/corset/privacy/status", get(handle_privacy_status))
        .route("/api/corset/privacy/mode", post(handle_privacy_mode))
        .route("/api/corset/privacy/tor/install", post(handle_privacy_tor_install))
        .route("/api/corset/privacy/tor/start", post(handle_privacy_tor_start))
        .route("/api/corset/privacy/tor/stop", post(handle_privacy_tor_stop))
        .route("/api/corset/privacy/wipe", post(handle_privacy_wipe))
        .route("/api/corset/privacy/verify-exit", post(handle_privacy_verify_exit))
        .route("/api/corset/privacy/rotate", post(handle_privacy_rotate))
        .route("/api/corset/privacy/heal", post(handle_privacy_heal))
        .route(
            "/api/corset/privacy/usenet",
            get(handle_privacy_usenet_get).post(handle_privacy_usenet_save),
        )
        .route("/api/corset/privacy/usenet/test", post(handle_privacy_usenet_test))
        .route("/api/corset/anon/dns", post(handle_anon_dns))
        .route("/api/corset/anon/rdap", post(handle_anon_rdap))
        .route("/api/corset/anon/probe", post(handle_anon_probe))
        .route("/api/corset/anon/ct", post(handle_anon_ct))
        .route("/api/corset/anon/usenet/query", post(handle_anon_usenet_query))
        .route("/api/corset/mux/status", get(handle_mux_status))
        .route("/api/corset/mux/lane", post(handle_mux_open_lane))
        .route("/api/corset/mux/lane/delete", post(handle_mux_close_lane))
        .route("/api/corset/mux/action", post(handle_mux_action))
        .route("/api/corset/mux/screenshot", get(handle_mux_screenshot))
        .route("/api/corset/mux/wipe", post(handle_mux_wipe))
        .route("/api/corset/orchestrator/state", get(handle_orchestrator_state))
        .route("/api/corset/orchestrator/start", post(handle_orchestrator_start))
        .route("/api/corset/orchestrator/approve", post(handle_orchestrator_approve))
        .route("/api/corset/orchestrator/subagent", post(handle_orchestrator_subagent))
        .route("/api/corset/orchestrator/stop", post(handle_orchestrator_stop))
        .route(
            "/api/corset/self-improve",
            get(handle_self_improve_get).post(handle_self_improve_post),
        )
        .route(
            "/api/corset/self-tasks",
            get(handle_self_tasks_get).post(handle_self_tasks_post),
        )
        .route("/api/corset/self-tasks/action", post(handle_self_tasks_action))
        .route("/api/corset/self-tasks/vision", get(handle_self_tasks_vision))
        .route("/api/corset/tools", get(handle_tools_get))
        .route("/api/corset/tools/delete", post(handle_tools_delete))
        .route("/api/corset/tools/sync", post(handle_tools_sync))
        .route("/api/corset/skills", get(handle_skills_get))
        .route("/api/corset/skills/read", get(handle_skills_read))
        .route("/api/corset/skills/import", post(handle_skills_import))
        .route("/api/corset/skills/toggle", post(handle_skills_toggle))
        .route("/api/corset/skills/create", post(handle_skills_create))
        .route("/api/corset/skills/delete", post(handle_skills_delete))
        .route("/api/corset/browser/state", get(handle_browser_state))
        .route("/api/corset/browser/action", post(handle_browser_action))
        .route("/api/corset/browser/screenshot", get(handle_browser_screenshot))
        .route("/api/corset/voice", get(handle_voice).post(handle_voice))
        .route("/api/corset/tts", post(handle_tts))
        .fallback(get(handle_static))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

fn no_store_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate, max-age=0"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(header::EXPIRES, HeaderValue::from_static("0"));
    headers
}

fn mime_for_path(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    }
}

fn file_mtime_ms(path: &Path) -> u128 {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis())
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0)
        })
}

async fn handle_static(State(state): State<Arc<AppState>>, uri: Uri) -> Response {
    let raw_path = uri.path();
    let mapped = match raw_path {
        "/" | "/index.html" => "index.html",
        "/app" => "browser-app.html",
        "/docs" => "browser-docs.html",
        other => other.trim_start_matches('/'),
    };

    if mapped.contains("..") {
        return (StatusCode::BAD_REQUEST, "invalid path").into_response();
    }

    let ui_dir = &state.config.ui_dir;
    let target = match resolve_safe_path(ui_dir, mapped) {
        Ok(p) => p,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid path").into_response(),
    };

    if !target.is_file() {
        if mapped == "index.html" {
            let fallback_html = format!(
                "<!doctype html><html><head><meta charset=\"utf-8\"><title>Stalwart Corset (Rust)</title></head><body><h1>Stalwart Corset Rust Server</h1><p>UI directory not found at {}</p></body></html>",
                ui_dir.display()
            );
            let mut headers = no_store_headers();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            return (StatusCode::OK, headers, fallback_html).into_response();
        }
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }

    let mut headers = no_store_headers();
    let mime = mime_for_path(&target);
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));

    if mapped == "index.html" {
        if let Ok(mut html) = fs::read_to_string(&target) {
            let css_ver = file_mtime_ms(&ui_dir.join("styles.css"));
            let js_ver = file_mtime_ms(&ui_dir.join("app.js"));
            html = html.replace("href=\"styles.css\"", &format!("href=\"styles.css?v={css_ver}\""));
            html = html.replace("src=\"app.js\"", &format!("src=\"app.js?v={js_ver}\""));
            return (StatusCode::OK, headers, html).into_response();
        }
    }

    match fs::read(&target) {
        Ok(bytes) => (StatusCode::OK, headers, bytes).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

fn clean_path_string(p: &Path) -> String {
    let raw = p.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.into_owned()
    }
}

async fn handle_status(State(state): State<Arc<AppState>>) -> Json<Value> {
    let tel = state.collect_telemetry().await;
    let work_dir = state.runtime.lock().unwrap().work_dir.clone();
    Json(json!({
        "ok": true,
        "engine": "rust",
        "engine_label": "Native Rust Engine",
        "version": STALWART_VERSION,
        "persona": "hione",
        "model": state.ollama.select_model(&state.runtime.lock().unwrap().preferred_model, "", false),
        "loaded_models": tel.gpu.loaded_models,
        "work_dir": clean_path_string(&work_dir),
        "telemetry": tel,
        "updater": state.updater.status_snapshot(),
    }))
}

async fn handle_vram_get(State(state): State<Arc<AppState>>) -> Json<Value> {
    let tel = state.collect_telemetry().await;
    Json(json!({
        "ok": true,
        "gpu": tel.gpu,
        "gaming_mode": state.gamemode.is_active(),
    }))
}

#[derive(Deserialize)]
struct VramReq {
    #[serde(default)]
    profile: String,
}

async fn handle_vram_post(
    State(state): State<Arc<AppState>>,
    Json(req): Json<VramReq>,
) -> Json<Value> {
    let profile = req.profile.trim().to_ascii_lowercase();
    let msg = match profile.as_str() {
        "free" | "evict" | "unload" => {
            let unloaded = state.ollama.evict_all_models().await;
            if unloaded.is_empty() {
                "No models were resident in VRAM".to_string()
            } else {
                format!("Unloaded from VRAM: {}", unloaded.join(", "))
            }
        }
        "code" | "warm" => state
            .ollama
            .warm_model(&state.ollama.fast_model, "30m")
            .await
            .unwrap_or_else(|e| format!("Warm skipped: {e}")),
        _ => format!("VRAM profile '{profile}' acknowledged"),
    };
    state.append_output(msg.clone());
    let tel = state.collect_telemetry().await;
    Json(json!({ "ok": true, "result": msg, "gpu": tel.gpu }))
}

async fn handle_bootstrap(State(state): State<Arc<AppState>>) -> Json<Value> {
    let work_dir = state.runtime.lock().unwrap().work_dir.clone();
    let repo_dir = state.config.repo_dir.clone();

    let (models, ollama_online) = state.build_corset_models().await;
    let (tree, status_map) = build_workspace_tree(&work_dir).await;
    let files = preload_workspace_files(&work_dir, &status_map);
    let (branches, current_branch) = list_git_branches(&work_dir);
    let ports = state.probe_local_ports().await;
    let telemetry = state.collect_telemetry().await;

    let (
        selected_model,
        workspaces,
        skills,
        automations,
        jobs,
        sessions,
        active_session_id,
        operator_profile,
        output_lines,
        audit_log,
    ) = {
        let rt = state.runtime.lock().unwrap();
        let sel = if rt.preferred_model.is_empty() {
            "auto".to_string()
        } else {
            rt.preferred_model.clone()
        };
        let ws = discover_workspaces(&work_dir, &repo_dir, &rt.persisted.workspaces);
        let sk = discover_skills(&repo_dir, &rt.persisted.disabled_skills);
        (
            sel,
            ws,
            sk,
            rt.persisted.automations.clone(),
            rt.persisted.jobs.clone(),
            rt.persisted.sessions.clone(),
            rt.persisted.active_session_id.clone(),
            rt.persisted.operator_profile.clone(),
            rt.output_log.clone(),
            rt.audit_log.clone(),
        )
    };

    let gaming_mode = state.gamemode.is_active();
    let local_osint = state.evolution.get_local_osint();
    let onboarding = build_onboarding_status(&state).await;
    Json(json!({
        "ok": true,
        "connected": true,
        "engine": "rust",
        "engine_label": "Native Rust Engine",
        "version": STALWART_VERSION,
        "ollama_online": ollama_online,
        "work_dir": clean_path_string(&work_dir),
        "repo_dir": clean_path_string(&repo_dir),
        "current_branch": current_branch,
        "branches": branches,
        "workspaces": workspaces,
        "models": models,
        "selected_model": selected_model,
        "tree": tree,
        "files": files,
        "skills": skills,
        "automations": automations,
        "jobs": jobs,
        "sessions": sessions,
        "active_session_id": active_session_id,
        "operator_profile": operator_profile,
        "ports": ports,
        "output": output_lines,
        "audit_log": audit_log,
        "gaming_mode": gaming_mode,
        "npu": telemetry.npu,
        "index": { "chunks": 0, "ready": true },
        "telemetry": telemetry,
        "cve_db": state.cve_db.stats(),
        "browser": state.browser.current_state(),
        "self_improve": state.evolution.snapshot(gaming_mode),
        "self_tasks": state.selftasks.list_tasks(),
        "agent_tools": state.selftasks.list_tools(),
        "updater": state.updater.status_snapshot(),
        "local_osint": local_osint,
        "onboarding": onboarding,
    }))
}

#[derive(Deserialize)]
struct TurnHistoryItem {
    #[serde(default)]
    role: String,
    #[serde(default)]
    content: String,
}

#[derive(Deserialize)]
struct TurnAttachment {
    #[serde(default)]
    is_image: bool,
    #[serde(default)]
    data_url: String,
}

#[derive(Deserialize)]
struct TurnReq {
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    prompt: String,
    #[serde(default)]
    model: String,
    #[serde(default)]
    permission: String,
    #[serde(default)]
    active_file: String,
    #[serde(default)]
    active_file_content: String,
    #[serde(default)]
    fast: bool,
    #[serde(default)]
    clandestine: bool,
    #[serde(default)]
    no_history: bool,
    #[serde(default)]
    lane_id: String,
    #[serde(default)]
    history: Vec<TurnHistoryItem>,
    #[serde(default)]
    attachments: Vec<TurnAttachment>,
    #[serde(default)]
    unbound: bool,
}

fn sse_json(val: Value) -> Event {
    Event::default().data(val.to_string())
}

async fn handle_turn_sse(
    State(state): State<Arc<AppState>>,
    Json(req): Json<TurnReq>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, (StatusCode, String)> {
    let prompt = req.prompt.trim().to_string();
    if prompt.is_empty() && req.attachments.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "prompt required".into()));
    }
    let effective_prompt = if prompt.is_empty() {
        "Analyze the attached image(s).".to_string()
    } else {
        prompt
    };

    let permission = if req.permission.trim().is_empty() {
        "Full access".to_string()
    } else {
        req.permission.clone()
    };

    let session_id = if req.session_id.trim().is_empty() {
        "default".to_string()
    } else {
        req.session_id.clone()
    };

    let preferred = {
        let mut rt = state.runtime.lock().unwrap();
        if req.fast {
            rt.preferred_model = state.ollama.fast_model.clone();
        } else if !req.model.trim().is_empty() {
            if req.model.eq_ignore_ascii_case("auto") {
                rt.preferred_model.clear();
            } else {
                rt.preferred_model = req.model.clone();
            }
        }
        rt.preferred_model.clone()
    };

    let mut prior_messages = Vec::new();
    for h in &req.history {
        let role = h.role.trim().to_ascii_lowercase();
        if (role == "user" || role == "assistant") && !h.content.trim().is_empty() {
            prior_messages.push(ChatMessage {
                role,
                content: h.content.clone(),
                images: None,
            });
        }
    }

    let mut images = Vec::new();
    for att in &req.attachments {
        if att.is_image || att.data_url.starts_with("data:image/") {
            if let Some(idx) = att.data_url.find(";base64,") {
                images.push(att.data_url[idx + 8..].to_string());
            }
        }
    }

    let auto_routed = preferred.is_empty() && !req.fast;
    let prompt_trim_low = effective_prompt.trim().to_ascii_lowercase();
    let is_short_continuation = auto_routed
        && prior_messages.len() >= 2
        && (prompt_trim_low.len() <= 40
            || matches!(
                prompt_trim_low.as_str(),
                "continue"
                    | "keep going"
                    | "keep working"
                    | "resume"
                    | "go on"
                    | "finish"
                    | "proceed"
                    | "keep at it"
                    | "carry on"
            ));
    let chosen_model = if auto_routed && (!images.is_empty() || is_short_continuation) {
        state.ollama.heavy_model.clone()
    } else {
        state.ollama.select_model(&preferred, &effective_prompt, req.fast)
    };

    let pcfg = state.privacy.config();
    let is_clandestine = req.clandestine
        || pcfg.clandestine
        || pcfg.block_standard_wire
        || is_clandestine_intent(&effective_prompt);
    let zero_history = state.privacy.is_zero_history(req.no_history, is_clandestine);

    let work_dir = state.runtime.lock().unwrap().work_dir.clone();
    let mut cancel_rx = state.register_turn(&session_id);
    {
        let mut rt = state.runtime.lock().unwrap();
        rt.active_model = chosen_model.clone();
        rt.active_device = if is_clandestine { "GPU / Tor Clandestine".into() } else { "GPU / Local Inference".into() };
        rt.active_task = if zero_history { "Streaming (Zero-History)".into() } else { format!("Streaming {chosen_model}") };
    }
    state.append_output_if(
        format!(
            "Turn started (session={session_id}, model={chosen_model}, perm={permission}, num_ctx>={DEFAULT_NUM_CTX})"
        ),
        zero_history,
    );
    state.broadcast_event(json!({
        "type": "turn_begin",
        "source": "turn_sse",
        "session_id": if zero_history { "[redacted]".into() } else { session_id.clone() },
        "client_id": req.client_id,
        "model": chosen_model,
        "prompt": if zero_history { "[zero-history clandestine turn]" } else { effective_prompt.as_str() },
    }));

    let s_clone = Arc::clone(&state);
    let sid_clone = session_id.clone();
    let cid_clone = req.client_id.clone();

    let out_stream = stream! {
        let started = Instant::now();
        yield Ok(sse_json(json!({
            "type": "stream_start",
            "model": chosen_model,
            "clandestine": is_clandestine,
            "no_history": zero_history,
        })));

        // Enforce Proton VPN / Tor outbound privacy by default; only offline local/CVE ops run if both are offline
        if is_clandestine {
            if let Err(err) = s_clone.privacy.resolve_outbound_client(Some("turn_preflight")).await {
                yield Ok(sse_json(json!({
                    "type": "notice",
                    "message": format!("{err} — Consumer NextDNS and standard wire are blocked; start Tor or enable Proton VPN full-tunnel in the Privacy chip."),
                })));
            }
        }

        let pre_tor_addr = s_clone.privacy.detect_tor_socks().await;
        // Optional live pre-turn research grounding for Investigation / CVE / web / deep / dark / URL queries
        let mut pre_grounding: Option<String> = None;
        let mut ran_cve_lookup = false;
        match classify_research_intent(&effective_prompt) {
            ResearchIntent::Investigate { target } => {
                ran_cve_lookup = true;
                let rmeta = classify_tool_route("investigate_target", is_clandestine, pre_tor_addr.as_deref(), None, None);
                s_clone.broadcast_event(json!({ "type": "tool_activity", "name": "investigate_target", "state": "running", "route": rmeta }));
                yield Ok(sse_json(json!({
                    "type": "tool_call",
                    "name": "investigate_target",
                    "state": "running",
                    "route": rmeta,
                    "args": { "target": target, "clandestine": is_clandestine }
                })));
                let inv_txt = investigate_target_multi(&s_clone, &target, is_clandestine).await;
                let done_route = classify_tool_route("investigate_target", is_clandestine, pre_tor_addr.as_deref(), None, Some(&inv_txt));
                let st_str = if done_route.get("path_kind").and_then(|v| v.as_str()) == Some("blocked") { "blocked" } else { "done" };
                s_clone.broadcast_event(json!({ "type": "tool_activity", "name": "investigate_target", "state": st_str, "route": done_route }));
                yield Ok(sse_json(json!({
                    "type": "tool_result",
                    "name": "investigate_target",
                    "state": st_str,
                    "route": done_route,
                    "result": inv_txt.clone()
                })));
                pre_grounding = Some(inv_txt);
            }
            ResearchIntent::Cve { query } => {
                ran_cve_lookup = true;
                let rmeta = classify_tool_route("cve_lookup", is_clandestine, pre_tor_addr.as_deref(), None, None);
                s_clone.broadcast_event(json!({ "type": "tool_activity", "name": "cve_lookup", "state": "running", "route": rmeta }));
                yield Ok(sse_json(json!({
                    "type": "tool_call",
                    "name": "cve_lookup",
                    "state": "running",
                    "route": rmeta,
                    "args": { "query": query }
                })));
        let pcfg = s_clone.privacy.config();
        let force_clan = is_clandestine || pcfg.clandestine || pcfg.block_standard_wire;
        let transport_c = if force_clan {
            s_clone.privacy.resolve_outbound_client(Some("pre_cve")).await.ok().map(|t| t.client)
        } else {
            None
        };
        let allow_remote = !force_clan || transport_c.is_some();
        let res = s_clone.cve_db.search_thorough(&query, 8, transport_c.as_ref(), allow_remote).await;
                let formatted = format!(
                    "Indexed={} | Evaluated={} | Matches={} | QueryTime={}us | Expanded={:?}\n{}",
                    res.total_indexed,
                    res.candidates_evaluated,
                    res.total_matches,
                    res.query_time_us,
                    res.expanded_terms,
                    format_cve_records_for_model(&res.results)
                );
                s_clone.broadcast_event(json!({ "type": "tool_activity", "name": "cve_lookup", "state": "done", "route": rmeta }));
                yield Ok(sse_json(json!({
                    "type": "tool_result",
                    "name": "cve_lookup",
                    "state": "done",
                    "route": rmeta,
                    "result": formatted.clone()
                })));
                pre_grounding = Some(formatted);
            }
            ResearchIntent::FetchUrl { url } => {
                let rmeta = classify_tool_route("web_fetch", is_clandestine, pre_tor_addr.as_deref(), None, None);
                s_clone.broadcast_event(json!({ "type": "tool_activity", "name": "web_fetch", "state": "running", "route": rmeta }));
                yield Ok(sse_json(json!({
                    "type": "tool_call",
                    "name": "web_fetch",
                    "state": "running",
                    "route": rmeta,
                    "args": { "url": url, "clandestine": is_clandestine }
                })));
                let res_txt = match s_clone.search.fetch_url_text_with_privacy(&url, 6000, is_clandestine, &s_clone.privacy).await {
                    Ok((t, via_tor)) => if via_tor { format!("[Routed via Tor socks5h]\n{t}") } else { t },
                    Err(e) => format!("Error fetching {url}: {e}"),
                };
                let done_route = classify_tool_route("web_fetch", is_clandestine, pre_tor_addr.as_deref(), None, Some(&res_txt));
                let st_str = if done_route.get("path_kind").and_then(|v| v.as_str()) == Some("blocked") { "blocked" } else { "done" };
                s_clone.broadcast_event(json!({ "type": "tool_activity", "name": "web_fetch", "state": st_str, "route": done_route }));
                yield Ok(sse_json(json!({
                    "type": "tool_result",
                    "name": "web_fetch",
                    "state": st_str,
                    "route": done_route,
                    "result": res_txt.clone()
                })));
                pre_grounding = Some(res_txt);
            }
            ResearchIntent::MultiSearch { scope, query } => {
                let tool_name = match scope.as_str() {
                    "dark" => "darkweb_search",
                    "deep" => "deep_web_search",
                    "web" => "web_search",
                    _ => "web_search",
                };
                let rmeta = classify_tool_route(tool_name, is_clandestine, pre_tor_addr.as_deref(), None, None);
                s_clone.broadcast_event(json!({ "type": "tool_activity", "name": tool_name, "state": "running", "route": rmeta }));
                yield Ok(sse_json(json!({
                    "type": "tool_call",
                    "name": tool_name,
                    "state": "running",
                    "route": rmeta,
                    "args": { "query": query, "scope": scope, "clandestine": is_clandestine }
                })));
                let rep = s_clone.search.scour_with_privacy(&query, &scope, 6, &s_clone.cve_db, is_clandestine, &s_clone.privacy).await;
                let formatted = format_search_report_for_model(&rep);
                let done_route = classify_tool_route(tool_name, is_clandestine, pre_tor_addr.as_deref(), None, Some(&formatted));
                let st_str = if done_route.get("path_kind").and_then(|v| v.as_str()) == Some("blocked") { "blocked" } else { "done" };
                s_clone.broadcast_event(json!({ "type": "tool_activity", "name": tool_name, "state": st_str, "route": done_route }));
                yield Ok(sse_json(json!({
                    "type": "tool_result",
                    "name": tool_name,
                    "state": st_str,
                    "route": done_route,
                    "result": formatted.clone()
                })));
                pre_grounding = Some(formatted);
            }
            ResearchIntent::None => {}
        }

        // Always-on IT security & CVE posture sweep across prompt + active file
        // Skip for bulk software install lists so context stays focused on installation.
        let low_prompt = effective_prompt.to_ascii_lowercase();
        let is_install_list = low_prompt.starts_with("install ")
            || low_prompt.contains("install the following")
            || (effective_prompt.len() > 4000 && low_prompt.contains("install"));
        if !ran_cve_lookup && !is_install_list {
            if let Some((terms, cve_hits)) = auto_cve_posture_sweep(
                &effective_prompt,
                &req.active_file,
                &req.active_file_content,
                &s_clone.cve_db,
            ) {
                yield Ok(sse_json(json!({
                    "type": "tool_call",
                    "name": "cve_posture_check",
                    "args": { "query": terms.join(", ") }
                })));
                let summary = format!(
                    "Detected stack keywords [{}]:\n{}",
                    terms.join(", "),
                    format_cve_records_for_model(&cve_hits)
                );
                yield Ok(sse_json(json!({
                    "type": "tool_result",
                    "name": "cve_posture_check",
                    "result": summary.clone()
                })));
                pre_grounding = Some(match pre_grounding {
                    Some(prev) => format!("{prev}\n\n[Auto CVE Security Posture Sweep]\n{summary}"),
                    None => format!("[Auto CVE Security Posture Sweep]\n{summary}"),
                });
            }
        }

        let cve_stats = s_clone.cve_db.stats();
        let tor_addr = s_clone.privacy.detect_tor_socks().await;
        let wx = s_clone.weather.get_weather().await;
        let loc_ctx = if wx.beaconfix_active {
            format!(
                "{} (BeaconFix {:.6}, {:.6} ±{:.0}m, {}, {}°F {}, radio={})",
                wx.location, wx.lat, wx.lon, wx.accuracy_m, wx.anchor_name, wx.temp_f, wx.condition_label, wx.radio_station
            )
        } else {
            format!("{} ({}°F {})", wx.location, wx.temp_f, wx.condition_label)
        };
        let reg_tools = s_clone.selftasks.list_tools();
        let enabled_skills: Vec<CorsetSkill> = {
            let ds = &s_clone.runtime.lock().unwrap().persisted.disabled_skills;
            discover_skills(&s_clone.config.repo_dir, ds)
                .into_iter()
                .filter(|s| s.enabled)
                .collect()
        };
        let recalled_skills = auto_recall_skills_for_prompt(
            &effective_prompt,
            &s_clone.config.repo_dir,
            &enabled_skills,
            2,
        );
        if !recalled_skills.is_empty() {
            pre_grounding = Some(match pre_grounding {
                Some(existing) if !existing.trim().is_empty() => format!("{existing}\n\n{recalled_skills}"),
                _ => recalled_skills,
            });
        }
        let mut sys_prompt = build_agent_system_prompt(
            &permission,
            &work_dir,
            &s_clone.config.repo_dir,
            cve_stats.total_cves,
            cve_stats.kev_count,
            tor_addr.as_deref(),
            pre_grounding.as_deref(),
            is_clandestine,
            Some(&loc_ctx),
            &reg_tools,
            &enabled_skills,
        );
        if req.unbound {
            sys_prompt.push_str("\n\nConversation scope: general chat (not bound to a project directory yet). Answer directly without assuming a project folder unless the operator asks to inspect/create files or attaches a folder.");
        }

        let mut messages = Vec::with_capacity(prior_messages.len() + 2);
        messages.push(ChatMessage {
            role: "system".into(),
            content: sys_prompt,
            images: None,
        });
        messages.extend(prior_messages);
        messages.push(ChatMessage {
            role: "user".into(),
            content: effective_prompt.clone(),
            images: if images.is_empty() { None } else { Some(images) },
        });

        let mut final_accumulated = String::new();
        let mut active_model = chosen_model.clone();
        let mut tripwire_tripped = false;
        let mut aborted = false;
        let mut hit_round_limit = false;
        let mut total_tools_executed = 0usize;
        let mut consecutive_stall_nudges: u8 = 0;
        let mut total_stall_nudges: u8 = 0;
        let mut degen_retries: u8 = 0;
        let mut image_fallback_retries: u8 = 0;
        let has_prior_context = messages.len() > 2;
        let mut retry_num_predict_boost: i32 = 0;
        let mut context_overflow_retries: u8 = 0;
        let mut chat_opts = ChatOptions::default();
        let mut tool_fail_counts: HashMap<String, u8> = HashMap::new();
        let mut total_tool_failures: u8 = 0;
        let mut scripts_written_this_turn: u8 = 0;
        let mut tool_call_counts: HashMap<String, u8> = HashMap::new();
        let original_task_anchor: String = effective_prompt.chars().take(1200).collect();
        let execution_task = [
            "create ", "write ", "build ", "implement ", "fix ", "install ", "run ", "execute ",
            "test ", "modify ", "update ", "add ", "repair ", "configure ", "setup ", "set up ",
            "generate ", "make ", "edit ", "patch ", "refactor ", "deploy ", "compile ", "debug ",
        ]
        .iter()
        .any(|k| effective_prompt.to_ascii_lowercase().contains(k));

        for round in 0..60 {
            let has_images = messages
                .iter()
                .any(|m| m.images.as_ref().is_some_and(|v| !v.is_empty()));
            if has_images && !s_clone.ollama.model_supports_vision(&active_model).await {
                let mut escalated = false;
                if let Some(vm) = s_clone.ollama.find_vision_model().await {
                    if vm != active_model {
                        active_model = vm.clone();
                        {
                            let mut rt = s_clone.runtime.lock().unwrap();
                            rt.active_model = vm.clone();
                        }
                        escalated = true;
                        yield Ok(sse_json(json!({
                            "type": "notice",
                            "message": format!("Image/video frame present; auto-switched to multimodal vision model {vm}."),
                        })));
                    }
                }
                if !escalated && stalwart_core::OllamaClient::strip_images_with_note(&mut messages) {
                    yield Ok(sse_json(json!({
                        "type": "notice",
                        "message": format!("Model {active_model} is text-only; stripped raw image bytes so execution continues without HTTP 500."),
                    })));
                }
            }

            let budget_round = if has_prior_context && round == 0 { 1 } else { round };
            let (mut max_thinking_chars, mut round_num_predict) = compute_dynamic_thinking_budget(
                &effective_prompt,
                budget_round,
                total_tools_executed,
                false,
            );
            if execution_task {
                // Execution jobs get a short reasoning leash: decide, call a tool,
                // observe, repeat. Long philosophical reasoning is how loops start.
                let cap_chars = if total_tools_executed == 0 { 6_000 } else { 4_000 };
                max_thinking_chars = max_thinking_chars.min(cap_chars);
                round_num_predict = round_num_predict.min(4_096);
            }
            let mut round_opts = chat_opts.clone();
            round_opts.num_predict = (round_num_predict + retry_num_predict_boost).min(16384);
            let saved_chars = stalwart_core::OllamaClient::compact_messages_for_context(
                &mut messages,
                round_opts.num_ctx,
            );
            if saved_chars > 2000 {
                yield Ok(sse_json(json!({
                    "type": "notice",
                    "message": format!("Compacted earlier tool outputs ({saved_chars} chars trimmed) to stay within {}k context window.", round_opts.num_ctx / 1024),
                })));
            }
            let (tx, mut rx) = tokio::sync::mpsc::channel(64);
            let ollama = s_clone.ollama.clone();
            let model_for_task = active_model.clone();
            let round_messages = messages.clone();
            let stream_task = tokio::spawn(async move {
                ollama
                    .chat_stream_with_options(&model_for_task, round_messages, round_opts, None, tx)
                    .await
            });

            let mut round_raw = String::new();
            let mut round_thinking = String::new();
            let mut round_native_calls: Vec<ParsedToolCall> = Vec::new();
            let mut thinking_open = false;
            let mut streamed_len = 0usize;
            let mut suppress_stream = false;
            let mut degen_reason: Option<String> = None;
            let mut round_stream_err: Option<String> = None;
            let mut round_done_reason = String::new();

            loop {
                tokio::select! {
                    _ = cancel_rx.changed() => {
                        if *cancel_rx.borrow() {
                            aborted = true;
                            stream_task.abort();
                            yield Ok(sse_json(json!({
                                "type": "notice",
                                "message": "Turn canceled by operator",
                            })));
                            break;
                        }
                    }
                    maybe_chunk = rx.recv() => {
                        match maybe_chunk {
                            Some(Ok(chunk)) => {
                                if !chunk.tool_calls.is_empty() {
                                    for raw_tc in &chunk.tool_calls {
                                        round_native_calls.extend(parse_value_to_tool_calls(raw_tc.clone()));
                                    }
                                }
                                if !chunk.thinking.is_empty() {
                                    thinking_open = true;
                                    round_thinking.push_str(&chunk.thinking);
                                    yield Ok(sse_json(json!({
                                        "type": "thinking_delta",
                                        "token": chunk.thinking,
                                    })));
                                    if round_thinking.len() > max_thinking_chars {
                                        degen_reason = Some(format!(
                                            "thinking exceeded dynamic job guard ({max_thinking_chars} chars)"
                                        ));
                                    } else if let Some(pat) = detect_repetition_loop(&round_thinking) {
                                        degen_reason = Some(pat);
                                    }
                                    if degen_reason.is_some() {
                                        stream_task.abort();
                                        yield Ok(sse_json(json!({
                                            "type": "thinking_end",
                                            "content": round_thinking,
                                        })));
                                        break;
                                    }
                                }
                                if !chunk.content.is_empty() {
                                    if thinking_open {
                                        thinking_open = false;
                                        yield Ok(sse_json(json!({
                                            "type": "thinking_end",
                                            "content": round_thinking,
                                        })));
                                    }
                                    round_raw.push_str(&chunk.content);
                                    if let Some(hit) = inspect_stream_chunk(&round_raw, "stream", &effective_prompt) {
                                        tripwire_tripped = true;
                                        stream_task.abort();
                                        s_clone.append_output(format!(
                                            "POISON TRIPWIRE [{chosen_model}]: {} - {}",
                                            hit.code, hit.reason
                                        ));
                                        yield Ok(sse_json(json!({
                                            "type": "error",
                                            "code": hit.code,
                                            "message": format!("Runtime poison tripwire triggered ({}): {}", hit.code, hit.reason),
                                        })));
                                        break;
                                    }
                                    if let Some(pat) = detect_repetition_loop(&round_raw) {
                                        degen_reason = Some(pat);
                                        stream_task.abort();
                                        break;
                                    }

                                    if !suppress_stream {
                                        if let Some(tc_idx) = find_tool_call_tag_start(&round_raw) {
                                            if tc_idx > streamed_len {
                                                let head = &round_raw[streamed_len..tc_idx];
                                                if !head.is_empty() {
                                                    yield Ok(sse_json(json!({
                                                        "type": "stream_token",
                                                        "token": head,
                                                    })));
                                                    streamed_len = tc_idx;
                                                }
                                            }
                                            suppress_stream = true;
                                        } else {
                                            // Hold back trailing potential `<tool_call` / `<|tool_call` / `[TOOL_CALLS]` prefix
                                            let tail_guard = [round_raw.rfind('<'), round_raw.rfind('[')]
                                                .into_iter()
                                                .flatten()
                                                .filter(|&tag_pos| round_raw.len() - tag_pos <= 16)
                                                .max()
                                                .unwrap_or(round_raw.len());
                                            if tail_guard > streamed_len {
                                                let emit = &round_raw[streamed_len..tail_guard];
                                                if !emit.is_empty() {
                                                    yield Ok(sse_json(json!({
                                                        "type": "stream_token",
                                                        "token": emit,
                                                    })));
                                                }
                                                streamed_len = tail_guard;
                                            }
                                        }
                                    }
                                }
                                if chunk.done {
                                    if !chunk.done_reason.is_empty() {
                                        round_done_reason = chunk.done_reason.clone();
                                    }
                                    if thinking_open {
                                        yield Ok(sse_json(json!({
                                            "type": "thinking_end",
                                            "content": round_thinking,
                                        })));
                                    }
                                    if chunk.eval_count > 0 && chunk.eval_duration_ns > 0 {
                                        let tps = ((chunk.eval_count as f64) * 1e9 / (chunk.eval_duration_ns as f64)).round() as u32;
                                        let mut rt = s_clone.runtime.lock().unwrap();
                                        rt.last_tok_per_sec = tps;
                                    }
                                    break;
                                }
                            }
                            Some(Err(err)) => {
                                round_stream_err = Some(err.to_string());
                                break;
                            }
                            None => {
                                break;
                            }
                        }
                    }
                }
            }

            if let Ok(Err(err)) = stream_task.await {
                if !aborted && !tripwire_tripped && degen_reason.is_none() && round_stream_err.is_none() {
                    round_stream_err = Some(err.to_string());
                }
            }

            if let Some(err_str) = round_stream_err {
                if stalwart_core::OllamaClient::is_context_overflow_error(&err_str)
                    && context_overflow_retries < 3
                {
                    context_overflow_retries += 1;
                    let cur_est = stalwart_core::OllamaClient::estimate_messages_tokens(&messages);
                    let reported_ctx =
                        stalwart_core::OllamaClient::parse_context_limit_from_error(&err_str);
                    let target_tokens = match reported_ctx {
                        Some(lim) => ((lim as usize) * 55) / 100,
                        None => ((cur_est * 55) / 100).max(4096),
                    }
                    .min(((cur_est * 65) / 100).max(3072));
                    let trimmed = stalwart_core::OllamaClient::compact_messages_to_token_budget(
                        &mut messages,
                        target_tokens,
                    );
                    yield Ok(sse_json(json!({
                        "type": "notice",
                        "message": format!("Prompt exceeded model context limit; compacted {trimmed} chars (target ~{target_tokens} tokens, retry {context_overflow_retries}/3) and continuing..."),
                    })));
                    continue;
                }
                if stalwart_core::OllamaClient::is_image_unsupported_error(&err_str)
                    && image_fallback_retries < 2
                {
                    image_fallback_retries += 1;
                    let mut escalated = false;
                    if image_fallback_retries == 1 && auto_routed {
                        if let Some(vm) = s_clone.ollama.find_vision_model().await {
                            if vm != active_model {
                                active_model = vm.clone();
                                {
                                    let mut rt = s_clone.runtime.lock().unwrap();
                                    rt.active_model = vm.clone();
                                }
                                escalated = true;
                                yield Ok(sse_json(json!({
                                    "type": "notice",
                                    "message": format!("Ollama rejected image input on previous model; switched to vision model {vm} and retrying..."),
                                })));
                            }
                        }
                    }
                    if !escalated {
                        stalwart_core::OllamaClient::strip_images_with_note(&mut messages);
                        yield Ok(sse_json(json!({
                            "type": "notice",
                            "message": format!("Model {active_model} rejected image input; stripped image payload and retrying..."),
                        })));
                    }
                    continue;
                }
                yield Ok(sse_json(json!({
                    "type": "error",
                    "message": err_str,
                })));
                aborted = true;
            }

            if aborted || tripwire_tripped {
                break;
            }
            if let Some(reason) = degen_reason {
                yield Ok(sse_json(json!({ "type": "stream_end" })));
                if degen_retries < 2 {
                    degen_retries += 1;
                    chat_opts.repeat_penalty = 1.22;
                    chat_opts.temperature = 0.45;
                    yield Ok(sse_json(json!({
                        "type": "notice",
                        "message": format!("Detected token repetition loop ({reason}); aborting stuck generation and retrying with repeat_penalty=1.22."),
                    })));
                    messages.push(ChatMessage {
                        role: "user".into(),
                        content: "Previous generation entered a token repetition loop. Keep thinking under 150 words, avoid escaping giant one-liners (write scripts to disk with write_file instead), and emit your <tool_call> immediately.".into(),
                        images: None,
                    });
                    continue;
                } else {
                    yield Ok(sse_json(json!({
                        "type": "error",
                        "message": format!("Stopped after {degen_retries} token repetition retries ({reason}). Try splitting the request or assigning an Agent Self-Task."),
                    })));
                    break;
                }
            }

            let (clean_round, parsed_text_calls) = extract_tool_calls(&round_raw);
            let mut tool_calls = round_native_calls;
            for tc in parsed_text_calls {
                if !tool_calls.iter().any(|e| e.name == tc.name && e.args == tc.args) {
                    tool_calls.push(tc);
                }
            }
            let mut rescued_from_thinking = false;
            if tool_calls.is_empty() && !round_thinking.trim().is_empty() {
                let (_, thinking_calls) = extract_tool_calls(&round_thinking);
                for tc in thinking_calls {
                    if !tool_calls.iter().any(|e| e.name == tc.name && e.args == tc.args) {
                        tool_calls.push(tc);
                    }
                }
                if !tool_calls.is_empty() {
                    rescued_from_thinking = true;
                    yield Ok(sse_json(json!({
                        "type": "notice",
                        "message": format!("Rescued {} <tool_call> block(s) emitted inside reasoning stream; executing now...", tool_calls.len()),
                    })));
                }
            }
            if tool_calls.is_empty() {
                let incomplete_tc = has_incomplete_tool_call(&round_raw)
                    || (clean_round.trim().is_empty() && has_incomplete_tool_call(&round_thinking));
                let cut_by_length = round_done_reason.eq_ignore_ascii_case("length");
                let empty_after_thinking = clean_round.trim().is_empty()
                    && (!round_thinking.trim().is_empty() || total_tools_executed > 0);
                let safe_visible = strip_incomplete_tool_call_tail(&round_raw);
                if !incomplete_tc
                    && safe_visible.len() > streamed_len
                    && safe_visible.is_char_boundary(streamed_len)
                {
                    let rem = &safe_visible[streamed_len..];
                    if !rem.is_empty() {
                        yield Ok(sse_json(json!({
                            "type": "stream_token",
                            "token": rem,
                        })));
                    }
                }
                let looks_stalled = (consecutive_stall_nudges < 4 && total_stall_nudges < 12)
                    && (incomplete_tc
                        || empty_after_thinking
                        || cut_by_length
                        || looks_like_stalled_tool_announcement(&clean_round));
                if looks_stalled {
                    consecutive_stall_nudges += 1;
                    total_stall_nudges += 1;
                    if incomplete_tc || cut_by_length {
                        retry_num_predict_boost = (retry_num_predict_boost + 2048).min(8192);
                    }
                    yield Ok(sse_json(json!({ "type": "stream_end" })));
                    let notice_msg = if incomplete_tc {
                        format!("Tool call JSON was cut off mid-output; retrying with larger token budget (nudge {consecutive_stall_nudges}/4)...")
                    } else if empty_after_thinking {
                        format!("Model finished reasoning with empty response content; auto-continuing (nudge {consecutive_stall_nudges}/4)...")
                    } else if cut_by_length {
                        format!("Output hit token limit mid-generation; auto-continuing (nudge {consecutive_stall_nudges}/4)...")
                    } else {
                        format!("Model announced next step without a tool call; auto-continuing (nudge {consecutive_stall_nudges}/4)...")
                    };
                    yield Ok(sse_json(json!({
                        "type": "notice",
                        "message": notice_msg,
                    })));
                    if incomplete_tc || empty_after_thinking {
                        if !safe_visible.is_empty() {
                            messages.push(ChatMessage {
                                role: "assistant".into(),
                                content: safe_visible.clone(),
                                images: None,
                            });
                        }
                    } else {
                        messages.push(ChatMessage {
                            role: "assistant".into(),
                            content: round_raw.clone(),
                            images: None,
                        });
                    }
                    let user_prompt = if incomplete_tc {
                        "Your previous <tool_call> was cut off mid-JSON before closing </tool_call>. Keep thinking brief (under 120 words), split large scripts or host lists into smaller write_file/run_shell chunks if needed, and emit one complete valid <tool_call>...</tool_call> now."
                    } else if empty_after_thinking {
                        "You finished reasoning inside your thinking block without outputting any visible answer or <tool_call> in the response content. Emit your <tool_call>{\"name\":\"...\",\"args\":{...}}</tool_call> block(s) or your final answer directly in the response content now."
                    } else if cut_by_length {
                        "Your previous response hit the token limit and cut off before finishing. Continue right where you left off and emit the required <tool_call> block(s) until the entire job is complete."
                    } else {
                        "Do NOT stop for a progress update or announcement. Immediately emit the actual <tool_call>{\"name\":\"...\",\"args\":{...}}</tool_call> block(s) for the next step and keep executing until the entire job is finished."
                    };
                    messages.push(ChatMessage {
                        role: "user".into(),
                        content: user_prompt.into(),
                        images: None,
                    });
                    continue;
                }
                let dequeued = s_clone.drain_queued_turn_messages(&sid_clone);
                if !dequeued.is_empty() {
                    let ids: Vec<String> = dequeued.iter().map(|m| m.id.clone()).collect();
                    let count = dequeued.len();
                    yield Ok(sse_json(json!({
                        "type": "queued_consumed",
                        "ids": ids,
                        "count": count,
                    })));
                    yield Ok(sse_json(json!({ "type": "stream_end" })));
                    let vis_reply = strip_incomplete_tool_call_tail(&clean_round);
                    if !vis_reply.is_empty() {
                        messages.push(ChatMessage {
                            role: "assistant".into(),
                            content: vis_reply,
                            images: None,
                        });
                    }
                    let mut queued_body = String::from(
                        "[LIVE QUEUED OPERATOR MESSAGE(S) — CONTINUE WITH THESE INSTRUCTIONS NOW]:",
                    );
                    let mut queued_imgs: Vec<String> = Vec::new();
                    for qm in &dequeued {
                        queued_body.push_str("\n- ");
                        queued_body.push_str(&qm.prompt);
                        for img in &qm.images_b64 {
                            if queued_imgs.len() < 4 {
                                queued_imgs.push(img.clone());
                            }
                        }
                    }
                    messages.push(ChatMessage {
                        role: "user".into(),
                        content: queued_body,
                        images: if queued_imgs.is_empty() {
                            None
                        } else {
                            Some(queued_imgs)
                        },
                    });
                    consecutive_stall_nudges = 0;
                    retry_num_predict_boost = 0;
                    continue;
                }
                final_accumulated = strip_incomplete_tool_call_tail(&clean_round);
                break;
            }
            consecutive_stall_nudges = 0;
            retry_num_predict_boost = 0;
            total_tools_executed += tool_calls.len();

            // Finish partial text bubble before executing tools
            yield Ok(sse_json(json!({ "type": "stream_end" })));

            let assistant_record = if rescued_from_thinking && round_raw.trim().is_empty() {
                tool_calls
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
                round_raw.clone()
            };
            messages.push(ChatMessage {
                role: "assistant".into(),
                content: assistant_record,
                images: None,
            });

            let mut tool_summary_for_model = String::new();
            let mut next_images: Vec<String> = Vec::new();
            let mut round_failing_tools: Vec<String> = Vec::new();
            let mut wrote_script_this_round = false;

            let loop_tor_addr = s_clone.privacy.detect_tor_socks().await;
            for tc in &tool_calls {
                let call_signature = format!(
                    "{}:{}",
                    tc.name,
                    serde_json::to_string(&tc.args).unwrap_or_else(|_| "{}".into())
                );
                let seen = tool_call_counts.entry(call_signature).or_insert(0);
                *seen = seen.saturating_add(1);
                if *seen > 2 {
                    round_failing_tools.push(tc.name.clone());
                    tool_summary_for_model.push_str(&format!(
                        "\n[REPEATED CALL BLOCKED] {name} was already called with identical arguments {count} times this turn. Do not repeat it. Change the inputs, tool, or strategy; if three distinct approaches have failed, stop and report the exact blocker and partial artifact.\n",
                        name = tc.name,
                        count = *seen
                    ));
                    continue;
                }
                if tc.name == "write_file" {
                    let target_path = tc
                        .args
                        .get("path")
                        .or_else(|| tc.args.get("file_path"))
                        .or_else(|| tc.args.get("file"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    if [".ps1", ".py", ".bat", ".cmd", ".sh"]
                        .iter()
                        .any(|ext| target_path.ends_with(ext))
                    {
                        scripts_written_this_turn = scripts_written_this_turn.saturating_add(1);
                        wrote_script_this_round = true;
                    }
                }
                let lane_hint = tc.args.get("lane_id").and_then(|v| v.as_str()).or_else(|| if req.lane_id.is_empty() { None } else { Some(req.lane_id.as_str()) });
                let rmeta = classify_tool_route(&tc.name, is_clandestine, loop_tor_addr.as_deref(), lane_hint, None);
                s_clone.broadcast_event(json!({
                    "type": "tool_activity",
                    "name": tc.name,
                    "state": "running",
                    "route": rmeta,
                }));
                yield Ok(sse_json(json!({
                    "type": "tool_call",
                    "name": tc.name,
                    "state": "running",
                    "route": rmeta,
                    "args": tc.args,
                })));

                let tool_t0 = Instant::now();
                let outcome = execute_agent_tool(&s_clone, tc, &permission, is_clandestine).await;
                let done_route = classify_tool_route(&tc.name, is_clandestine, loop_tor_addr.as_deref(), lane_hint, Some(&outcome.result_text));
                let done_state = if done_route.get("path_kind").and_then(|v| v.as_str()) == Some("blocked") { "blocked" } else { "done" };
                let err_tag = classify_tool_error_tag(&tc.name, &outcome.result_text, done_state);
                let failed = err_tag.is_some();
                s_clone.record_tool_diag(ToolDiagEvent {
                    ts: Local::now().format("%H:%M:%S").to_string(),
                    tool: tc.name.clone(),
                    failed,
                    error_tag: err_tag.unwrap_or("").to_string(),
                    elapsed_ms: tool_t0.elapsed().as_millis() as u64,
                    round: round + 1,
                    scripts_in_turn: scripts_written_this_turn,
                });
                if failed {
                    let count = tool_fail_counts.entry(tc.name.clone()).or_insert(0);
                    *count = count.saturating_add(1);
                    total_tool_failures = total_tool_failures.saturating_add(1);
                    if *count >= 2 && !round_failing_tools.contains(&tc.name) {
                        round_failing_tools.push(tc.name.clone());
                    }
                } else {
                    tool_fail_counts.remove(&tc.name);
                }
                s_clone.broadcast_event(json!({
                    "type": "tool_activity",
                    "name": tc.name,
                    "state": done_state,
                    "route": done_route,
                    "elapsed_ms": tool_t0.elapsed().as_millis() as u64,
                }));
                if outcome.browser_opened {
                    yield Ok(sse_json(json!({
                        "type": "open_browser",
                        "state": s_clone.browser.current_state(),
                    })));
                }
                if let Some(patch) = outcome.workspace_patch.clone() {
                    yield Ok(sse_json(json!({
                        "type": "workspace_pane",
                        "patch": patch,
                    })));
                }
                yield Ok(sse_json(json!({
                    "type": "tool_result",
                    "name": tc.name,
                    "state": done_state,
                    "route": done_route,
                    "elapsed_ms": tool_t0.elapsed().as_millis() as u64,
                    "result": outcome.result_text.clone(),
                })));

                let bounded_for_model = stalwart_core::OllamaClient::truncate_head_tail(
                    &outcome.result_text,
                    3400,
                    900,
                    "\n...[tool output truncated for model context]...\n",
                );
                tool_summary_for_model.push_str(&format!(
                    "\n[Tool Result: {}]\n{}\n",
                    tc.name, bounded_for_model
                ));
                if let Some(img) = outcome.image_b64 {
                    if next_images.len() < 4 {
                        next_images.push(img);
                    }
                }
                for extra_img in outcome.extra_images_b64 {
                    if next_images.len() < 4 {
                        next_images.push(extra_img);
                    }
                }
            }

            let mut next_user_content = format!(
                "[ORIGINAL REQUEST — DO NOT SUBSTITUTE]\n{original_task_anchor}\n\nTool execution results:{tool_summary_for_model}\nDo the requested artifact, not a similar project or a search result. Use built-in/custom tools first. If the requested job still has remaining steps, phases, checks, or verifications, IMMEDIATELY emit the next <tool_call> block(s) now and keep executing without stopping for a status summary. Only write a final answer without <tool_call> when the ENTIRE job is done and verified."
            );
            if !round_failing_tools.is_empty()
                || (total_tool_failures >= 3 && total_tool_failures % 3 == 0)
            {
                let failing_list = if round_failing_tools.is_empty() {
                    "recent tool calls".to_string()
                } else {
                    round_failing_tools.join(", ")
                };
                next_user_content.push_str(&format!(
                    "\n\n[AUTONOMOUS SELF-DIAGNOSIS & SELF-REPAIR TRIGGER]:\n\
                     Repeated failures/blocks detected on: {failing_list}.\n\
                     Stop repeating the exact same failing call. Diagnose WHY it failed and resolve it yourself now:\n\
                     - Option A (workflow/script fix): Search/reuse `search_skills` or `search_agent_tools`, or build a working workaround/script (strictly honoring Tor/VPN OPSEC and never bypassing CAPTCHAs/bot challenges), verify it, and persist it with `register_agent_tool` and `save_skill` so future sessions apply it with zero retraining. Do not substitute the request with someone else's existing implementation; a reference is not the deliverable.\n\
                     - Option B (Corset source bug/gap): Call `read_skill {{\"id\":\"corset-self-evolution\"}}`, inspect & patch Corset's own Rust/JS files under `{}`, run `safe_self_modify {{\"action\":\"verify\"}}` then `safe_self_modify {{\"action\":\"deploy\"}}` (your current turn will auto-resume right after restart), and log the evolution epoch with `safe_self_modify {{\"action\":\"shadow_log\",...}}`.",
                    s_clone.config.repo_dir.display()
                ));
            }
            if wrote_script_this_round && scripts_written_this_turn >= 3 {
                next_user_content.push_str(&format!(
                    "\n\n[SCRIPT-THRASH CIRCUIT BREAKER]:\n\
                     You have written {scripts_written_this_turn} script files in this single turn.\n\
                     STOP creating new numbered throwaway scripts (`*2.ps1`, `*3.ps1`, etc.).\n\
                     Either use your built-in native Rust tools directly (`web_search`, `web_fetch`, `media_harvest`, `media_download`, `media_organize`, `browser_navigate`, `usenet_tool`, `anon_*`), OR fix your ONE existing script in place with `edit_file`, verify it passes `PS1_SYNTAX_ERROR` checks, and run that single script once."
                ));
            }
            let dequeued = s_clone.drain_queued_turn_messages(&sid_clone);
            if !dequeued.is_empty() {
                let ids: Vec<String> = dequeued.iter().map(|m| m.id.clone()).collect();
                let count = dequeued.len();
                yield Ok(sse_json(json!({
                    "type": "queued_consumed",
                    "ids": ids,
                    "count": count,
                })));
                next_user_content.push_str(
                    "\n\n[LIVE QUEUED OPERATOR MESSAGE(S) RECEIVED MID-TURN — ADDRESS ALONGSIDE CURRENT WORK]:",
                );
                for qm in &dequeued {
                    next_user_content.push_str("\n- ");
                    next_user_content.push_str(&qm.prompt);
                    for img in &qm.images_b64 {
                        if next_images.len() < 4 {
                            next_images.push(img.clone());
                        }
                    }
                }
            }

            messages.push(ChatMessage {
                role: "user".into(),
                content: next_user_content,
                images: if next_images.is_empty() { None } else { Some(next_images) },
            });
            if round == 59 {
                hit_round_limit = true;
            }
        }

        if hit_round_limit && !aborted && !tripwire_tripped {
            yield Ok(sse_json(json!({
                "type": "notice",
                "message": "Reached 60-round safety limit for a single turn; send 'continue' to resume for another 60 rounds.",
            })));
        }

        if !aborted && !tripwire_tripped {
            yield Ok(sse_json(json!({ "type": "stream_end" })));
            if !final_accumulated.trim().is_empty() {
                yield Ok(sse_json(json!({
                    "type": "response",
                    "content": final_accumulated,
                })));
            }
        }

        let elapsed_ms = started.elapsed().as_millis() as u64;
        s_clone.finish_turn(&sid_clone);
        s_clone.broadcast_event(json!({
            "type": "done",
            "source": "turn_sse",
            "client_id": cid_clone,
            "session_id": if zero_history { "[redacted]".into() } else { sid_clone.clone() },
            "model": chosen_model,
            "elapsed_ms": elapsed_ms,
        }));
        yield Ok(sse_json(json!({
            "type": "done",
            "model": chosen_model,
            "elapsed_ms": elapsed_ms,
            "stopped": aborted,
        })));
    };

    Ok(Sse::new(out_stream).keep_alive(KeepAlive::default()))
}

#[derive(Deserialize, Default)]
struct StopReq {
    #[serde(default)]
    session_id: String,
}

async fn handle_stop(
    State(state): State<Arc<AppState>>,
    body: Option<Json<StopReq>>,
) -> Json<Value> {
    let sid = body
        .map(|b| b.session_id.clone())
        .filter(|s| !s.trim().is_empty());
    let canceled = state.cancel_turns(sid.as_deref());
    state.append_output(format!("Turn stopped by operator (canceled={canceled})"));
    Json(json!({ "ok": true, "canceled": canceled }))
}

#[derive(Deserialize)]
struct ModelReq {
    #[serde(default)]
    action: String,
    #[serde(default)]
    model: String,
}

async fn handle_model(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ModelReq>,
) -> Json<Value> {
    let action = if req.action.trim().is_empty() {
        "select".to_string()
    } else {
        req.action.trim().to_ascii_lowercase()
    };

    let msg = match action.as_str() {
        "warm" => {
            let target = if req.model.trim().is_empty() || req.model.eq_ignore_ascii_case("auto") {
                state.ollama.fast_model.clone()
            } else {
                req.model.clone()
            };
            match state.ollama.warm_model(&target, "30m").await {
                Ok(m) => m,
                Err(e) => format!("Failed to warm {target}: {e}"),
            }
        }
        "unload" => {
            if !req.model.trim().is_empty() && !req.model.eq_ignore_ascii_case("auto") {
                match state.ollama.unload_model(&req.model).await {
                    Ok(_) => format!("Unloaded {} from VRAM", req.model),
                    Err(e) => format!("Unload {} failed: {e}", req.model),
                }
            } else {
                let unloaded = state.ollama.evict_all_models().await;
                if unloaded.is_empty() {
                    "No models were resident in VRAM (0 MB agent VRAM)".to_string()
                } else {
                    format!("Unloaded from VRAM: {}", unloaded.join(", "))
                }
            }
        }
        _ => {
            let mut rt = state.runtime.lock().unwrap();
            if req.model.trim().is_empty() || req.model.eq_ignore_ascii_case("auto") {
                rt.preferred_model.clear();
                "Selected Smart Auto-Router".to_string()
            } else {
                rt.preferred_model = req.model.clone();
                format!("Selected local model {}", req.model)
            }
        }
    };

    state.append_output(msg.clone());
    let (models, ollama_online) = state.build_corset_models().await;
    let selected_model = {
        let rt = state.runtime.lock().unwrap();
        if rt.preferred_model.is_empty() {
            "auto".to_string()
        } else {
            rt.preferred_model.clone()
        }
    };

    Json(json!({
        "ok": true,
        "message": msg,
        "ollama_online": ollama_online,
        "models": models,
        "selected_model": selected_model,
    }))
}

async fn handle_weather(State(state): State<Arc<AppState>>) -> Json<Value> {
    let client_opt = state
        .privacy
        .resolve_outbound_client(Some("weather"))
        .await
        .ok()
        .map(|t| t.client);
    let snap = state.weather.get_weather_with_client(client_opt.as_ref()).await;
    Json(json!(snap))
}

fn file_stamp(path: &Path) -> String {
    match fs::metadata(path) {
        Ok(meta) => {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis())
                .unwrap_or(0);
            format!("{}-{}", mtime, meta.len())
        }
        Err(_) => "0-0".into(),
    }
}

fn compute_ui_versions(ui_dir: &Path) -> (String, String, String) {
    let css_v = file_stamp(&ui_dir.join("styles.css"));
    let js_v = file_stamp(&ui_dir.join("app.js"));
    let html_v = file_stamp(&ui_dir.join("index.html"));
    let ui_v = format!("{css_v}-{js_v}-{html_v}");
    (ui_v, css_v, js_v)
}

async fn handle_telemetry(State(state): State<Arc<AppState>>) -> Json<Value> {
    let telemetry = state.collect_telemetry().await;
    let gaming_mode = state.gamemode.is_active();
    let (ui_version, css_version, js_version) = compute_ui_versions(&state.config.ui_dir);
    Json(json!({
        "ok": true,
        "telemetry": telemetry,
        "ui_version": ui_version,
        "css_version": css_version,
        "js_version": js_version,
        "cve_db": state.cve_db.stats(),
        "browser": state.browser.current_state(),
        "self_improve": state.evolution.snapshot(gaming_mode),
        "self_tasks": state.selftasks.list_tasks(),
        "agent_tools": state.selftasks.list_tools(),
        "updater": state.updater.status_snapshot(),
    }))
}

async fn handle_gamemode_get(State(state): State<Arc<AppState>>) -> Json<Value> {
    let gm = state.gamemode.current();
    Json(json!({
        "ok": true,
        "gaming_mode": gm.gaming_mode,
        "enabled": gm.enabled,
        "paused_daemons": gm.paused_daemons,
        "unloaded": gm.unloaded,
        "updated_at": gm.updated_at,
    }))
}

#[derive(Deserialize, Default)]
struct GameModeReq {
    #[serde(default)]
    action: String,
}

async fn handle_gamemode_post(
    State(state): State<Arc<AppState>>,
    body: Option<Json<GameModeReq>>,
) -> Json<Value> {
    let action = body
        .map(|b| b.action.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "toggle".into());

    let res = match action.as_str() {
        "enable" | "on" => state.gamemode.engage(&state.ollama).await,
        "disable" | "off" => state.gamemode.disengage(),
        _ => state.gamemode.toggle(&state.ollama).await,
    };

    match res {
        Ok(gm) => {
            state.append_output(if gm.gaming_mode {
                format!(
                    "Gaming Mode ENABLED (unloaded {} models)",
                    gm.unloaded.len()
                )
            } else {
                "Gaming Mode DISABLED".to_string()
            });
            let tel = state.collect_telemetry().await;
            Json(json!({
                "ok": true,
                "gaming_mode": gm.gaming_mode,
                "enabled": gm.enabled,
                "paused_daemons": gm.paused_daemons,
                "unloaded": gm.unloaded,
                "updated_at": gm.updated_at,
                "telemetry": tel,
            }))
        }
        Err(e) => Json(json!({
            "ok": false,
            "error": e.to_string(),
        })),
    }
}

async fn handle_events_sse(
    State(state): State<Arc<AppState>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let mut rx = state.events_tx.subscribe();
    let out_stream = stream! {
        yield Ok(sse_json(json!({
            "type": "connected",
            "timestamp": chrono::Local::now().format("%H:%M:%S").to_string(),
            "message": "Stalwart Corset Rust live event stream connected",
        })));

        let mut hb = tokio::time::interval(Duration::from_secs(20));
        hb.tick().await;
        loop {
            tokio::select! {
                _ = hb.tick() => {
                    yield Ok(sse_json(json!({
                        "type": "heartbeat",
                        "timestamp": chrono::Local::now().format("%H:%M:%S").to_string(),
                    })));
                }
                msg = rx.recv() => {
                    match msg {
                        Ok(ev) => yield Ok(sse_json(ev)),
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    };
    Sse::new(out_stream).keep_alive(KeepAlive::default())
}

async fn handle_files(State(state): State<Arc<AppState>>) -> Json<Value> {
    let work_dir = state.runtime.lock().unwrap().work_dir.clone();
    let (tree, status_map) = build_workspace_tree(&work_dir).await;
    let files = preload_workspace_files(&work_dir, &status_map);
    Json(json!({
        "ok": true,
        "work_dir": clean_path_string(&work_dir),
        "tree": tree,
        "files": files,
    }))
}

#[derive(Deserialize)]
struct FileQuery {
    #[serde(default)]
    path: String,
    #[serde(default)]
    download: Option<bool>,
}

async fn handle_file_get(
    State(state): State<Arc<AppState>>,
    Query(q): Query<FileQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    if q.path.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "path required".into()));
    }
    let work_dir = state.runtime.lock().unwrap().work_dir.clone();
    let entry = read_rich_file_sync(&work_dir, &q.path, "")
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
    Ok(Json(json!({ "ok": true, "file": entry })))
}

fn parse_byte_range(range_header: &str, total_len: u64) -> Option<(u64, u64)> {
    let spec = range_header.trim().strip_prefix("bytes=")?;
    let (start_s, end_s) = spec.split_once('-')?;
    if total_len == 0 {
        return None;
    }
    if start_s.is_empty() {
        let suffix: u64 = end_s.trim().parse().ok()?;
        let take = suffix.min(total_len);
        return Some((total_len - take, total_len - 1));
    }
    let start: u64 = start_s.trim().parse().ok()?;
    if start >= total_len {
        return None;
    }
    let end = if end_s.trim().is_empty() {
        (start + 4 * 1024 * 1024 - 1).min(total_len - 1)
    } else {
        end_s
            .trim()
            .parse::<u64>()
            .ok()?
            .min(start + 4 * 1024 * 1024 - 1)
            .min(total_len - 1)
    };
    if end < start {
        return None;
    }
    Some((start, end))
}

async fn handle_file_raw(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<FileQuery>,
) -> Result<Response, (StatusCode, String)> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};

    if q.path.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "path required".into()));
    }
    let work_dir = state.runtime.lock().unwrap().work_dir.clone();
    let abs = resolve_viewable_path(&work_dir, &q.path)
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
    let meta = tokio::fs::metadata(&abs)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
    if meta.is_dir() {
        return Err((StatusCode::BAD_REQUEST, "path is a directory".into()));
    }
    let total_len = meta.len();
    let (_, mime) = classify_viewer_and_mime(&abs);
    let fname = abs
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .replace('"', "");

    if let Some(range_val) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        if let Some((start, end)) = parse_byte_range(range_val, total_len) {
            let chunk_len = (end - start + 1) as usize;
            let mut f = tokio::fs::File::open(&abs)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            f.seek(std::io::SeekFrom::Start(start))
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let mut buf = vec![0u8; chunk_len];
            f.read_exact(&mut buf)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let mut resp = Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(header::CONTENT_TYPE, mime)
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::CONTENT_LENGTH, chunk_len.to_string())
                .header(
                    header::CONTENT_RANGE,
                    format!("bytes {start}-{end}/{total_len}"),
                )
                .header(header::CACHE_CONTROL, "no-store");
            if q.download.unwrap_or(false) {
                resp = resp.header(
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{fname}\""),
                );
            }
            return resp
                .body(Body::from(buf))
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()));
        }
        return Response::builder()
            .status(StatusCode::RANGE_NOT_SATISFIABLE)
            .header(header::CONTENT_RANGE, format!("bytes */{total_len}"))
            .body(Body::empty())
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()));
    }

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, total_len.to_string())
        .header(header::CACHE_CONTROL, "no-store");
    if q.download.unwrap_or(false) {
        builder = builder.header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{fname}\""),
        );
    }

    if total_len <= 32 * 1024 * 1024 {
        let bytes = tokio::fs::read(&abs)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        return builder
            .body(Body::from(bytes))
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()));
    }

    let abs_for_stream = abs.clone();
    let byte_stream = stream! {
        match tokio::fs::File::open(&abs_for_stream).await {
            Ok(mut f) => {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match f.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            yield Ok::<Bytes, std::io::Error>(Bytes::copy_from_slice(&buf[..n]));
                        }
                        Err(e) => {
                            yield Err(e);
                            break;
                        }
                    }
                }
            }
            Err(e) => {
                yield Err(e);
            }
        }
    };
    builder
        .body(Body::from_stream(byte_stream))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

#[derive(Deserialize)]
struct FileOpenOsReq {
    path: String,
}

async fn handle_file_open_os(
    State(state): State<Arc<AppState>>,
    Json(req): Json<FileOpenOsReq>,
) -> Json<Value> {
    if req.path.trim().is_empty() {
        return Json(json!({ "ok": false, "message": "path required" }));
    }
    let work_dir = state.runtime.lock().unwrap().work_dir.clone();
    let Ok(abs) = resolve_viewable_path(&work_dir, &req.path) else {
        return Json(json!({ "ok": false, "message": "File not found" }));
    };
    let clean = clean_path_string(&abs);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new("cmd");
        cmd.args(["/C", "start", "", &clean]);
        cmd.creation_flags(stalwart_core::CREATE_NO_WINDOW);
        if let Err(e) = cmd.spawn() {
            return Json(json!({ "ok": false, "message": format!("Launch failed: {e}") }));
        }
    }
    #[cfg(not(windows))]
    {
        if let Err(e) = std::process::Command::new("xdg-open").arg(&clean).spawn() {
            return Json(json!({ "ok": false, "message": format!("Launch failed: {e}") }));
        }
    }
    Json(json!({ "ok": true, "path": clean }))
}

async fn handle_file_pick_dialog() -> Json<Value> {
    let script = "Add-Type -AssemblyName System.Windows.Forms | Out-Null; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Title = 'Open any file in Stalwart Corset'; $d.Filter = 'All files (*.*)|*.*'; if ($d.ShowDialog() -eq 'OK') { Write-Output $d.FileName }";
    match run_hidden_command(
        "powershell.exe",
        &["-STA", "-NoProfile", "-Command", script],
        None,
        Duration::from_secs(120),
    )
    .await
    {
        Ok((true, out)) => {
            let picked = out.lines().map(|l| l.trim()).find(|l| !l.is_empty()).unwrap_or("").to_string();
            if picked.is_empty() {
                Json(json!({ "ok": false, "canceled": true }))
            } else {
                let clean = picked.strip_prefix(r"\\?\").unwrap_or(&picked).to_string();
                Json(json!({ "ok": true, "path": clean }))
            }
        }
        Ok((false, out)) => Json(json!({ "ok": false, "message": out })),
        Err(e) => Json(json!({ "ok": false, "message": e.to_string() })),
    }
}

#[derive(Deserialize)]
struct TurnQueuePostReq {
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    prompt: String,
    #[serde(default)]
    attachments: Vec<TurnAttachment>,
}

async fn handle_turn_queue_post(
    State(state): State<Arc<AppState>>,
    Json(req): Json<TurnQueuePostReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let session_id = if req.session_id.trim().is_empty() {
        "default".to_string()
    } else {
        req.session_id.trim().to_string()
    };
    let prompt = req.prompt.trim().to_string();
    let mut images_b64 = Vec::new();
    for att in &req.attachments {
        if att.is_image || att.data_url.starts_with("data:image/") {
            if let Some(idx) = att.data_url.find(";base64,") {
                images_b64.push(att.data_url[idx + 8..].to_string());
            }
        }
    }
    if prompt.is_empty() && images_b64.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "prompt or attachment required".into()));
    }
    let id = if req.id.trim().is_empty() {
        format!("q-{}", chrono::Utc::now().timestamp_millis())
    } else {
        req.id.trim().to_string()
    };
    let (queued_count, turn_active) = state.enqueue_turn_message(
        &session_id,
        QueuedTurnMessage {
            id: id.clone(),
            prompt,
            images_b64,
        },
    );
    Ok(Json(json!({
        "ok": true,
        "id": id,
        "queued_count": queued_count,
        "turn_active": turn_active,
    })))
}

#[derive(Deserialize)]
struct TurnQueueRemoveReq {
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    id: String,
}

async fn handle_turn_queue_remove(
    State(state): State<Arc<AppState>>,
    Json(req): Json<TurnQueueRemoveReq>,
) -> Json<Value> {
    let session_id = if req.session_id.trim().is_empty() {
        "default"
    } else {
        req.session_id.trim()
    };
    let removed = state.remove_queued_turn_message(session_id, req.id.trim());
    Json(json!({ "ok": true, "removed": removed }))
}

#[derive(Deserialize)]
struct MediaListQuery {
    #[serde(default)]
    dir: String,
}

#[derive(Deserialize)]
struct MediaOrganizeReq {
    #[serde(default)]
    dir: String,
    #[serde(default)]
    organize_by: String,
    #[serde(default = "default_true_val")]
    remove_corrupt: bool,
    #[serde(default = "default_true_val")]
    remove_duplicates: bool,
}

fn default_true_val() -> bool {
    true
}

fn resolve_media_dir(work_dir: &Path, raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return work_dir.join("media_vault");
    }
    let expanded = expand_user(trimmed);
    let p = PathBuf::from(&expanded);
    if p.is_absolute() {
        p
    } else {
        work_dir.join(p)
    }
}

async fn handle_media_list(
    State(state): State<Arc<AppState>>,
    Query(q): Query<MediaListQuery>,
) -> Json<Value> {
    let work_dir = state.runtime.lock().unwrap().work_dir.clone();
    let target = resolve_media_dir(&work_dir, &q.dir);
    match organize_media_dir(&target, &work_dir, "keep", false, false).await {
        Ok(report) => {
            let patch = build_media_workspace_patch(&target, &work_dir, &report);
            Json(json!({ "ok": true, "report": report, "patch": patch }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn handle_media_organize(
    State(state): State<Arc<AppState>>,
    Json(req): Json<MediaOrganizeReq>,
) -> Json<Value> {
    let work_dir = state.runtime.lock().unwrap().work_dir.clone();
    let target = resolve_media_dir(&work_dir, &req.dir);
    let org_by = if req.organize_by.trim().is_empty() {
        "type"
    } else {
        req.organize_by.trim()
    };
    match organize_media_dir(
        &target,
        &work_dir,
        org_by,
        req.remove_corrupt,
        req.remove_duplicates,
    )
    .await
    {
        Ok(report) => {
            let patch = build_media_workspace_patch(&target, &work_dir, &report);
            Json(json!({ "ok": true, "report": report, "patch": patch }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

#[derive(Deserialize)]
struct FileWriteReq {
    path: String,
    content: String,
}

async fn handle_file_post(
    State(state): State<Arc<AppState>>,
    Json(req): Json<FileWriteReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    if req.path.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "path required".into()));
    }
    let work_dir = state.runtime.lock().unwrap().work_dir.clone();
    let entry = write_workspace_file_sync(&work_dir, &req.path, &req.content)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    state.append_output(format!("Saved file {}", entry.path));
    state.broadcast_event(json!({
        "type": "file_saved",
        "path": entry.path,
        "file": entry,
    }));
    Ok(Json(json!({ "ok": true, "file": entry })))
}

async fn handle_workspace_get(State(state): State<Arc<AppState>>) -> Json<Value> {
    let rt = state.runtime.lock().unwrap();
    let work_dir = rt.work_dir.clone();
    let ws = discover_workspaces(&work_dir, &state.config.repo_dir, &rt.persisted.workspaces);
    let (branches, current_branch) = list_git_branches(&work_dir);
    Json(json!({
        "ok": true,
        "work_dir": clean_path_string(&work_dir),
        "current_branch": current_branch,
        "branches": branches,
        "workspaces": ws,
    }))
}

#[derive(Deserialize)]
struct WorkspaceReq {
    path: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    create_if_missing: bool,
}

async fn handle_workspace_post(
    State(state): State<Arc<AppState>>,
    Json(req): Json<WorkspaceReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let expanded = expand_user(&req.path);
    let exp_path = Path::new(&expanded);
    if req.create_if_missing && !exp_path.exists() {
        let _ = fs::create_dir_all(exp_path);
    }
    let abs = fs::canonicalize(exp_path)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid path: {e}")))?;
    if !abs.is_dir() {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("directory does not exist: {}", abs.display()),
        ));
    }

    let (branches, current_branch) = list_git_branches(&abs);
    let ws_name = if req.name.trim().is_empty() {
        abs.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("workspace")
            .to_string()
    } else {
        req.name.trim().to_string()
    };

    let workspaces = {
        let mut rt = state.runtime.lock().unwrap();
        rt.work_dir = abs.clone();
        let abs_str = clean_path_string(&abs);
        let mut found = false;
        for w in &mut rt.persisted.workspaces {
            let norm_w = clean_path_string(Path::new(&w.path));
            if norm_w.eq_ignore_ascii_case(&abs_str) {
                w.path = abs_str.clone();
                w.branch = current_branch.clone();
                found = true;
                break;
            }
        }
        if !found {
            rt.persisted.workspaces.push(CorsetWorkspace {
                id: format!("ws-{}", Utc::now().timestamp() % 10000),
                name: ws_name,
                path: abs_str,
                branch: current_branch.clone(),
            });
        }
        let _ = state.store.save_corset_state(&rt.persisted);
        discover_workspaces(&abs, &state.config.repo_dir, &rt.persisted.workspaces)
    };

    let (tree, status_map) = build_workspace_tree(&abs).await;
    let files = preload_workspace_files(&abs, &status_map);
    let clean_abs = clean_path_string(&abs);
    state.append_output(format!(
        "Switched workspace to {clean_abs} (branch {current_branch})"
    ));

    Ok(Json(json!({
        "ok": true,
        "work_dir": clean_abs,
        "current_branch": current_branch,
        "branches": branches,
        "workspaces": workspaces,
        "tree": tree,
        "files": files,
    })))
}

async fn handle_branch_get(State(state): State<Arc<AppState>>) -> Json<Value> {
    let work_dir = state.runtime.lock().unwrap().work_dir.clone();
    let (branches, current_branch) = list_git_branches(&work_dir);
    Json(json!({
        "ok": true,
        "current_branch": current_branch,
        "branches": branches,
    }))
}

#[derive(Deserialize)]
struct BranchReq {
    branch: String,
    #[serde(default)]
    create: bool,
}

async fn handle_branch_post(
    State(state): State<Arc<AppState>>,
    Json(req): Json<BranchReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let branch = req.branch.trim();
    if branch.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "branch required".into()));
    }
    let work_dir = state.runtime.lock().unwrap().work_dir.clone();
    let (ok, output, branches, current_branch) =
        run_git_checkout(&work_dir, branch, req.create).await;
    state.append_output(format!("Git checkout {branch} -> {current_branch}"));
    Ok(Json(json!({
        "ok": ok,
        "output": output,
        "current_branch": current_branch,
        "branches": branches,
    })))
}

async fn handle_state_get(State(state): State<Arc<AppState>>) -> Json<Value> {
    let rt = state.runtime.lock().unwrap();
    Json(json!({
        "ok": true,
        "state": rt.persisted,
        "output": rt.output_log,
    }))
}

#[derive(Deserialize)]
struct StateUpdateReq {
    #[serde(default)]
    active_session_id: Option<String>,
    #[serde(default)]
    sessions: Option<Vec<Value>>,
    #[serde(default)]
    automations: Option<Vec<CorsetAutomation>>,
    #[serde(default)]
    jobs: Option<Vec<CorsetJob>>,
    #[serde(default)]
    disabled_skills: Option<HashMap<String, bool>>,
    #[serde(default)]
    operator_profile: Option<CorsetOperatorProfile>,
    #[serde(default)]
    onboarding_completed: Option<bool>,
    #[serde(default)]
    onboarding_dismissed: Option<bool>,
}

async fn handle_state_post(
    State(state): State<Arc<AppState>>,
    Json(req): Json<StateUpdateReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let mut rt = state.runtime.lock().unwrap();
    if let Some(sid) = req.active_session_id {
        if !sid.is_empty() {
            rt.persisted.active_session_id = sid;
        }
    }
    if let Some(sessions) = req.sessions {
        rt.persisted.sessions = sessions
            .into_iter()
            .filter(|s| s.get("ephemeral").and_then(|v| v.as_bool()) != Some(true))
            .collect();
    }
    if let Some(autos) = req.automations {
        rt.persisted.automations = autos;
    }
    if let Some(jobs) = req.jobs {
        rt.persisted.jobs = jobs;
    }
    if let Some(ds) = req.disabled_skills {
        rt.persisted.disabled_skills = ds;
    }
    if let Some(profile) = req.operator_profile {
        rt.persisted.operator_profile = Some(profile);
    }
    if let Some(done) = req.onboarding_completed {
        rt.persisted.onboarding_completed = done;
    }
    if let Some(dis) = req.onboarding_dismissed {
        rt.persisted.onboarding_dismissed = dis;
    }
    state
        .store
        .save_corset_state(&rt.persisted)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "ok": true })))
}

async fn handle_problems(State(state): State<Arc<AppState>>) -> Json<Value> {
    let work_dir = state.runtime.lock().unwrap().work_dir.clone();
    let problems = scan_workspace_problems(&work_dir);
    Json(json!({ "ok": true, "problems": problems }))
}

async fn handle_ports(State(state): State<Arc<AppState>>) -> Json<Value> {
    let ports = state.probe_local_ports().await;
    Json(json!({ "ok": true, "ports": ports }))
}

async fn handle_jobs_get(State(state): State<Arc<AppState>>) -> Json<Value> {
    let jobs = state.runtime.lock().unwrap().persisted.jobs.clone();
    Json(json!({ "ok": true, "jobs": jobs }))
}

#[derive(Deserialize)]
struct JobReq {
    #[serde(default)]
    action: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    command: String,
}

async fn handle_jobs_post(
    State(state): State<Arc<AppState>>,
    Json(req): Json<JobReq>,
) -> Json<Value> {
    let jobs = {
        let mut rt = state.runtime.lock().unwrap();
        match req.action.as_str() {
            "stop" => {
                for j in &mut rt.persisted.jobs {
                    if j.id == req.id {
                        j.status = "stopped".into();
                        j.log.push("Stopped by operator".into());
                    }
                }
            }
            "start" | "run" => {
                if let Some(j) = rt.persisted.jobs.iter_mut().find(|j| j.id == req.id) {
                    j.status = "running".into();
                    j.started = "just now".into();
                } else if !req.command.trim().is_empty() {
                    let title = if req.title.trim().is_empty() {
                        req.command.clone()
                    } else {
                        req.title.clone()
                    };
                    rt.persisted.jobs.insert(
                        0,
                        CorsetJob {
                            id: format!("job-{}", Utc::now().timestamp_millis() % 100_000),
                            title,
                            command: req.command,
                            status: "done".into(),
                            started: "just now".into(),
                            port: 0,
                            log: vec!["Recorded by Rust server".into()],
                        },
                    );
                }
            }
            _ => {}
        }
        let _ = state.store.save_corset_state(&rt.persisted);
        rt.persisted.jobs.clone()
    };
    Json(json!({ "ok": true, "jobs": jobs }))
}

async fn handle_automations_get(State(state): State<Arc<AppState>>) -> Json<Value> {
    let automations = state.runtime.lock().unwrap().persisted.automations.clone();
    Json(json!({ "ok": true, "automations": automations }))
}

#[derive(Deserialize)]
struct AutomationReq {
    #[serde(default)]
    action: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    cron: String,
    #[serde(default)]
    human: String,
    #[serde(default)]
    skill: String,
    #[serde(default)]
    command: String,
}

async fn handle_automations_post(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AutomationReq>,
) -> Json<Value> {
    let mut output = String::new();
    let automations = {
        let mut rt = state.runtime.lock().unwrap();
        match req.action.as_str() {
            "toggle" => {
                for a in &mut rt.persisted.automations {
                    if a.id == req.id {
                        a.enabled = !a.enabled;
                        a.status = if a.enabled { "ok" } else { "idle" }.into();
                    }
                }
            }
            "create" => {
                if !req.name.trim().is_empty() {
                    let cron = if req.cron.trim().is_empty() {
                        "0 9 * * *".into()
                    } else {
                        req.cron.trim().into()
                    };
                    let human = if req.human.trim().is_empty() {
                        format!("Custom schedule ({cron})")
                    } else {
                        req.human.trim().into()
                    };
                    rt.persisted.automations.push(CorsetAutomation {
                        id: format!("auto-{}", Utc::now().timestamp_millis() % 100_000),
                        name: req.name.trim().into(),
                        cron,
                        human,
                        skill: if req.skill.trim().is_empty() {
                            "exec_command".into()
                        } else {
                            req.skill.trim().into()
                        },
                        command: req.command.trim().into(),
                        enabled: true,
                        last_run: "Never".into(),
                        status: "ok".into(),
                    });
                }
            }
            "run" => {
                for a in &mut rt.persisted.automations {
                    if a.id == req.id {
                        a.last_run = "Just now".into();
                        a.status = "ok".into();
                        output = format!("Triggered automation {}", a.name);
                        break;
                    }
                }
            }
            _ => {}
        }
        let _ = state.store.save_corset_state(&rt.persisted);
        rt.persisted.automations.clone()
    };
    Json(json!({ "ok": true, "automations": automations, "output": output }))
}

async fn handle_activity_get(State(state): State<Arc<AppState>>) -> Json<Value> {
    let rt = state.runtime.lock().unwrap();
    Json(json!({
        "ok": true,
        "output": rt.output_log,
        "handoffs": rt.handoffs,
    }))
}

async fn handle_activity_post(
    State(state): State<Arc<AppState>>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let actor = body
        .get("actor")
        .and_then(|v| v.as_str())
        .unwrap_or("co-op");
    let ev_type = body
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("coop_activity");
    let title = body
        .get("title")
        .and_then(|v| v.as_str())
        .or_else(|| body.get("text").and_then(|v| v.as_str()))
        .unwrap_or("");
    state.append_output(format!("[{}] {}: {}", actor.to_uppercase(), ev_type, title));
    state.broadcast_event(body.clone());
    Json(json!({ "ok": true, "event": body }))
}

#[derive(Deserialize, Default)]
struct AuditQuery {
    #[serde(default)]
    url: String,
}

async fn handle_audit(
    State(state): State<Arc<AppState>>,
    Query(q): Query<AuditQuery>,
) -> Json<Value> {
    let audit_log = state.runtime.lock().unwrap().audit_log.clone();
    Json(json!({
        "ok": true,
        "url": q.url,
        "risk": "low",
        "findings": [],
        "audit_log": audit_log,
    }))
}

async fn handle_diagnostics(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(state.tool_diagnostics_snapshot())
}

async fn handle_gguf_audit_get(State(state): State<Arc<AppState>>) -> Json<Value> {
    if let Some(cached) = state.store.load_cached_gguf_audit() {
        return Json(json!({
            "ok": true,
            "source": "cached",
            "report": cached,
        }));
    }
    match scan_ollama_store(None, None) {
        Ok(report) => Json(json!({
            "ok": true,
            "source": "live_scan",
            "report": report,
        })),
        Err(e) => Json(json!({
            "ok": false,
            "error": e.to_string(),
        })),
    }
}

#[derive(Deserialize, Default)]
struct GgufAuditPostReq {
    #[serde(default)]
    action: String,
    #[serde(default)]
    persist: bool,
    #[serde(default)]
    src: String,
    #[serde(default)]
    dst: String,
}

async fn handle_gguf_audit_post(
    State(state): State<Arc<AppState>>,
    body: Option<Json<GgufAuditPostReq>>,
) -> Json<Value> {
    let req = body.map(|b| b.0).unwrap_or_default();
    if req.action.eq_ignore_ascii_case("sanitize") {
        let src_path = Path::new(&req.src);
        let dst_path = Path::new(&req.dst);
        return match sanitize_gguf(src_path, dst_path) {
            Ok(rep) => {
                state.append_output(format!(
                    "Sanitized GGUF {} -> {} (removed {} bytes)",
                    rep.source, rep.output, rep.bytes_removed
                ));
                Json(json!({ "ok": true, "sanitize": rep }))
            }
            Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
        };
    }

    match state.store.run_and_persist_gguf_audit(None, req.persist) {
        Ok(report) => {
            state.append_output(format!(
                "GGUF audit completed: total={} clean={} poisoned={}",
                report.summary.total, report.summary.clean, report.summary.poisoned
            ));
            Json(json!({
                "ok": true,
                "persisted": req.persist,
                "report": report,
            }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

fn unescape_xml_entities(raw: &str) -> String {
    let mut out = raw
        .replace("<![CDATA[", "")
        .replace("]]>", "")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'");
    out = out.trim().to_string();
    out
}

fn extract_xml_tag(block: &str, tag: &str) -> String {
    let open = format!("<{tag}");
    let Some(start_idx) = block.find(&open) else {
        return String::new();
    };
    let after_open = &block[start_idx + open.len()..];
    let Some(gt_off) = after_open.find('>') else {
        return String::new();
    };
    let inner_start = &after_open[gt_off + 1..];
    let close = format!("</{tag}>");
    let Some(end_off) = inner_start.find(&close) else {
        return String::new();
    };
    unescape_xml_entities(&inner_start[..end_off])
}

pub(crate) fn parse_google_news_rss(xml: &str, max_items: usize) -> Vec<Value> {
    let mut items = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<item>") {
        let after = &rest[start + "<item>".len()..];
        let Some(end) = after.find("</item>") else {
            break;
        };
        let block = &after[..end];
        let title = extract_xml_tag(block, "title");
        let link = extract_xml_tag(block, "link");
        let pub_date = extract_xml_tag(block, "pubDate");
        let source = extract_xml_tag(block, "source");
        if !title.is_empty() {
            items.push(json!({
                "title": title,
                "link": link,
                "pub_date": pub_date,
                "source": source,
            }));
            if items.len() >= max_items {
                break;
            }
        }
        rest = &after[end + "</item>".len()..];
    }
    items
}

fn encode_url_query(raw: &str) -> String {
    let mut out = String::new();
    for b in raw.trim().bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(b as char);
        } else if b == b' ' {
            out.push_str("%20");
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub async fn refresh_local_osint(state: &Arc<AppState>, location_override: Option<&str>) -> Value {
    let profile_loc = {
        let rt = state.runtime.lock().unwrap();
        rt.persisted
            .operator_profile
            .as_ref()
            .map(|p| p.location.trim().to_string())
            .unwrap_or_default()
    };

    let override_clean = location_override.map(str::trim).filter(|s| !s.is_empty());
    let mut city = String::new();
    let mut region = String::new();
    let mut country = String::new();
    let mut lat = 0.0_f64;
    let mut lon = 0.0_f64;
    let mut source = String::new();

    if let Some(ov) = override_clean {
        if let Some(geo) = geocode_place_name(ov).await {
            city = geo.location;
            region = geo.region;
            country = geo.country;
            lat = geo.lat;
            lon = geo.lon;
            source = geo.source;
        } else {
            city = ov.to_string();
            source = "manual-override".into();
        }
    } else if !profile_loc.is_empty()
        && !profile_loc.eq_ignore_ascii_case("Local")
        && !profile_loc.eq_ignore_ascii_case("Unknown")
        && !profile_loc.eq_ignore_ascii_case("Local Workstation")
    {
        if let Some(geo) = geocode_place_name(&profile_loc).await {
            city = geo.location;
            region = geo.region;
            country = geo.country;
            lat = geo.lat;
            lon = geo.lon;
            source = "operator-profile".into();
        } else {
            city = profile_loc.clone();
            source = "operator-profile".into();
        }
    } else {
        let wx = state.weather.get_weather().await;
        if wx.lat != 0.0 || wx.lon != 0.0 {
            city = if !wx.location.trim().is_empty()
                && !wx.location.eq_ignore_ascii_case("Local Workstation")
            {
                wx.location.clone()
            } else {
                wx.city.clone()
            };
            region = wx.region.clone();
            country = wx.country.clone();
            lat = wx.lat;
            lon = wx.lon;
            source = if !wx.fix_source.is_empty() {
                wx.fix_source.clone()
            } else {
                wx.source.clone()
            };
        } else if let Some(geo) = detect_auto_geo().await {
            city = geo.location;
            region = geo.region;
            country = geo.country;
            lat = geo.lat;
            lon = geo.lon;
            source = geo.source;
        }
    }

    let client = state
        .privacy
        .resolve_outbound_client(Some("osint"))
        .await
        .ok()
        .map(|t| t.client)
        .or_else(|| {
            reqwest::Client::builder()
                .user_agent("StalwartCorset/2.5.8 (local-osint)")
                .timeout(Duration::from_secs(10))
                .build()
                .ok()
        });

    let mut alerts: Vec<Value> = Vec::new();
    let mut seismic: Vec<Value> = Vec::new();
    let mut local_headlines: Vec<Value> = Vec::new();

    if let Some(cli) = client {
        let has_coords = lat.is_finite() && lon.is_finite() && (lat != 0.0 || lon != 0.0);
        let news_query = if !city.is_empty() {
            city.clone()
        } else {
            "United States infrastructure weather".to_string()
        };
        let news_url = format!(
            "https://news.google.com/rss/search?q={}&hl=en-US&gl=US&ceid=US:en",
            encode_url_query(&news_query)
        );

        let nws_fut = async {
            if !has_coords {
                return Vec::new();
            }
            let url = format!("https://api.weather.gov/alerts/active?point={lat:.4},{lon:.4}");
            let Ok(resp) = cli
                .get(&url)
                .header("Accept", "application/geo+json")
                .header("User-Agent", "StalwartCorset/2.5.8 (local-osint)")
                .send()
                .await
            else {
                return Vec::new();
            };
            if !resp.status().is_success() {
                return Vec::new();
            }
            let Ok(v) = resp.json::<Value>().await else {
                return Vec::new();
            };
            v.get("features")
                .and_then(|f| f.as_array())
                .map(|arr| {
                    arr.iter()
                        .take(6)
                        .filter_map(|feat| {
                            let p = feat.get("properties")?;
                            Some(json!({
                                "event": p.get("event").and_then(|x| x.as_str()).unwrap_or("Alert"),
                                "severity": p.get("severity").and_then(|x| x.as_str()).unwrap_or("Unknown"),
                                "headline": p.get("headline").and_then(|x| x.as_str()).unwrap_or(""),
                                "area": p.get("areaDesc").and_then(|x| x.as_str()).unwrap_or(""),
                                "expires": p.get("expires").and_then(|x| x.as_str()).unwrap_or(""),
                            }))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };

        let usgs_fut = async {
            if !has_coords {
                return Vec::new();
            }
            let url = format!(
                "https://earthquake.usgs.gov/fdsnws/event/1/query?format=geojson&latitude={lat:.4}&longitude={lon:.4}&maxradiuskm=300&limit=5&orderby=time"
            );
            let Ok(resp) = cli.get(&url).send().await else {
                return Vec::new();
            };
            if !resp.status().is_success() {
                return Vec::new();
            }
            let Ok(v) = resp.json::<Value>().await else {
                return Vec::new();
            };
            v.get("features")
                .and_then(|f| f.as_array())
                .map(|arr| {
                    arr.iter()
                        .take(5)
                        .filter_map(|feat| {
                            let p = feat.get("properties")?;
                            Some(json!({
                                "mag": p.get("mag").and_then(|x| x.as_f64()).unwrap_or(0.0),
                                "place": p.get("place").and_then(|x| x.as_str()).unwrap_or(""),
                                "time_ms": p.get("time").and_then(|x| x.as_i64()).unwrap_or(0),
                                "url": p.get("url").and_then(|x| x.as_str()).unwrap_or(""),
                            }))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };

        let rss_fut = async {
            let Ok(resp) = cli.get(&news_url).send().await else {
                return Vec::new();
            };
            if !resp.status().is_success() {
                return Vec::new();
            }
            let Ok(xml) = resp.text().await else {
                return Vec::new();
            };
            parse_google_news_rss(&xml, 6)
        };

        let (a, s, h) = tokio::join!(nws_fut, usgs_fut, rss_fut);
        alerts = a;
        seismic = s;
        local_headlines = h;
    }

    if city.is_empty() {
        city = "Local".into();
    }
    if source.is_empty() {
        source = "offline".into();
    }

    let threat_level = if alerts.iter().any(|a| {
        a.get("severity")
            .and_then(|s| s.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("Extreme") || s.eq_ignore_ascii_case("Severe"))
    }) {
        "ELEVATED"
    } else if !alerts.is_empty() || !seismic.is_empty() {
        "ADVISORY"
    } else {
        "NOMINAL"
    };

    let payload = json!({
        "ok": true,
        "threat_level": threat_level,
        "city": city,
        "location": city,
        "region": region,
        "country": country,
        "lat": lat,
        "lon": lon,
        "latitude": lat,
        "longitude": lon,
        "source": source,
        "alerts": alerts,
        "seismic": seismic,
        "local_headlines": local_headlines,
        "headlines": local_headlines,
        "alert_count": alerts.len(),
        "headline_count": local_headlines.len(),
        "updated_at": Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    });

    state.evolution.set_local_osint(payload.clone());

    if !city.eq_ignore_ascii_case("Local")
        && !city.eq_ignore_ascii_case("Unknown")
        && !city.eq_ignore_ascii_case("Local Workstation")
    {
        let mut rt = state.runtime.lock().unwrap();
        let prof = rt
            .persisted
            .operator_profile
            .get_or_insert_with(CorsetOperatorProfile::default);
        let blank_or_generic = prof.location.trim().is_empty()
            || prof.location.trim().eq_ignore_ascii_case("Local")
            || prof.location.trim().eq_ignore_ascii_case("Unknown")
            || prof.location.trim().eq_ignore_ascii_case("Local Workstation");
        if blank_or_generic || override_clean.is_some() {
            prof.location = city.clone();
            let _ = state.store.save_corset_state(&rt.persisted);
        }
    }

    state.broadcast_event(json!({
        "type": "osint_updated",
        "osint": payload,
    }));

    payload
}

async fn handle_osint_get(State(state): State<Arc<AppState>>) -> Json<Value> {
    let cached = state.evolution.get_local_osint();
    let has_data = cached
        .get("updated_at")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.is_empty())
        && cached
            .get("city")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty() && !s.eq_ignore_ascii_case("Local"));
    if has_data {
        return Json(cached);
    }
    let fresh = refresh_local_osint(&state, None).await;
    Json(fresh)
}

#[derive(Deserialize, Default)]
struct OsintRefreshReq {
    #[serde(default)]
    location: Option<String>,
}

async fn handle_osint_post(
    State(state): State<Arc<AppState>>,
    body: Option<Json<OsintRefreshReq>>,
) -> Json<Value> {
    let loc_opt = body.and_then(|b| b.0.location);
    let fresh = refresh_local_osint(&state, loc_opt.as_deref()).await;
    Json(fresh)
}

async fn build_onboarding_status(state: &AppState) -> OnboardingStatus {
    let (persisted, work_dir) = {
        let rt = state.runtime.lock().unwrap();
        (rt.persisted.clone(), rt.work_dir.clone())
    };
    let weather: WeatherSnapshot = state.weather.get_weather().await;
    let local_osint = state.evolution.get_local_osint();
    let (detailed_models, ollama_online) = state.ollama.models_detailed().await;
    let can_chat_now = ollama_online && !detailed_models.is_empty();
    let priv_st = state.privacy.status().await;
    let tor_ready = priv_st.tor_installed || priv_st.tor_running;
    let has_custom_workspace =
        clean_path_string(&work_dir) != clean_path_string(&state.config.repo_dir);
    compute_onboarding_status(
        &persisted,
        &work_dir,
        &weather,
        &local_osint,
        can_chat_now,
        tor_ready,
        has_custom_workspace,
    )
}

async fn handle_onboarding_get(State(state): State<Arc<AppState>>) -> Json<Value> {
    let onboarding = build_onboarding_status(&state).await;
    let osint = state.evolution.get_local_osint();
    let operator_profile = state
        .runtime
        .lock()
        .unwrap()
        .persisted
        .operator_profile
        .clone();
    Json(json!({
        "ok": true,
        "onboarding": onboarding,
        "local_osint": osint,
        "operator_profile": operator_profile,
    }))
}

#[derive(Deserialize, Default)]
struct OnboardingUpdateReq {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    preferred_name: Option<String>,
    #[serde(default)]
    role_or_title: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    organization: Option<String>,
    #[serde(default)]
    location: Option<String>,
    #[serde(default)]
    communication: Option<String>,
    #[serde(default)]
    communication_style: Option<String>,
    #[serde(default)]
    bio_and_notes: Option<String>,
    #[serde(default)]
    bio: Option<String>,
    #[serde(default)]
    onboarding_completed: Option<bool>,
    #[serde(default)]
    onboarding_dismissed: Option<bool>,
    #[serde(default)]
    refresh_osint: Option<bool>,
}

async fn handle_onboarding_post(
    State(state): State<Arc<AppState>>,
    Json(req): Json<OnboardingUpdateReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let mut loc_for_osint: Option<String> = None;
    let (operator_profile, onboarding_completed, onboarding_dismissed) = {
        let mut rt = state.runtime.lock().unwrap();
        let prof = rt
            .persisted
            .operator_profile
            .get_or_insert_with(CorsetOperatorProfile::default);
        if let Some(v) = req.display_name {
            prof.display_name = v.trim().to_string();
        }
        if let Some(v) = req.preferred_name {
            prof.preferred_name = v.trim().to_string();
        }
        if let Some(v) = req.role_or_title.or(req.role) {
            prof.role_or_title = v.trim().to_string();
        }
        if let Some(v) = req.organization {
            prof.organization = v.trim().to_string();
        }
        if let Some(v) = req.location {
            let trimmed = v.trim().to_string();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(&prof.location) {
                loc_for_osint = Some(trimmed.clone());
            }
            prof.location = trimmed;
        }
        if let Some(v) = req.communication.or(req.communication_style) {
            let clean = v.trim();
            if !clean.is_empty() {
                prof.communication = clean.to_string();
            }
        }
        if let Some(v) = req.bio_and_notes.or(req.bio) {
            prof.bio_and_notes = v.trim().to_string();
        }
        if let Some(done) = req.onboarding_completed {
            rt.persisted.onboarding_completed = done;
        }
        if let Some(dis) = req.onboarding_dismissed {
            rt.persisted.onboarding_dismissed = dis;
        }
        state
            .store
            .save_corset_state(&rt.persisted)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        (
            rt.persisted.operator_profile.clone(),
            rt.persisted.onboarding_completed,
            rt.persisted.onboarding_dismissed,
        )
    };

    let osint = if loc_for_osint.is_some() || req.refresh_osint == Some(true) {
        refresh_local_osint(&state, loc_for_osint.as_deref()).await
    } else {
        state.evolution.get_local_osint()
    };

    let onboarding = build_onboarding_status(&state).await;
    state.broadcast_event(json!({
        "type": "onboarding_updated",
        "onboarding": onboarding,
        "operator_profile": operator_profile,
        "onboarding_completed": onboarding_completed,
        "onboarding_dismissed": onboarding_dismissed,
    }));

    Ok(Json(json!({
        "ok": true,
        "onboarding": onboarding,
        "local_osint": osint,
        "operator_profile": operator_profile,
    })))
}

async fn handle_tactical() -> Json<Value> {
    Json(json!({
        "ok": true,
        "status": "NOMINAL",
        "routes": [],
        "checkpoints": [],
        "updated_at": Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    }))
}

async fn handle_national_metrics() -> Json<Value> {
    Json(json!({
        "ok": true,
        "threat_level": "NOMINAL",
        "metrics": [],
        "updated_at": Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    }))
}

#[derive(Deserialize, Default)]
struct WindowReq {
    #[serde(default)]
    action: String,
    #[serde(default)]
    url: String,
}

async fn handle_window(
    State(state): State<Arc<AppState>>,
    Json(req): Json<WindowReq>,
) -> Json<Value> {
    let action = req.action.trim().to_ascii_lowercase();
    match action.as_str() {
        "open" => {
            let target = if req.url.trim().is_empty() {
                format!("http://{}:{}", state.config.host, state.config.port)
            } else {
                req.url.clone()
            };
            let launched = spawn_hidden_window(&target);
            Json(json!({ "ok": true, "launched": launched, "url": target }))
        }
        "minimize_to_tray" => {
            state.append_output("Window minimized to tray");
            Json(json!({ "ok": true, "action": "minimize_to_tray" }))
        }
        "quit_service" => {
            state.append_output("Quit service requested");
            Json(json!({ "ok": true, "action": "quit_service" }))
        }
        _ => Json(json!({ "ok": true, "action": action })),
    }
}

async fn handle_ui_reload(
    State(state): State<Arc<AppState>>,
    body: Option<Json<Value>>,
) -> Json<Value> {
    let (ui_version, css_version, js_version) = compute_ui_versions(&state.config.ui_dir);
    let payload = body.map(|b| b.0).unwrap_or_else(|| json!({}));
    let kind = payload
        .get("kind")
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("full")
        .to_string();
    let file = payload
        .get("file")
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("ui")
        .to_string();
    state.broadcast_event(json!({
        "type": "ui_hot_reload",
        "kind": kind,
        "file": file,
        "version": ui_version,
    }));
    Json(json!({
        "ok": true,
        "ui_version": ui_version,
        "css_version": css_version,
        "js_version": js_version,
    }))
}

async fn handle_pre_update(State(state): State<Arc<AppState>>) -> Json<Value> {
    state.broadcast_event(json!({
        "type": "server_updating",
        "message": "Applying live Corset update — active tasks will resume automatically",
    }));
    state.append_output("Broadcasting pre-update checkpoint for live turn resume");
    Json(json!({ "ok": true }))
}

#[derive(Deserialize)]
struct TerminalReq {
    #[serde(default)]
    command: String,
}

async fn handle_terminal(
    State(state): State<Arc<AppState>>,
    Json(req): Json<TerminalReq>,
) -> Json<Value> {
    let cmd = req.command.trim();
    let work_dir = state.runtime.lock().unwrap().work_dir.clone();
    if cmd.is_empty() {
        return Json(json!({
            "ok": true,
            "output": "",
            "cwd": work_dir.to_string_lossy(),
        }));
    }

    if cmd.eq_ignore_ascii_case("/gpu") || cmd.eq_ignore_ascii_case("/vram") {
        let tel = state.collect_telemetry().await;
        let out = format!(
            "{} | free={:.1} MB / total={:.1} MB | agent_vram={:.2} GB | loaded={:?}",
            tel.gpu.name,
            tel.gpu.free_vram_mb,
            tel.gpu.total_vram_mb,
            tel.gpu.agent_vram_gb,
            tel.gpu.loaded_models
        );
        return Json(json!({
            "ok": true,
            "output": out,
            "cwd": work_dir.to_string_lossy(),
        }));
    }

    if cmd.eq_ignore_ascii_case("/gguf-audit") {
        let rep = scan_ollama_store(None, None);
        let out = match rep {
            Ok(r) => format!(
                "GGUF Audit: total={} clean={} warn={} poisoned={} status={}",
                r.summary.total, r.summary.clean, r.summary.warn, r.summary.poisoned, r.summary.status
            ),
            Err(e) => format!("GGUF Audit error: {e}"),
        };
        return Json(json!({
            "ok": true,
            "output": out,
            "cwd": work_dir.to_string_lossy(),
        }));
    }

    #[cfg(windows)]
    let pwsh_exe = preferred_powershell_exe();
    #[cfg(windows)]
    let (prog, args): (&str, Vec<&str>) = (
        &pwsh_exe,
        vec!["-NoProfile", "-NonInteractive", "-Command", cmd],
    );
    #[cfg(not(windows))]
    let (prog, args): (&str, Vec<&str>) = ("sh", vec!["-c", cmd]);

    match run_hidden_command(prog, &args, Some(&work_dir), Duration::from_secs(15)).await {
        Ok((ok, out)) => {
            state.append_output(format!("Terminal $ {cmd}"));
            Json(json!({
                "ok": ok,
                "output": out,
                "cwd": work_dir.to_string_lossy(),
            }))
        }
        Err(e) => Json(json!({
            "ok": false,
            "output": format!("Error: {e}"),
            "cwd": work_dir.to_string_lossy(),
        })),
    }
}

#[derive(Deserialize)]
struct ApproveReq {
    #[serde(default)]
    id: String,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    tool: String,
    #[serde(default)]
    command: String,
    #[serde(default)]
    path: String,
}

async fn handle_approve(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ApproveReq>,
) -> Json<Value> {
    let verdict = match req.mode.trim().to_ascii_lowercase().as_str() {
        "allow" | "once" => "allow_once",
        "session" | "allow_session" => "allow_session",
        _ => "deny",
    };
    {
        let mut rt = state.runtime.lock().unwrap();
        rt.audit_log.push(json!({
            "id": req.id,
            "session_id": req.session_id,
            "tool": req.tool,
            "command": req.command,
            "path": req.path,
            "verdict": verdict,
            "timestamp": Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        }));
    }
    Json(json!({
        "ok": true,
        "in_flight": false,
        "id": req.id,
        "verdict": verdict,
    }))
}

#[derive(Deserialize, Default)]
struct SearchReq {
    #[serde(default)]
    query: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    limit: usize,
    #[serde(default)]
    clandestine: bool,
}

async fn handle_search(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SearchReq>,
) -> Json<Value> {
    let lim = if req.limit == 0 { 8 } else { req.limit.min(25) };
    let scope = if req.scope.trim().is_empty() {
        "all"
    } else {
        req.scope.trim()
    };
    let pcfg = state.privacy.config();
    let is_clandestine = req.clandestine || pcfg.clandestine || pcfg.block_standard_wire;
    let rep = state
        .search
        .scour_with_privacy(&req.query, scope, lim, &state.cve_db, is_clandestine, &state.privacy)
        .await;
    Json(json!({
        "ok": true,
        "report": rep,
    }))
}

async fn handle_cve_stats(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!(state.cve_db.stats()))
}

#[derive(Deserialize, Default)]
struct CveSearchQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    limit: usize,
    #[serde(default)]
    thorough: Option<bool>,
}

async fn handle_cve_search(
    State(state): State<Arc<AppState>>,
    Query(q): Query<CveSearchQuery>,
) -> Json<Value> {
    let lim = if q.limit == 0 { 25 } else { q.limit.min(100) };
    let pcfg = state.privacy.config();
    let is_clandestine = pcfg.clandestine || pcfg.block_standard_wire;
    let want_thorough = q.thorough.unwrap_or(true);
    let res = if want_thorough {
        let transport_c = if is_clandestine {
            state.privacy.resolve_outbound_client(Some("cve_http")).await.ok().map(|t| t.client)
        } else {
            None
        };
        let allow_remote = !is_clandestine || transport_c.is_some();
        state
            .cve_db
            .search_thorough(&q.q, lim, transport_c.as_ref(), allow_remote)
            .await
    } else {
        state.cve_db.search_fast(&q.q, lim)
    };
    Json(json!({
        "ok": true,
        "query": q.q,
        "count": res.results.len(),
        "total_matches": res.total_matches,
        "candidates_evaluated": res.candidates_evaluated,
        "total_indexed": res.total_indexed,
        "query_time_us": res.query_time_us,
        "expanded_terms": res.expanded_terms,
        "applied_filters": res.applied_filters,
        "live_enriched": res.live_enriched,
        "results": res.results,
    }))
}

async fn handle_cve_sync(State(state): State<Arc<AppState>>) -> Json<Value> {
    let transport = match state.privacy.resolve_outbound_client(Some("cve_sync")).await {
        Ok(t) => t,
        Err(e) => return Json(json!({ "ok": false, "error": e.to_string() })),
    };
    match state.cve_db.sync_now_with_client(&transport.client).await {
        Ok(res) => {
            let zero_hist = state.privacy.is_zero_history(false, false);
            state.append_output_if(
                format!(
                    "CVE DB synced via {}: total={} kev={} added_or_updated={}",
                    transport.route_label, res.total_cves, res.kev_count, res.added_or_updated
                ),
                zero_hist,
            );
            Json(json!(res))
        }
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn handle_cve_reload(State(state): State<Arc<AppState>>) -> Json<Value> {
    match state.cve_db.load_from_disk() {
        Ok(n) => Json(json!({ "ok": true, "loaded": n, "stats": state.cve_db.stats() })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn handle_setup_status(State(state): State<Arc<AppState>>) -> Json<Value> {
    let pg = state.setup_progress.lock().unwrap().clone();
    let st = gather_setup_status(
        &state.ollama,
        &state.cve_db,
        Some(&state.privacy),
        &pg,
        "rust",
        "Native Rust Engine",
    )
    .await;
    Json(json!(st))
}

#[derive(Deserialize, Default)]
struct SetupRunReq {
    #[serde(default)]
    install_ollama: Option<bool>,
    #[serde(default)]
    pull_models: Option<bool>,
    #[serde(default)]
    install_tor: Option<bool>,
}

async fn handle_setup_run(
    State(state): State<Arc<AppState>>,
    body: Option<Json<SetupRunReq>>,
) -> Json<Value> {
    if state.setup_running.swap(true, Ordering::SeqCst) {
        return Json(json!({
            "ok": true,
            "started": false,
            "message": "Setup is already running in background"
        }));
    }
    let req = body.map(|b| b.0).unwrap_or_default();
    let install_ollama = req.install_ollama.unwrap_or(true);
    let pull_models = req.pull_models.unwrap_or(true);
    let install_tor = req.install_tor.unwrap_or(false);

    let s_clone = Arc::clone(&state);
    tokio::spawn(async move {
        let res = run_setup(
            install_ollama,
            pull_models,
            install_tor,
            &s_clone.ollama,
            &s_clone.cve_db,
            Some(&s_clone.privacy),
            &s_clone.config.repo_dir,
            Arc::clone(&s_clone.setup_progress),
            "rust",
            "Native Rust Engine",
        )
        .await;
        match res {
            Ok(rep) => {
                *s_clone.setup_log.lock().unwrap() = rep.steps.clone();
                s_clone.append_output(format!(
                    "Prerequisite setup completed (cves={}, installed_models={})",
                    rep.status.cve_db_count,
                    rep.status.installed_models.len()
                ));
            }
            Err(e) => {
                *s_clone.setup_log.lock().unwrap() = vec![format!("Setup error: {e}")];
                s_clone.append_output(format!("Prerequisite setup error: {e}"));
            }
        }
        s_clone.setup_running.store(false, Ordering::SeqCst);
    });

    Json(json!({
        "ok": true,
        "started": true,
        "message": "Prerequisite setup started in background"
    }))
}

async fn handle_browser_state(State(state): State<Arc<AppState>>) -> Json<Value> {
    let st = state.browser.current_state();
    Json(json!({
        "ok": true,
        "state": st,
    }))
}

async fn handle_browser_action(
    State(state): State<Arc<AppState>>,
    Json(req): Json<BrowserActionReq>,
) -> Json<Value> {
    let pcfg = state.privacy.config();
    let is_clandestine = req.clandestine || pcfg.clandestine || pcfg.block_standard_wire;
    if is_clandestine {
        let mut clan_req = req;
        clan_req.clandestine = true;
        if let Err(e) = state
            .muxer
            .open_lane(MuxOpenReq {
                lane_id: "clandestine-tor".into(),
                kind: "secure_browser".into(),
                ..Default::default()
            })
            .await
        {
            return Json(json!({
                "ok": false,
                "error": format!("CLANDESTINE_FAIL_CLOSED: {e}"),
                "state": state.browser.current_state(),
            }));
        }
        match state
            .muxer
            .execute_action(MuxActionReq {
                lane_id: "clandestine-tor".into(),
                lanes: vec![],
                browser_req: clan_req,
            })
            .await
        {
            Ok(out) => {
                return Json(json!({
                    "ok": true,
                    "clandestine": true,
                    "results": out,
                }));
            }
            Err(e) => {
                return Json(json!({
                    "ok": false,
                    "error": e.to_string(),
                }));
            }
        }
    }
    match state.browser.execute_action(req).await {
        Ok((st, eval_out)) => {
            state.broadcast_event(json!({
                "type": "browser_state",
                "state": st,
            }));
            Json(json!({
                "ok": true,
                "state": st,
                "eval_result": eval_out,
            }))
        }
        Err(e) => {
            let mut st = state.browser.current_state();
            st.error = e.to_string();
            Json(json!({
                "ok": false,
                "error": e.to_string(),
                "state": st,
            }))
        }
    }
}

async fn handle_browser_screenshot(State(state): State<Arc<AppState>>) -> Response {
    let png = state.browser.current_screenshot_png();
    let mut headers = no_store_headers();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
    if png.is_empty() {
        return (StatusCode::NO_CONTENT, headers, Vec::<u8>::new()).into_response();
    }
    (StatusCode::OK, headers, png).into_response()
}

async fn handle_voice() -> Json<Value> {
    Json(json!({
        "ok": true,
        "engine": "browser-speech-api",
        "persona": "hione",
        "ready": true,
    }))
}

async fn handle_tts() -> Json<Value> {
    Json(json!({
        "ok": true,
        "mode": "client-web-speech",
        "message": "Using client SpeechSynthesis for instant zero-VRAM voice output",
    }))
}

#[derive(Deserialize, Default)]
struct PrivacyModeReq {
    clandestine: Option<bool>,
    no_history: Option<bool>,
    auto_tor: Option<bool>,
    routing_mode: Option<String>,
    proton_proxy: Option<String>,
    block_standard_wire: Option<bool>,
    custom_socks_proxy: Option<String>,
    i2p_http_addr: Option<String>,
    i2p_socks_addr: Option<String>,
    searxng_url: Option<String>,
    doh_provider: Option<String>,
    brave_api_key: Option<String>,
    tavily_api_key: Option<String>,
    serper_api_key: Option<String>,
}

async fn enriched_privacy_status(state: &AppState) -> Value {
    let mut val = json!(state.privacy.status().await);
    if let Some(obj) = val.as_object_mut() {
        obj.insert("usenet".into(), json!(state.usenet.public_config()));
    }
    val
}

async fn handle_privacy_status(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(enriched_privacy_status(&state).await)
}

async fn handle_privacy_mode(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PrivacyModeReq>,
) -> Json<Value> {
    state.privacy.update_extended_config(
        req.clandestine,
        req.no_history,
        req.auto_tor,
        req.routing_mode,
        req.proton_proxy,
        req.block_standard_wire,
        req.custom_socks_proxy,
        req.i2p_http_addr,
        req.i2p_socks_addr,
        req.searxng_url,
        req.doh_provider,
    );
    if req.brave_api_key.is_some() || req.tavily_api_key.is_some() || req.serper_api_key.is_some() {
        state.privacy.update_search_api_keys(
            req.brave_api_key,
            req.tavily_api_key,
            req.serper_api_key,
        );
    }
    let st = enriched_privacy_status(&state).await;
    state.broadcast_event(json!({ "type": "privacy_status", "status": st }));
    Json(st)
}

async fn handle_privacy_verify_exit(State(state): State<Arc<AppState>>) -> Json<Value> {
    match state.privacy.verify_anon_exit().await {
        Ok(v) => Json(v),
        Err(e) => Json(json!({
            "ok": false,
            "error": e.to_string(),
        })),
    }
}

async fn handle_privacy_rotate(State(state): State<Arc<AppState>>) -> Json<Value> {
    let nonce = state.privacy.rotate_tor_identity();
    let st = enriched_privacy_status(&state).await;
    state.broadcast_event(json!({ "type": "privacy_status", "status": st }));
    Json(json!({
        "ok": true,
        "isolation_nonce": nonce,
        "status": st,
    }))
}

async fn handle_privacy_heal(State(state): State<Arc<AppState>>) -> Json<Value> {
    match state.privacy.auto_heal_transport().await {
        Ok(heal) => {
            let st = enriched_privacy_status(&state).await;
            state.broadcast_event(json!({ "type": "privacy_status", "status": st }));
            Json(json!({
                "ok": heal.get("ok").and_then(|v| v.as_bool()).unwrap_or(false),
                "heal": heal,
                "status": st,
            }))
        }
        Err(e) => {
            let st = enriched_privacy_status(&state).await;
            Json(json!({
                "ok": false,
                "error": e.to_string(),
                "status": st,
            }))
        }
    }
}

async fn handle_privacy_usenet_get(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "usenet": state.usenet.public_config(),
        "usenet_presets": usenet_provider_presets(),
    }))
}

#[derive(Deserialize, Default)]
struct UsenetSaveReq {
    #[serde(default)]
    action: String,
    host: Option<String>,
    port: Option<u16>,
    use_tls: Option<bool>,
    username: Option<String>,
    password: Option<String>,
    route_via_anon: Option<bool>,
    indexer_url: Option<String>,
    indexer_api_key: Option<String>,
    clear_password: Option<bool>,
    clear_indexer_key: Option<bool>,
}

async fn handle_privacy_usenet_save(
    State(state): State<Arc<AppState>>,
    Json(req): Json<UsenetSaveReq>,
) -> Json<Value> {
    if req.action.eq_ignore_ascii_case("clear") {
        return match state.usenet.clear_config() {
            Ok(pub_cfg) => {
                let st = enriched_privacy_status(&state).await;
                Json(json!({ "ok": true, "usenet": pub_cfg, "status": st }))
            }
            Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
        };
    }
    let upd = UsenetConfigUpdate {
        host: req.host,
        port: req.port,
        use_tls: req.use_tls,
        username: req.username,
        password: req.password,
        route_via_anon: req.route_via_anon,
        indexer_url: req.indexer_url,
        indexer_api_key: req.indexer_api_key,
        clear_password: req.clear_password,
        clear_indexer_key: req.clear_indexer_key,
    };
    match state.usenet.update_config(upd) {
        Ok(pub_cfg) => {
            let st = enriched_privacy_status(&state).await;
            state.broadcast_event(json!({ "type": "privacy_status", "status": st }));
            Json(json!({ "ok": true, "usenet": pub_cfg, "status": st }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn handle_privacy_usenet_test(State(state): State<Arc<AppState>>) -> Json<Value> {
    match state.usenet.test_connection(&state.privacy).await {
        Ok(res) => Json(res),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

#[derive(Deserialize, Default)]
struct AnonDnsReq {
    #[serde(default)]
    domain: String,
    #[serde(default)]
    record_type: String,
    #[serde(default)]
    provider: String,
}

async fn handle_anon_dns(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AnonDnsReq>,
) -> Json<Value> {
    let rtype = if req.record_type.trim().is_empty() {
        "ALL"
    } else {
        req.record_type.trim()
    };
    let prov = if req.provider.trim().is_empty() {
        None
    } else {
        Some(req.provider.trim())
    };
    match anon_dns_lookup(&state.privacy, &req.domain, rtype, prov).await {
        Ok(v) => Json(v),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

#[derive(Deserialize, Default)]
struct AnonRdapReq {
    #[serde(default)]
    target: String,
}

async fn handle_anon_rdap(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AnonRdapReq>,
) -> Json<Value> {
    match anon_rdap_lookup(&state.privacy, &req.target).await {
        Ok(v) => Json(v),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

#[derive(Deserialize, Default)]
struct AnonProbeReq {
    #[serde(default)]
    url: String,
}

async fn handle_anon_probe(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AnonProbeReq>,
) -> Json<Value> {
    match anon_onion_probe(&state.privacy, &req.url).await {
        Ok(v) => Json(v),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

#[derive(Deserialize, Default)]
struct AnonCtReq {
    #[serde(default)]
    domain: String,
    limit: Option<usize>,
}

async fn handle_anon_ct(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AnonCtReq>,
) -> Json<Value> {
    let lim = req.limit.unwrap_or(60);
    match anon_ct_subdomains(&state.privacy, &req.domain, lim).await {
        Ok(v) => Json(v),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

#[derive(Deserialize, Default)]
struct AnonUsenetQueryReq {
    #[serde(default)]
    action: String,
    #[serde(default)]
    group: String,
    #[serde(default)]
    wildmat: String,
    #[serde(default)]
    query: String,
    #[serde(default)]
    article_id: String,
    #[serde(default)]
    category: String,
    scan_count: Option<usize>,
    limit: Option<usize>,
    headers_only: Option<bool>,
}

async fn handle_anon_usenet_query(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AnonUsenetQueryReq>,
) -> Json<Value> {
    let action = req.action.trim().to_ascii_lowercase();
    let lim = req.limit.unwrap_or(25);
    let scan = req.scan_count.unwrap_or(200);
    let res = match action.as_str() {
        "list_groups" | "groups" => state.usenet.list_groups(&state.privacy, &req.wildmat, lim).await,
        "group_info" | "group" => state.usenet.group_info(&state.privacy, &req.group).await,
        "search_headers" | "xover" => {
            state.usenet.search_headers(&state.privacy, &req.group, &req.query, scan, lim).await
        }
        "read_article" | "article" => {
            state.usenet.read_article(&state.privacy, &req.group, &req.article_id, req.headers_only.unwrap_or(false)).await
        }
        "indexer_search" | "newznab" => {
            state.usenet.indexer_search(&state.privacy, &req.query, &req.category, lim).await
        }
        "public_search" | "nzb_search" => state.usenet.public_search(&state.privacy, &req.query, lim).await,
        other => Err(stalwart_core::CoreError::Upstream(format!("Unknown Usenet query action '{other}'"))),
    };
    match res {
        Ok(v) => Json(v),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn handle_privacy_tor_install(State(state): State<Arc<AppState>>) -> Json<Value> {
    match state.privacy.install_tor_bundle().await {
        Ok(p) => Json(json!({
            "ok": true,
            "tor_bin_path": p.to_string_lossy(),
            "status": state.privacy.status().await,
        })),
        Err(e) => Json(json!({
            "ok": false,
            "error": e.to_string(),
            "status": state.privacy.status().await,
        })),
    }
}

async fn handle_privacy_tor_start(State(state): State<Arc<AppState>>) -> Json<Value> {
    match state.privacy.start_managed_tor().await {
        Ok(addr) => Json(json!({
            "ok": true,
            "tor_socks_addr": addr,
            "status": state.privacy.status().await,
        })),
        Err(e) => Json(json!({
            "ok": false,
            "error": e.to_string(),
            "status": state.privacy.status().await,
        })),
    }
}

async fn handle_privacy_tor_stop(State(state): State<Arc<AppState>>) -> Json<Value> {
    let stopped = state.privacy.stop_managed_tor();
    Json(json!({
        "ok": true,
        "stopped": stopped,
        "status": state.privacy.status().await,
    }))
}

async fn handle_privacy_wipe(State(state): State<Arc<AppState>>) -> Json<Value> {
    let lanes_wiped = state.muxer.wipe_all().await;
    state.browser.wipe_ephemeral().await;
    state.wipe_history();
    Json(json!({
        "ok": true,
        "lanes_wiped": lanes_wiped,
        "history_wiped": true,
        "status": state.privacy.status().await,
    }))
}

async fn handle_mux_status(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!(state.muxer.status().await))
}

async fn handle_mux_open_lane(
    State(state): State<Arc<AppState>>,
    Json(req): Json<MuxOpenReq>,
) -> Json<Value> {
    match state.muxer.open_lane(req).await {
        Ok(summary) => Json(json!({ "ok": true, "lane": summary, "status": state.muxer.status().await })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

#[derive(Deserialize, Default)]
struct MuxCloseReq {
    #[serde(default)]
    lane_id: String,
}

async fn handle_mux_close_lane(
    State(state): State<Arc<AppState>>,
    Json(req): Json<MuxCloseReq>,
) -> Json<Value> {
    let closed = state.muxer.close_lane(&req.lane_id).await;
    Json(json!({ "ok": true, "closed": closed, "status": state.muxer.status().await }))
}

async fn handle_mux_action(
    State(state): State<Arc<AppState>>,
    Json(req): Json<MuxActionReq>,
) -> Json<Value> {
    match state.muxer.execute_action(req).await {
        Ok(results) => Json(json!({ "ok": true, "results": results, "status": state.muxer.status().await })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

#[derive(Deserialize, Default)]
struct MuxShotQuery {
    #[serde(default)]
    lane: String,
}

async fn handle_mux_screenshot(
    State(state): State<Arc<AppState>>,
    Query(q): Query<MuxShotQuery>,
) -> Response {
    let png = state.muxer.screenshot_for(&q.lane).unwrap_or_default();
    let mut headers = no_store_headers();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
    if png.is_empty() {
        return (StatusCode::NO_CONTENT, headers, Vec::<u8>::new()).into_response();
    }
    (StatusCode::OK, headers, png).into_response()
}

async fn handle_mux_wipe(State(state): State<Arc<AppState>>) -> Json<Value> {
    let closed = state.muxer.wipe_all().await;
    Json(json!({ "ok": true, "lanes_wiped": closed, "status": state.muxer.status().await }))
}

async fn handle_orchestrator_state(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!(state.orchestrator.snapshot()))
}

async fn handle_orchestrator_start(
    State(state): State<Arc<AppState>>,
    Json(req): Json<OrchestratorStartReq>,
) -> Json<Value> {
    match state.orchestrator.start_goal(Arc::clone(&state), req).await {
        Ok(st) => Json(json!(st)),
        Err(e) => Json(json!({ "ok": false, "error": e })),
    }
}

async fn handle_orchestrator_approve(
    State(state): State<Arc<AppState>>,
    Json(req): Json<OrchestratorApproveReq>,
) -> Json<Value> {
    let st = state.orchestrator.approve_and_resume(Arc::clone(&state), req).await;
    Json(json!(st))
}

async fn handle_orchestrator_subagent(
    State(state): State<Arc<AppState>>,
    Json(req): Json<OrchestratorSubagentReq>,
) -> Json<Value> {
    if req.action.eq_ignore_ascii_case("message") {
        let msg = state.orchestrator.post_subagent_message(
            &state,
            if req.from.is_empty() { "operator" } else { &req.from },
            &req.id,
            &req.message,
        );
        return Json(json!({ "ok": true, "message": msg, "state": state.orchestrator.snapshot() }));
    }
    let rec = state
        .orchestrator
        .spawn_subagent(Arc::clone(&state), req.role, req.prompt, req.model, req.lane_id)
        .await;
    Json(json!({ "ok": true, "subagent": rec, "state": state.orchestrator.snapshot() }))
}

async fn handle_orchestrator_stop(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!(state.orchestrator.stop(&state)))
}

async fn handle_self_improve_get(State(state): State<Arc<AppState>>) -> Json<Value> {
    let gaming = state.gamemode.is_active();
    let si = state.evolution.snapshot(gaming);
    Json(json!({ "ok": true, "self_improve": si.clone(), "state": si }))
}

#[derive(Deserialize, Default)]
struct SelfImproveReq {
    #[serde(default)]
    action: String,
    #[serde(default)]
    topic: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    verification: String,
    #[serde(default)]
    files: Vec<String>,
    #[serde(default)]
    rules: Vec<String>,
    #[serde(default)]
    skill_id: Option<String>,
}

async fn handle_self_improve_post(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SelfImproveReq>,
) -> Json<Value> {
    let act = req.action.trim().to_ascii_lowercase();
    match act.as_str() {
        "pause" => {
            state.evolution.set_paused(true);
        }
        "resume" => {
            state.evolution.set_paused(false);
        }
        "focus" => {
            state.evolution.set_focus(&req.topic);
            let wd = state.runtime.lock().unwrap().work_dir.clone();
            state.evolution.step_once(&wd);
        }
        "shadow" => {
            let title = if req.title.trim().is_empty() {
                if req.topic.trim().is_empty() {
                    "Shadowed Engineering Epoch".to_string()
                } else {
                    req.topic.trim().to_string()
                }
            } else {
                req.title.trim().to_string()
            };
            let summary = if req.summary.trim().is_empty() {
                "Verified update recorded by evolution shadow engine.".to_string()
            } else {
                req.summary.trim().to_string()
            };
            let verification = if req.verification.trim().is_empty() {
                "validate_ui.py + cargo test --workspace".to_string()
            } else {
                req.verification.trim().to_string()
            };
            state.evolution.record_shadow_epoch(
                &title,
                &summary,
                &req.files,
                &verification,
                &req.rules,
                req.skill_id.as_deref(),
            );
        }
        "verify" => {
            let wd = state.runtime.lock().unwrap().work_dir.clone();
            let script = wd.join("tools").join("safe_self_modify.ps1");
            let script_str = script.to_string_lossy().to_string();
            let wd_str = wd.to_string_lossy().to_string();
            let (verify_ok, verify_out) = if script.is_file() {
                match run_hidden_command(
                    "powershell.exe",
                    &[
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        &script_str,
                        "-Mode",
                        "verify",
                        "-RepoRoot",
                        &wd_str,
                    ],
                    Some(&wd),
                    std::time::Duration::from_secs(180),
                )
                .await
                {
                    Ok((ok, out)) => (ok, out),
                    Err(e) => (false, format!("Verify gate error: {e}")),
                }
            } else {
                (false, format!("Verify script not found: {}", script.display()))
            };
            state.evolution.record_shadow_epoch(
                if verify_ok {
                    "Safety Gate Verification Passed"
                } else {
                    "Safety Gate Verification Failed"
                },
                "Executed UI validation (tools/validate_ui.py) and Rust workspace suite (cargo test --workspace).",
                &["tools/validate_ui.py".into(), "tools/safe_self_modify.ps1".into()],
                &verify_out.chars().take(360).collect::<String>(),
                &["Never deploy live without passing UI validation and cargo test --workspace".into()],
                Some("corset-self-evolution"),
            );
            let si = state.evolution.snapshot(state.gamemode.is_active());
            state.broadcast_event(json!({ "type": "self_improve", "state": si }));
            return Json(json!({
                "ok": verify_ok,
                "verify_ok": verify_ok,
                "verify_output": verify_out,
                "self_improve": si.clone(),
                "state": si,
            }));
        }
        "discover" | "osint" => {
            let (_models, ollama_ok) = state.build_corset_models().await;
            let pstat = state.privacy.status().await;
            let wx = state.weather.get_weather().await;
            let loc = if wx.beaconfix_active {
                format!("BeaconFix {} ±{:.0}m", wx.location, wx.accuracy_m)
            } else {
                wx.location.clone()
            };
            state.evolution.discover_local_services(
                ollama_ok,
                pstat.tor_running,
                &pstat.tor_socks_addr,
                &pstat.proton_vpn.adapter_name,
                &loc,
            );
        }
        _ => {
            let wd = state.runtime.lock().unwrap().work_dir.clone();
            state.evolution.step_once(&wd);
        }
    }
    let si = state.evolution.snapshot(state.gamemode.is_active());
    state.broadcast_event(json!({ "type": "self_improve", "state": si }));
    Json(json!({ "ok": true, "self_improve": si.clone(), "state": si }))
}

async fn handle_workspace_pick() -> Json<Value> {
    #[cfg(not(windows))]
    {
        return Json(json!({ "ok": false, "error": "Folder dialog requires Windows" }));
    }
    #[cfg(windows)]
    {
        let ps = r#"
Add-Type -AssemblyName System.Windows.Forms
$f = New-Object System.Windows.Forms.Form
$f.TopMost = $true
$f.StartPosition = 'CenterScreen'
$dlg = New-Object System.Windows.Forms.FolderBrowserDialog
$dlg.Description = 'Select Project Folder for Stalwart Corset'
$dlg.ShowNewFolderButton = $true
if ($dlg.ShowDialog($f) -eq [System.Windows.Forms.DialogResult]::OK) {
  $p = $dlg.SelectedPath
  [PSCustomObject]@{ ok = $true; path = $p; name = (Split-Path $p -Leaf) } | ConvertTo-Json -Compress
} else {
  [PSCustomObject]@{ ok = $false; canceled = $true } | ConvertTo-Json -Compress
}
"#;
        let enc = encode_ps_utf16_b64(ps);
        match run_hidden_command(
            "powershell.exe",
            &["-NoProfile", "-STA", "-NonInteractive", "-EncodedCommand", &enc],
            None,
            Duration::from_secs(120),
        )
        .await
        {
            Ok((true, raw)) => {
                if let Ok(v) = serde_json::from_str::<Value>(raw.trim()) {
                    return Json(v);
                }
                Json(json!({ "ok": false, "error": raw }))
            }
            Ok((false, err)) => Json(json!({ "ok": false, "error": err })),
            Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
        }
    }
}

async fn handle_self_tasks_get(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(state.selftasks.snapshot())
}

async fn handle_self_tasks_post(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateSelfTaskReq>,
) -> Json<Value> {
    let run_now = req.run_immediately;
    match state.selftasks.create_task(req) {
        Ok(task) => {
            let tid = task.id.clone();
            state.broadcast_event(json!({
                "type": "self_tasks_updated",
                "tasks": state.selftasks.list_tasks(),
            }));
            if run_now {
                let _ = state.selftasks.start_task(Arc::clone(&state), tid);
            }
            Json(json!({ "ok": true, "task": task, "tasks": state.selftasks.list_tasks() }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e })),
    }
}

async fn handle_self_tasks_action(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SelfTaskActionReq>,
) -> Json<Value> {
    let act = req.action.trim().to_ascii_lowercase();
    match act.as_str() {
        "start" => match state.selftasks.start_task(Arc::clone(&state), req.id.clone()) {
            Ok(t) => Json(json!({ "ok": true, "task": t, "tasks": state.selftasks.list_tasks() })),
            Err(e) => Json(json!({ "ok": false, "error": e })),
        },
        "stop" => {
            let ok = state.selftasks.stop_task(&req.id);
            state.broadcast_event(json!({ "type": "self_tasks_updated", "tasks": state.selftasks.list_tasks() }));
            Json(json!({ "ok": ok, "tasks": state.selftasks.list_tasks() }))
        }
        "delete" => {
            let ok = state.selftasks.delete_task(&req.id);
            state.broadcast_event(json!({ "type": "self_tasks_updated", "tasks": state.selftasks.list_tasks() }));
            Json(json!({ "ok": ok, "tasks": state.selftasks.list_tasks() }))
        }
        "capture" => {
            let mode = if req.mode.trim().is_empty() { "window" } else { req.mode.trim() };
            match capture_window_png(&req.title, mode).await {
                Ok((png, wtitle, w, h)) => {
                    let meta = state.selftasks.record_vision(&req.id, &wtitle, w, h, png);
                    state.broadcast_event(json!({ "type": "vision_frame", "meta": meta.clone() }));
                    Json(json!({ "ok": true, "meta": meta }))
                }
                Err(e) => Json(json!({ "ok": false, "error": e })),
            }
        }
        "send_input" => {
            match send_window_input_win32(&req.title, &req.keys, req.click_x, req.click_y, req.hold_ms.unwrap_or(60)).await {
                Ok(msg) => {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    let meta = match capture_window_png(&req.title, "window").await {
                        Ok((png, wtitle, w, h)) => {
                            let m = state.selftasks.record_vision(&req.id, &wtitle, w, h, png);
                            state.broadcast_event(json!({ "type": "vision_frame", "meta": m.clone() }));
                            Some(m)
                        }
                        Err(_) => None,
                    };
                    Json(json!({ "ok": true, "result": msg, "meta": meta }))
                }
                Err(e) => Json(json!({ "ok": false, "error": e })),
            }
        }
        other => Json(json!({ "ok": false, "error": format!("Unknown action '{other}'") })),
    }
}

#[derive(Deserialize, Default)]
struct VisionQuery {
    #[serde(default)]
    task_id: String,
    #[serde(default)]
    live: Option<String>,
    #[serde(default)]
    title: String,
    #[serde(default)]
    mode: String,
}

async fn handle_self_tasks_vision(
    State(state): State<Arc<AppState>>,
    Query(q): Query<VisionQuery>,
) -> Response {
    let want_live = matches!(
        q.live.as_deref().map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes")
    );
    let mut png = if want_live {
        let mode = if q.mode.trim().is_empty() { "window" } else { q.mode.trim() };
        match capture_window_png(&q.title, mode).await {
            Ok((bytes, wtitle, w, h)) => {
                let _ = state.selftasks.record_vision(&q.task_id, &wtitle, w, h, bytes.clone());
                bytes
            }
            Err(_) => Vec::new(),
        }
    } else {
        state.selftasks.latest_vision_png(&q.task_id)
    };
    if png.is_empty() {
        png = state.selftasks.latest_vision_png(&q.task_id);
    }
    let mut headers = no_store_headers();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
    if png.is_empty() {
        return (StatusCode::NO_CONTENT, headers, Vec::<u8>::new()).into_response();
    }
    (StatusCode::OK, headers, png).into_response()
}

async fn handle_tools_get(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "tools": state.selftasks.list_tools(),
    }))
}

#[derive(Deserialize, Default)]
struct ToolDeleteReq {
    #[serde(default)]
    id: String,
}

async fn handle_tools_delete(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ToolDeleteReq>,
) -> Json<Value> {
    let ok = state.selftasks.remove_tool(&req.id);
    state.broadcast_event(json!({ "type": "agent_tools_updated", "tools": state.selftasks.list_tools() }));
    Json(json!({ "ok": ok, "tools": state.selftasks.list_tools() }))
}

#[derive(Deserialize, Default)]
struct ToolsSyncReq {
    #[serde(default)]
    dirs: Vec<String>,
    #[serde(default)]
    manifest_path: Option<String>,
}

async fn handle_tools_sync(
    State(state): State<Arc<AppState>>,
    body: Option<Json<ToolsSyncReq>>,
) -> Json<Value> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let dirs: Vec<std::path::PathBuf> = if req.dirs.is_empty() {
        state.selftasks.default_toolset_scan_dirs()
    } else {
        req.dirs.into_iter().map(|s| std::path::PathBuf::from(s.trim())).collect()
    };
    let manifest = req
        .manifest_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from);
    let (synced, total) = state.selftasks.sync_toolset_dirs(&dirs, manifest.as_deref());
    let tools = state.selftasks.list_tools();
    if synced > 0 {
        state.broadcast_event(json!({ "type": "agent_tools_updated", "tools": tools.clone() }));
    }
    Json(json!({
        "ok": true,
        "synced": synced,
        "total": total,
        "tools": tools,
    }))
}

fn build_skills_payload(state: &AppState) -> (Vec<CorsetSkill>, Value) {
    let ds = state.runtime.lock().unwrap().persisted.disabled_skills.clone();
    let skills = discover_skills(&state.config.repo_dir, &ds);
    let mut counts: HashMap<String, usize> = HashMap::new();
    for s in &skills {
        let key = if s.source.trim().is_empty() {
            "stalwart".to_string()
        } else {
            s.source.trim().to_string()
        };
        *counts.entry(key).or_insert(0) += 1;
    }
    (skills, json!(counts))
}

async fn handle_skills_get(State(state): State<Arc<AppState>>) -> Json<Value> {
    let (skills, counts) = build_skills_payload(&state);
    let skills_dir = state
        .config
        .repo_dir
        .join("skills")
        .to_string_lossy()
        .replace('\\', "/");
    Json(json!({
        "ok": true,
        "skills": skills,
        "counts": counts,
        "skills_dir": skills_dir.strip_prefix("//?/").unwrap_or(&skills_dir),
    }))
}

#[derive(Deserialize, Default)]
struct SkillReadQuery {
    #[serde(default)]
    id: String,
}

async fn handle_skills_read(
    State(state): State<Arc<AppState>>,
    Query(q): Query<SkillReadQuery>,
) -> Json<Value> {
    match read_skill_markdown(&state.config.repo_dir, &q.id) {
        Ok(content) => {
            let (skills, _) = build_skills_payload(&state);
            let skill = skills.into_iter().find(|s| s.id == q.id.trim());
            Json(json!({ "ok": true, "skill": skill, "content": content }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e })),
    }
}

#[derive(Deserialize, Default)]
struct SkillsImportReq {
    #[serde(default)]
    sources: Vec<String>,
    #[serde(default)]
    custom_dir: Option<String>,
}

async fn handle_skills_import(
    State(state): State<Arc<AppState>>,
    body: Option<Json<SkillsImportReq>>,
) -> Json<Value> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let custom_pb = req
        .custom_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from);
    let dest = state.config.repo_dir.join("skills");
    match import_external_skills(&dest, &req.sources, custom_pb.as_deref()) {
        Ok(report) => {
            let (skills, counts) = build_skills_payload(&state);
            state.broadcast_event(json!({
                "type": "skills_updated",
                "skills": skills,
                "counts": counts,
            }));
            Json(json!({
                "ok": true,
                "report": report,
                "skills": skills,
                "counts": counts,
            }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e })),
    }
}

#[derive(Deserialize, Default)]
struct SkillToggleReq {
    #[serde(default)]
    id: String,
    #[serde(default)]
    enabled: bool,
}

async fn handle_skills_toggle(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SkillToggleReq>,
) -> Json<Value> {
    let id = req.id.trim().to_string();
    if id.is_empty() {
        return Json(json!({ "ok": false, "error": "Skill id required" }));
    }
    {
        let mut rt = state.runtime.lock().unwrap();
        if req.enabled {
            rt.persisted.disabled_skills.remove(&id);
        } else {
            rt.persisted.disabled_skills.insert(id, true);
        }
        let _ = state.store.save_corset_state(&rt.persisted);
    }
    let (skills, counts) = build_skills_payload(&state);
    state.broadcast_event(json!({ "type": "skills_updated", "skills": skills, "counts": counts }));
    Json(json!({ "ok": true, "skills": skills, "counts": counts }))
}

#[derive(Deserialize, Default)]
struct SkillCreateReq {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    content: String,
}

async fn handle_skills_create(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SkillCreateReq>,
) -> Json<Value> {
    match save_managed_skill(
        &state.config.repo_dir,
        &req.id,
        &req.name,
        &req.description,
        &req.content,
    ) {
        Ok(skill) => {
            let (skills, counts) = build_skills_payload(&state);
            state.broadcast_event(json!({ "type": "skills_updated", "skills": skills, "counts": counts }));
            Json(json!({ "ok": true, "skill": skill, "skills": skills, "counts": counts }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e })),
    }
}

#[derive(Deserialize, Default)]
struct SkillDeleteReq {
    #[serde(default)]
    id: String,
}

async fn handle_skills_delete(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SkillDeleteReq>,
) -> Json<Value> {
    match delete_managed_skill(&state.config.repo_dir, &req.id) {
        Ok(deleted) => {
            let (skills, counts) = build_skills_payload(&state);
            state.broadcast_event(json!({ "type": "skills_updated", "skills": skills, "counts": counts }));
            Json(json!({ "ok": deleted, "skills": skills, "counts": counts }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e })),
    }
}

#[derive(Deserialize, Default)]
struct UpdaterSettingsReq {
    #[serde(default)]
    feed_url: Option<String>,
    #[serde(default)]
    channel: Option<String>,
    #[serde(default)]
    auto_check: Option<bool>,
}

async fn handle_updater_status(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "version": STALWART_VERSION,
        "updater": state.updater.status_snapshot(),
    }))
}

async fn handle_updater_settings(
    State(state): State<Arc<AppState>>,
    Json(req): Json<UpdaterSettingsReq>,
) -> Json<Value> {
    match state
        .updater
        .update_settings(req.feed_url, req.channel, req.auto_check)
    {
        Ok(updater) => {
            state.broadcast_event(json!({ "type": "updater_status", "updater": updater }));
            Json(json!({ "ok": true, "updater": updater }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e })),
    }
}

async fn handle_updater_check(
    State(state): State<Arc<AppState>>,
    req_opt: Option<Json<UpdaterSettingsReq>>,
) -> Json<Value> {
    if let Some(Json(req)) = req_opt {
        if let Err(e) = state
            .updater
            .update_settings(req.feed_url, req.channel, req.auto_check)
        {
            return Json(json!({ "ok": false, "error": e }));
        }
    }
    match state.updater.check_now().await {
        Ok(updater) => {
            state.broadcast_event(json!({ "type": "updater_status", "updater": updater }));
            Json(json!({ "ok": true, "updater": updater }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e, "updater": state.updater.status_snapshot() })),
    }
}

async fn handle_updater_install(State(state): State<Arc<AppState>>) -> Json<Value> {
    let work_dir = state.runtime.lock().unwrap().work_dir.clone();
    let ui_dir = state.config.ui_dir.clone();
    let port = state.config.port;
    match state
        .updater
        .download_and_launch_helper(port, &ui_dir, &work_dir)
        .await
    {
        Ok(updater) => {
            state.broadcast_event(json!({ "type": "updater_status", "updater": updater }));
            // Exit shortly after response flushes so stalwart-updater.exe can swap the unlocked binary.
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(450)).await;
                std::process::exit(0);
            });
            Json(json!({
                "ok": true,
                "restarting": true,
                "updater": updater,
            }))
        }
        Err(e) => Json(json!({
            "ok": false,
            "error": e,
            "updater": state.updater.status_snapshot(),
        })),
    }
}

async fn handle_updater_launch_gui(State(state): State<Arc<AppState>>) -> Json<Value> {
    match launch_standalone_updater(&state.config.repo_dir) {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })),
        Err(e) => Json(json!({ "ok": false, "error": e })),
    }
}

#[cfg(test)]
mod tests {
    use super::parse_google_news_rss;

    #[test]
    fn test_parse_google_news_rss_extracts_items() {
        let sample = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
  <item>
    <title><![CDATA[Grid upgrade &amp; storm prep underway]]></title>
    <link>https://news.example.com/grid</link>
    <pubDate>Wed, 09 Dec 2026 12:00:00 GMT</pubDate>
    <source url="https://news.example.com">Local Herald</source>
  </item>
  <item>
    <title>Transit alert issued for downtown</title>
    <link>https://news.example.com/transit</link>
    <pubDate>Wed, 09 Dec 2026 11:15:00 GMT</pubDate>
    <source>Metro Wire</source>
  </item>
</channel></rss>"#;
        let parsed = parse_google_news_rss(sample, 5);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0]["title"], "Grid upgrade & storm prep underway");
        assert_eq!(parsed[0]["source"], "Local Herald");
        assert_eq!(parsed[1]["link"], "https://news.example.com/transit");
    }
}
