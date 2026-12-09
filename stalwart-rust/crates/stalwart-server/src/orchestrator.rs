use crate::state::AppState;
use crate::tools::{build_agent_system_prompt, execute_agent_tool, extract_tool_calls};
use chrono::Local;
use serde::{Deserialize, Serialize};
use serde_json::json;
use stalwart_core::{ChatMessage, DEFAULT_NUM_CTX};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OrchestratorPhase {
    Idle,
    Planning,
    AwaitingApproval,
    Executing,
    Reviewing,
    Complete,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrchestratorStep {
    pub id: usize,
    pub title: String,
    pub status: String, // "pending" | "in_progress" | "done" | "skipped" | "failed"
    #[serde(default)]
    pub assigned_role: String,
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubagentRecord {
    pub id: String,
    pub role: String,
    pub model: String,
    pub lane_id: String,
    pub state: String, // "running" | "idle" | "done" | "failed"
    pub prompt: String,
    pub output: String,
    pub started_at: String,
    pub finished_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubagentMessage {
    pub id: usize,
    pub from: String,
    pub to: String,
    pub content: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrchestratorState {
    pub ok: bool,
    pub run_id: String,
    pub goal: String,
    pub phase: OrchestratorPhase,
    pub focus: String,
    pub plan_summary: String,
    pub replan_if: String,
    pub require_approval: bool,
    pub clandestine: bool,
    pub review_cycle: u32,
    pub max_review_cycles: u32,
    pub steps: Vec<OrchestratorStep>,
    pub subagents: Vec<SubagentRecord>,
    pub messages: Vec<SubagentMessage>,
    pub planner_notes: Vec<String>,
    pub final_answer: String,
    pub error: String,
    pub updated_at: String,
}

impl Default for OrchestratorState {
    fn default() -> Self {
        Self {
            ok: true,
            run_id: String::new(),
            goal: String::new(),
            phase: OrchestratorPhase::Idle,
            focus: "Ready for orchestrated goal".into(),
            plan_summary: String::new(),
            replan_if: String::new(),
            require_approval: false,
            clandestine: false,
            review_cycle: 0,
            max_review_cycles: 3,
            steps: Vec::new(),
            subagents: Vec::new(),
            messages: Vec::new(),
            planner_notes: Vec::new(),
            final_answer: String::new(),
            error: String::new(),
            updated_at: String::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct OrchestratorStartReq {
    #[serde(default)]
    pub goal: String,
    #[serde(default)]
    pub require_approval: bool,
    #[serde(default)]
    pub clandestine: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct OrchestratorApproveReq {
    #[serde(default)]
    pub approved: bool,
    #[serde(default)]
    pub feedback: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct OrchestratorSubagentReq {
    #[serde(default)]
    pub action: String, // "spawn" | "message"
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub prompt: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub lane_id: String,
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Deserialize)]
struct PlanJson {
    #[serde(default)]
    summary: String,
    #[serde(default)]
    replan_if: String,
    #[serde(default)]
    steps: Vec<PlanStepInput>,
}

#[derive(Debug, Deserialize)]
struct PlanStepInput {
    title: String,
    #[serde(default)]
    assigned_role: String,
}

pub struct OrchestratorEngine {
    state: Mutex<OrchestratorState>,
    cancel_tx: Mutex<Option<watch::Sender<bool>>>,
    seq: std::sync::atomic::AtomicUsize,
}

impl OrchestratorEngine {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(OrchestratorState::default()),
            cancel_tx: Mutex::new(None),
            seq: std::sync::atomic::AtomicUsize::new(1),
        })
    }

    pub fn snapshot(&self) -> OrchestratorState {
        self.state.lock().expect("orch lock").clone()
    }

    pub fn set_focus(&self, app: Option<&AppState>, focus: &str) {
        let now = Local::now().format("%H:%M:%S").to_string();
        let st = {
            let mut g = self.state.lock().expect("orch lock");
            g.focus = focus.to_string();
            g.updated_at = now;
            g.clone()
        };
        if let Some(a) = app {
            a.broadcast_event(json!({ "type": "orchestrator_focus", "focus": st.focus, "state": st }));
        }
    }

    pub fn update_steps(&self, app: Option<&AppState>, steps: Vec<OrchestratorStep>) {
        let now = Local::now().format("%H:%M:%S").to_string();
        let st = {
            let mut g = self.state.lock().expect("orch lock");
            g.steps = steps;
            g.updated_at = now;
            g.clone()
        };
        if let Some(a) = app {
            a.broadcast_event(json!({ "type": "orchestrator_steps", "steps": st.steps, "state": st }));
        }
    }

    pub fn stop(&self, app: &AppState) -> OrchestratorState {
        if let Some(tx) = self.cancel_tx.lock().expect("orch cancel lock").take() {
            let _ = tx.send(true);
        }
        let now = Local::now().format("%H:%M:%S").to_string();
        let st = {
            let mut g = self.state.lock().expect("orch lock");
            if matches!(
                g.phase,
                OrchestratorPhase::Planning | OrchestratorPhase::AwaitingApproval | OrchestratorPhase::Executing | OrchestratorPhase::Reviewing
            ) {
                g.phase = OrchestratorPhase::Failed;
                g.focus = "Stopped by operator".into();
                g.error = "Stopped by operator".into();
            }
            for s in &mut g.subagents {
                if s.state == "running" {
                    s.state = "failed".into();
                    s.finished_at = now.clone();
                }
            }
            g.updated_at = now;
            g.clone()
        };
        app.broadcast_event(json!({ "type": "orchestrator_state", "state": st }));
        st
    }

    fn emit(&self, app: &AppState) {
        let st = self.snapshot();
        app.broadcast_event(json!({ "type": "orchestrator_state", "state": st }));
    }

    pub async fn start_goal(
        self: &Arc<Self>,
        app: Arc<AppState>,
        req: OrchestratorStartReq,
    ) -> Result<OrchestratorState, String> {
        let goal = req.goal.trim().to_string();
        if goal.is_empty() {
            return Err("goal is required".into());
        }
        if let Some(tx) = self.cancel_tx.lock().expect("orch cancel lock").take() {
            let _ = tx.send(true);
        }
        let (tx, rx) = watch::channel(false);
        *self.cancel_tx.lock().expect("orch cancel lock") = Some(tx);

        let seq = self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let run_id = format!("orch-{seq}");
        let now = Local::now().format("%H:%M:%S").to_string();
        let clandestine = req.clandestine || app.privacy.config().clandestine || stalwart_core::is_clandestine_intent(&goal);

        let st = {
            let mut g = self.state.lock().expect("orch lock");
            *g = OrchestratorState {
                ok: true,
                run_id: run_id.clone(),
                goal: goal.clone(),
                phase: OrchestratorPhase::Planning,
                focus: "Planner investigating codebase, CVE posture, and requirements".into(),
                plan_summary: String::new(),
                replan_if: String::new(),
                require_approval: req.require_approval,
                clandestine,
                review_cycle: 0,
                max_review_cycles: 3,
                steps: Vec::new(),
                subagents: Vec::new(),
                messages: Vec::new(),
                planner_notes: vec![format!("[{now}] Planner started for goal")],
                final_answer: String::new(),
                error: String::new(),
                updated_at: now,
            };
            g.clone()
        };
        self.emit(&app);

        let orch_clone = Arc::clone(self);
        tokio::spawn(async move {
            orch_clone.run_lifecycle(app, rx).await;
        });

        Ok(st)
    }

    pub async fn approve_and_resume(
        self: &Arc<Self>,
        app: Arc<AppState>,
        req: OrchestratorApproveReq,
    ) -> OrchestratorState {
        let (_, rx) = watch::channel(false);
        let (tx_new, rx_new) = watch::channel(false);
        drop(rx);
        {
            if let Some(prev) = self.cancel_tx.lock().expect("orch cancel lock").replace(tx_new) {
                let _ = prev.send(true);
            }
        }
        let now = Local::now().format("%H:%M:%S").to_string();
        let should_run = {
            let mut g = self.state.lock().expect("orch lock");
            if !req.approved {
                g.phase = OrchestratorPhase::Planning;
                g.focus = "Re-planning with operator feedback".into();
                if !req.feedback.trim().is_empty() {
                    g.planner_notes.push(format!("[{now}] Operator feedback: {}", req.feedback.trim()));
                }
            } else {
                g.phase = OrchestratorPhase::Executing;
                g.focus = "Executing approved steps with parallel subagents".into();
            }
            g.updated_at = now;
            true
        };
        self.emit(&app);
        if should_run {
            let orch_clone = Arc::clone(self);
            tokio::spawn(async move {
                orch_clone.run_lifecycle(app, rx_new).await;
            });
        }
        self.snapshot()
    }

    pub async fn spawn_subagent(
        self: &Arc<Self>,
        app: Arc<AppState>,
        role: String,
        prompt: String,
        model_hint: String,
        lane_id: String,
    ) -> SubagentRecord {
        let seq = self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let id = format!("sub-{seq}");
        let model = if model_hint.trim().is_empty() || model_hint.eq_ignore_ascii_case("inherit") {
            app.ollama.fast_model.clone()
        } else if model_hint.eq_ignore_ascii_case("heavy") || model_hint.eq_ignore_ascii_case("pro") {
            app.ollama.heavy_model.clone()
        } else {
            model_hint
        };
        let now = Local::now().format("%H:%M:%S").to_string();
        let rec = SubagentRecord {
            id: id.clone(),
            role: if role.trim().is_empty() { "Subagent Worker".into() } else { role.trim().to_string() },
            model: model.clone(),
            lane_id: lane_id.clone(),
            state: "running".into(),
            prompt: prompt.clone(),
            output: String::new(),
            started_at: now.clone(),
            finished_at: String::new(),
        };
        let clandestine = {
            let mut g = self.state.lock().expect("orch lock");
            g.subagents.push(rec.clone());
            g.updated_at = now;
            g.clandestine
        };
        app.broadcast_event(json!({ "type": "subagent_update", "subagent": rec }));

        let orch = Arc::clone(self);
        let app_c = Arc::clone(&app);
        let id_c = id.clone();
        let lane_c = lane_id.clone();
        tokio::spawn(async move {
            let out = orch
                .run_model_worker(&app_c, &model, &prompt, "Full access", clandestine, &lane_c, true)
                .await;
            let done_at = Local::now().format("%H:%M:%S").to_string();
            let updated = {
                let mut g = orch.state.lock().expect("orch lock");
                let mut found = None;
                if let Some(s) = g.subagents.iter_mut().find(|s| s.id == id_c) {
                    s.state = if out.starts_with("Error:") { "failed".into() } else { "done".into() };
                    s.output = out.chars().take(4000).collect();
                    s.finished_at = done_at.clone();
                    found = Some(s.clone());
                }
                g.updated_at = done_at;
                found
            };
            if let Some(u) = updated {
                app_c.broadcast_event(json!({ "type": "subagent_update", "subagent": u }));
            }
        });

        rec
    }

    pub fn post_subagent_message(
        &self,
        app: &AppState,
        from: &str,
        to: &str,
        content: &str,
    ) -> SubagentMessage {
        let seq = self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let msg = SubagentMessage {
            id: seq,
            from: from.to_string(),
            to: to.to_string(),
            content: content.to_string(),
            timestamp: Local::now().format("%H:%M:%S").to_string(),
        };
        {
            let mut g = self.state.lock().expect("orch lock");
            g.messages.push(msg.clone());
            if g.messages.len() > 80 {
                let excess = g.messages.len() - 80;
                g.messages.drain(..excess);
            }
        }
        app.broadcast_event(json!({ "type": "subagent_message", "message": msg }));
        msg
    }

    async fn run_lifecycle(self: Arc<Self>, app: Arc<AppState>, cancel: watch::Receiver<bool>) {
        loop {
            if *cancel.borrow() {
                break;
            }
            let (phase, goal, clandestine, require_approval) = {
                let g = self.state.lock().expect("orch lock");
                (g.phase.clone(), g.goal.clone(), g.clandestine, g.require_approval)
            };

            match phase {
                OrchestratorPhase::Planning => {
                    self.set_focus(Some(&app), "Planning model analyzing goal & drafting checklist");
                    let plan_prompt = format!(
                        "You are the Antigravity Planning Model.\nGoal: {goal}\n\n\
                         Read or verify relevant workspace facts cleanly, then output ONLY a JSON block in this exact schema:\n\
                         {{\"summary\":\"concise plan summary\",\"replan_if\":\"what failure triggers re-plan\",\"steps\":[{{\"title\":\"2-6 word imperative step\",\"assigned_role\":\"Planner|Executor|Researcher|Security Auditor\"}}]}}"
                    );
                    let planner_model = app.ollama.heavy_model.clone();
                    let raw = self
                        .run_model_worker(&app, &planner_model, &plan_prompt, "Read-only", clandestine, "", false)
                        .await;
                    let parsed = parse_plan_json(&raw, &goal);
                    let now = Local::now().format("%H:%M:%S").to_string();
                    {
                        let mut g = self.state.lock().expect("orch lock");
                        g.plan_summary = parsed.0;
                        g.replan_if = parsed.1;
                        g.steps = parsed.2;
                        let step_cnt = g.steps.len();
                        g.planner_notes.push(format!("[{now}] Plan ready ({step_cnt} steps)"));
                        g.phase = if require_approval {
                            OrchestratorPhase::AwaitingApproval
                        } else {
                            OrchestratorPhase::Executing
                        };
                        g.focus = if require_approval {
                            "Awaiting operator approval to execute plan".into()
                        } else {
                            "Handed off plan to Execution model".into()
                        };
                        g.updated_at = now;
                    }
                    self.emit(&app);
                    if require_approval {
                        break;
                    }
                }
                OrchestratorPhase::Executing => {
                    let steps = {
                        let g = self.state.lock().expect("orch lock");
                        g.steps.clone()
                    };
                    if steps.is_empty() {
                        self.finish_complete(&app, "No executable steps in plan.");
                        break;
                    }

                    // Fan out independent steps as parallel subagents (up to 3 concurrent waves)
                    let mut wave_outputs = Vec::new();
                    for (idx, step) in steps.iter().enumerate() {
                        if *cancel.borrow() {
                            return;
                        }
                        self.mark_step_status(&app, idx, "in_progress", "");
                        self.set_focus(Some(&app), &format!("Executing: {}", step.title));

                        let role = if step.assigned_role.trim().is_empty() {
                            "Execution Worker".into()
                        } else {
                            step.assigned_role.clone()
                        };
                        let worker_prompt = format!(
                            "Orchestrator Goal: {goal}\nAssigned Step ({}/{}): {}\nRole: {role}\n\
                             Execute this step thoroughly using tools when needed, verify your work, and report exact observed evidence cleanly.",
                            idx + 1,
                            steps.len(),
                            step.title
                        );
                        let sub = self
                            .spawn_subagent(Arc::clone(&app), role, worker_prompt, "inherit".into(), String::new())
                            .await;
                        wave_outputs.push((idx, sub.id));
                    }

                    // Wait for all spawned step workers to complete
                    for _ in 0..300 {
                        if *cancel.borrow() {
                            return;
                        }
                        let all_done = {
                            let g = self.state.lock().expect("orch lock");
                            wave_outputs.iter().all(|(_, sid)| {
                                g.subagents
                                    .iter()
                                    .find(|s| &s.id == sid)
                                    .map(|s| s.state != "running")
                                    .unwrap_or(true)
                            })
                        };
                        if all_done {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    }

                    let mut fail_count = 0usize;
                    let mut combined_report = Vec::new();
                    {
                        let g = self.state.lock().expect("orch lock");
                        for (idx, sid) in &wave_outputs {
                            if let Some(sub) = g.subagents.iter().find(|s| &s.id == sid) {
                                let ok = sub.state == "done";
                                if !ok {
                                    fail_count += 1;
                                }
                                combined_report.push(format!(
                                    "Step {} [{}] ({}): {}",
                                    idx + 1,
                                    sub.role,
                                    sub.state,
                                    sub.output.chars().take(700).collect::<String>()
                                ));
                            }
                        }
                    }
                    for (idx, sid) in &wave_outputs {
                        let ok = {
                            let g = self.state.lock().expect("orch lock");
                            g.subagents.iter().find(|s| &s.id == sid).map(|s| s.state == "done").unwrap_or(false)
                        };
                        self.mark_step_status(&app, *idx, if ok { "done" } else { "failed" }, "");
                    }

                    let (cycle, max_c) = {
                        let mut g = self.state.lock().expect("orch lock");
                        g.phase = OrchestratorPhase::Reviewing;
                        g.review_cycle += 1;
                        g.focus = "Plan review & final verification synthesis".into();
                        (g.review_cycle, g.max_review_cycles)
                    };
                    self.emit(&app);

                    if fail_count > 0 && cycle < max_c {
                        let now = Local::now().format("%H:%M:%S").to_string();
                        let mut g = self.state.lock().expect("orch lock");
                        g.planner_notes.push(format!("[{now}] Re-plan triggered ({fail_count} failed steps)"));
                        g.phase = OrchestratorPhase::Planning;
                        self.emit(&app);
                        continue;
                    }

                    let review_prompt = format!(
                        "Synthesize the final verified answer for goal: {goal}\n\nWorker Evidence:\n{}\n\nBe concise and cite only observed results.",
                        combined_report.join("\n\n")
                    );
                    let synth = self
                        .run_model_worker(&app, &app.ollama.heavy_model, &review_prompt, "Read-only", clandestine, "", false)
                        .await;
                    self.finish_complete(&app, &synth);
                    break;
                }
                _ => break,
            }
        }
    }

    fn mark_step_status(&self, app: &AppState, idx: usize, status: &str, notes: &str) {
        let now = Local::now().format("%H:%M:%S").to_string();
        let steps = {
            let mut g = self.state.lock().expect("orch lock");
            if let Some(st) = g.steps.get_mut(idx) {
                st.status = status.to_string();
                if !notes.is_empty() {
                    st.notes = notes.to_string();
                }
            }
            g.updated_at = now;
            g.steps.clone()
        };
        app.broadcast_event(json!({ "type": "orchestrator_steps", "steps": steps }));
    }

    fn finish_complete(&self, app: &AppState, final_answer: &str) {
        let now = Local::now().format("%H:%M:%S").to_string();
        let st = {
            let mut g = self.state.lock().expect("orch lock");
            g.phase = OrchestratorPhase::Complete;
            g.focus = "Orchestrated run complete".into();
            g.final_answer = final_answer.to_string();
            g.updated_at = now;
            g.clone()
        };
        app.broadcast_event(json!({ "type": "orchestrator_state", "state": st }));
    }

    fn run_model_worker<'a>(
        &'a self,
        app: &'a Arc<AppState>,
        model: &'a str,
        prompt: &'a str,
        permission: &'a str,
        clandestine: bool,
        _lane_id: &'a str,
        allow_tools: bool,
    ) -> Pin<Box<dyn Future<Output = String> + Send + 'a>> {
        let app = Arc::clone(app);
        let model = model.to_string();
        let prompt = prompt.to_string();
        let permission = permission.to_string();
        Box::pin(async move {
        let work_dir = app.runtime.lock().unwrap().work_dir.clone();
        let cve_stats = app.cve_db.stats();
        let tor_addr = app.privacy.detect_tor_socks().await;
        let wx = app.weather.get_weather().await;
        let loc_ctx = if wx.beaconfix_active {
            format!(
                "{} (BeaconFix {:.6}, {:.6} ±{:.0}m, {}, {}°F {}, radio={})",
                wx.location, wx.lat, wx.lon, wx.accuracy_m, wx.anchor_name, wx.temp_f, wx.condition_label, wx.radio_station
            )
        } else {
            format!("{} ({}°F {})", wx.location, wx.temp_f, wx.condition_label)
        };
        let reg_tools = app.selftasks.list_tools();
        let enabled_skills: Vec<stalwart_core::CorsetSkill> = {
            let ds = &app.runtime.lock().unwrap().persisted.disabled_skills;
            stalwart_core::discover_skills(&app.config.repo_dir, ds)
                .into_iter()
                .filter(|s| s.enabled)
                .collect()
        };
        let sys = build_agent_system_prompt(
            &permission,
            &work_dir,
            &app.config.repo_dir,
            cve_stats.total_cves,
            cve_stats.kev_count,
            tor_addr.as_deref(),
            None,
            clandestine,
            Some(&loc_ctx),
            &reg_tools,
            &enabled_skills,
        );

        let mut messages = vec![
            ChatMessage { role: "system".into(), content: sys, images: None },
            ChatMessage { role: "user".into(), content: prompt.clone(), images: None },
        ];

        let max_rounds = if allow_tools { 3 } else { 1 };
        let mut final_out = String::new();
        for _ in 0..max_rounds {
            let (tx, mut rx) = tokio::sync::mpsc::channel(64);
            let ollama = app.ollama.clone();
            let mdl = model.clone();
            let msgs = messages.clone();
            let task = tokio::spawn(async move { ollama.chat_stream(&mdl, msgs, Some(DEFAULT_NUM_CTX), None, tx).await });
            let mut acc = String::new();
            while let Some(item) = rx.recv().await {
                if let Ok(ch) = item {
                    if !ch.content.is_empty() {
                        acc.push_str(&ch.content);
                    }
                    if ch.done {
                        break;
                    }
                }
            }
            if let Ok(Err(e)) = task.await {
                if acc.is_empty() {
                    return format!("Error: {e}");
                }
            }

            let (clean, calls) = extract_tool_calls(&acc);
            if !allow_tools || calls.is_empty() {
                final_out = if clean.is_empty() { acc } else { clean };
                break;
            }

            messages.push(ChatMessage { role: "assistant".into(), content: acc, images: None });
            let mut tool_outputs = Vec::new();
            for tc in &calls {
                let res = execute_agent_tool(&app, tc, &permission, clandestine).await;
                tool_outputs.push(format!("[Tool: {}]\n{}", tc.name, res.result_text));
            }
            messages.push(ChatMessage {
                role: "user".into(),
                content: format!("Tool results:\n{}\nSummarize what was verified.", tool_outputs.join("\n\n")),
                images: None,
            });
            final_out = clean;
        }
        final_out
        })
    }
}

fn parse_plan_json(raw: &str, goal: &str) -> (String, String, Vec<OrchestratorStep>) {
    let start = raw.find('{');
    let end = raw.rfind('}');
    if let (Some(s), Some(e)) = (start, end) {
        if e > s {
            if let Ok(p) = serde_json::from_str::<PlanJson>(&raw[s..=e]) {
                let steps = p
                    .steps
                    .into_iter()
                    .enumerate()
                    .take(8)
                    .map(|(i, st)| OrchestratorStep {
                        id: i + 1,
                        title: st.title,
                        status: "pending".into(),
                        assigned_role: if st.assigned_role.is_empty() { "Executor".into() } else { st.assigned_role },
                        notes: String::new(),
                    })
                    .collect::<Vec<_>>();
                if !steps.is_empty() {
                    return (
                        if p.summary.is_empty() { format!("Plan for: {goal}") } else { p.summary },
                        p.replan_if,
                        steps,
                    );
                }
            }
        }
    }

    let fallback = vec![
        OrchestratorStep { id: 1, title: "Inspect context & CVE posture".into(), status: "pending".into(), assigned_role: "Researcher".into(), notes: String::new() },
        OrchestratorStep { id: 2, title: "Execute primary objective".into(), status: "pending".into(), assigned_role: "Executor".into(), notes: String::new() },
        OrchestratorStep { id: 3, title: "Verify results cleanly".into(), status: "pending".into(), assigned_role: "Security Auditor".into(), notes: String::new() },
    ];
    (format!("Structured plan for: {goal}"), "Re-plan if any verification step fails twice".into(), fallback)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_plan_json_valid_and_fallback() {
        let sample = "```json\n{\"summary\":\"Audit repo\",\"replan_if\":\"Test fails twice\",\"steps\":[{\"title\":\"Scan CVEs\",\"assigned_role\":\"Security Auditor\"},{\"title\":\"Run checks\",\"assigned_role\":\"Executor\"}]}\n```";
        let (sum, rep, steps) = parse_plan_json(sample, "audit");
        assert_eq!(sum, "Audit repo");
        assert_eq!(rep, "Test fails twice");
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].title, "Scan CVEs");

        let (fsum, _, fsteps) = parse_plan_json("no json here", "do thing");
        assert!(fsum.contains("do thing"));
        assert_eq!(fsteps.len(), 3);
    }
}
