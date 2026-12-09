use crate::error::CoreError;
use crate::workspace::CorsetWorkspace;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use stalwart_gguf::{scan_ollama_store, GgufAuditReport};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorsetAutomation {
    pub id: String,
    pub name: String,
    pub cron: String,
    pub human: String,
    pub skill: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub command: String,
    pub enabled: bool,
    #[serde(rename = "lastRun")]
    pub last_run: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorsetJob {
    pub id: String,
    pub title: String,
    pub command: String,
    pub status: String,
    pub started: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub log: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorsetOperatorProfile {
    pub display_name: String,
    pub preferred_name: String,
    pub role_or_title: String,
    pub organization: String,
    pub location: String,
    pub communication: String,
    pub bio_and_notes: String,
}

impl Default for CorsetOperatorProfile {
    fn default() -> Self {
        Self {
            display_name: String::new(),
            preferred_name: String::new(),
            role_or_title: String::new(),
            organization: String::new(),
            location: String::new(),
            communication: "Direct, technical, concise".into(),
            bio_and_notes: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CorsetPersistedState {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_session_id: String,
    #[serde(default)]
    pub sessions: Vec<Value>,
    #[serde(default)]
    pub workspaces: Vec<CorsetWorkspace>,
    #[serde(default)]
    pub automations: Vec<CorsetAutomation>,
    #[serde(default)]
    pub jobs: Vec<CorsetJob>,
    #[serde(default)]
    pub disabled_skills: HashMap<String, bool>,
    #[serde(default)]
    pub operator_profile: Option<CorsetOperatorProfile>,
}

pub fn default_automations() -> Vec<CorsetAutomation> {
    vec![
        CorsetAutomation {
            id: "auto-gguf".into(),
            name: "Local GGUF Supply-Chain Audit".into(),
            cron: "0 */6 * * *".into(),
            human: "Every 6 hours".into(),
            skill: "gguf-guard".into(),
            command: "/gguf-audit".into(),
            enabled: true,
            last_run: "Ready".into(),
            status: "ok".into(),
        },
        CorsetAutomation {
            id: "auto-tests".into(),
            name: "Rust Workspace Test Sweep".into(),
            cron: "0 9 * * 1-5".into(),
            human: "Weekdays at 09:00".into(),
            skill: "cargo-test".into(),
            command: "cargo test --workspace".into(),
            enabled: true,
            last_run: "Ready".into(),
            status: "ok".into(),
        },
        CorsetAutomation {
            id: "auto-vram".into(),
            name: "VRAM Pressure Check".into(),
            cron: "*/30 * * * *".into(),
            human: "Every 30 min".into(),
            skill: "vram-guard".into(),
            command: "/gpu".into(),
            enabled: false,
            last_run: "Idle".into(),
            status: "idle".into(),
        },
    ]
}

pub fn default_jobs(port: u16) -> Vec<CorsetJob> {
    vec![
        CorsetJob {
            id: "job-corset".into(),
            title: "stalwart corset rust server".into(),
            command: format!("stalwart-server --port {port}"),
            status: "running".into(),
            started: "active".into(),
            port,
            log: vec![
                format!("Listening on http://127.0.0.1:{port} (Corset UI + /api/corset/*)"),
                "Native Rust workspace active (stalwart-gguf + stalwart-core + stalwart-server)".into(),
            ],
        },
        CorsetJob {
            id: "job-ollama".into(),
            title: "ollama local inference daemon".into(),
            command: "ollama serve".into(),
            status: "running".into(),
            started: "local".into(),
            port: 11434,
            log: vec!["Loopback endpoint: http://127.0.0.1:11434/api".into()],
        },
    ]
}

pub struct StateStore {
    repo_dir: PathBuf,
}

impl StateStore {
    pub fn new(repo_dir: impl Into<PathBuf>) -> Self {
        Self {
            repo_dir: repo_dir.into(),
        }
    }

    pub fn corset_state_path(&self) -> PathBuf {
        self.repo_dir.join("state").join("corset").join("state.json")
    }

    pub fn assigned_tasks_path(&self) -> PathBuf {
        self.repo_dir.join("state").join("assigned_tasks.json")
    }

    pub fn gguf_audit_path(&self) -> PathBuf {
        self.repo_dir.join("state").join("gguf_audit.json")
    }

    pub fn load_corset_state(&self, server_port: u16) -> CorsetPersistedState {
        let p = self.corset_state_path();
        let mut st = fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str::<CorsetPersistedState>(&s).ok())
            .unwrap_or_default();
        if st.automations.is_empty() {
            st.automations = default_automations();
        }
        if st.jobs.is_empty() {
            st.jobs = default_jobs(server_port);
        }
        if st.operator_profile.is_none() {
            st.operator_profile = Some(CorsetOperatorProfile::default());
        }
        st
    }

    pub fn save_corset_state(&self, st: &CorsetPersistedState) -> Result<(), CoreError> {
        let p = self.corset_state_path();
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(st)?;
        fs::write(&p, json)?;
        Ok(())
    }

    pub fn load_assigned_tasks(&self) -> Value {
        let p = self.assigned_tasks_path();
        fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .unwrap_or_else(|| serde_json::json!({ "tasks": [], "deleted_ids": [] }))
    }

    pub fn save_assigned_tasks(&self, val: &Value) -> Result<(), CoreError> {
        let p = self.assigned_tasks_path();
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(val)?;
        fs::write(&p, json)?;
        Ok(())
    }

    pub fn load_cached_gguf_audit(&self) -> Option<Value> {
        let p = self.gguf_audit_path();
        fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
    }

    pub fn run_and_persist_gguf_audit(
        &self,
        ollama_dir: Option<&Path>,
        persist: bool,
    ) -> Result<GgufAuditReport, CoreError> {
        let out_path = if persist {
            Some(self.gguf_audit_path())
        } else {
            None
        };
        scan_ollama_store(ollama_dir, out_path.as_deref())
            .map_err(|e| CoreError::Upstream(e.to_string()))
    }
}
