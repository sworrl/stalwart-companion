use crate::error::CoreError;
use crate::weather::WeatherSnapshot;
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
    #[serde(default)]
    pub onboarding_completed: bool,
    #[serde(default)]
    pub onboarding_dismissed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnboardingChecklistItem {
    pub id: String,
    pub label: String,
    pub detail: String,
    pub done: bool,
    pub required: bool,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnboardingStatus {
    pub is_initial_run: bool,
    pub needs_customization: bool,
    pub should_auto_open: bool,
    pub onboarding_completed: bool,
    pub onboarding_dismissed: bool,
    pub completed_count: usize,
    pub total_count: usize,
    pub pct: u8,
    pub auto_location: String,
    pub location_source: String,
    pub items: Vec<OnboardingChecklistItem>,
}

fn is_meaningful_identity(val: &str) -> bool {
    let clean = val.trim();
    !clean.is_empty()
        && !clean.eq_ignore_ascii_case("Local Operator")
        && !clean.eq_ignore_ascii_case("Operator")
}

/// Evaluates whether Stalwart Corset is on its first run or still needs operator customization
/// and builds the 7-item setup + personalization checklist.
pub fn compute_onboarding_status(
    persisted: &CorsetPersistedState,
    work_dir: &Path,
    weather: &WeatherSnapshot,
    local_osint: &Value,
    can_chat_now: bool,
    tor_ready: bool,
    has_custom_workspace: bool,
) -> OnboardingStatus {
    let prof = persisted.operator_profile.clone().unwrap_or_default();
    let osint_loc = local_osint
        .get("location")
        .and_then(|v| v.as_str())
        .or_else(|| local_osint.get("city").and_then(|v| v.as_str()))
        .unwrap_or("")
        .trim();
    let wx_loc = weather.location.trim();
    let auto_location = if !wx_loc.is_empty() && !wx_loc.eq_ignore_ascii_case("Local Workstation") {
        wx_loc.to_string()
    } else if !osint_loc.is_empty() && !osint_loc.eq_ignore_ascii_case("Local") {
        osint_loc.to_string()
    } else if !prof.location.trim().is_empty() && !prof.location.trim().eq_ignore_ascii_case("Local Workstation") {
        prof.location.trim().to_string()
    } else {
        String::new()
    };

    let osint_has_geo = local_osint
        .get("latitude")
        .and_then(|v| v.as_f64())
        .is_some_and(|x| x != 0.0)
        || (!osint_loc.is_empty() && !osint_loc.eq_ignore_ascii_case("Local"));
    let location_done = weather.lat != 0.0 || osint_has_geo || !auto_location.is_empty();
    let location_source = if weather.beaconfix_active {
        format!("BeaconFix ±{:.0}m", weather.accuracy_m.max(1.0))
    } else if !weather.fix_source.is_empty() {
        weather.fix_source.clone()
    } else if osint_has_geo {
        "local-osint".into()
    } else if !prof.location.trim().is_empty() {
        "manual-profile".into()
    } else {
        "probing".into()
    };

    let identity_done = is_meaningful_identity(&prof.preferred_name) || is_meaningful_identity(&prof.display_name);
    let role_done = !prof.role_or_title.trim().is_empty()
        || !prof.organization.trim().is_empty()
        || !prof.bio_and_notes.trim().is_empty();
    let comm_done = !prof.communication.trim().is_empty();
    let workspace_done = has_custom_workspace || !persisted.workspaces.is_empty();

    let items = vec![
        OnboardingChecklistItem {
            id: "location_osint".into(),
            label: "Auto Location & Local OSINT".into(),
            detail: if !auto_location.is_empty() {
                format!("{auto_location} ({location_source})")
            } else {
                "Waiting for automatic geolocation + OSINT sync".into()
            },
            done: location_done,
            required: false,
            action: "refresh-local-osint".into(),
        },
        OnboardingChecklistItem {
            id: "operator_identity".into(),
            label: "Operator Name / Callsign".into(),
            detail: if identity_done {
                if !prof.preferred_name.trim().is_empty() {
                    prof.preferred_name.clone()
                } else {
                    prof.display_name.clone()
                }
            } else {
                "Add your name or callsign so Corset knows who it works with".into()
            },
            done: identity_done,
            required: true,
            action: "focus-identity".into(),
        },
        OnboardingChecklistItem {
            id: "role_context".into(),
            label: "Role, Team & Agent Instructions".into(),
            detail: if role_done {
                let parts: Vec<&str> = [prof.role_or_title.trim(), prof.organization.trim()]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect();
                if parts.is_empty() {
                    "Standing instructions saved".into()
                } else {
                    parts.join(" · ")
                }
            } else {
                "Set role, hardware rig notes, or standing rules".into()
            },
            done: role_done,
            required: true,
            action: "focus-role".into(),
        },
        OnboardingChecklistItem {
            id: "communication_style".into(),
            label: "Communication Style".into(),
            detail: if comm_done {
                prof.communication.clone()
            } else {
                "Set response tone and formatting preferences".into()
            },
            done: comm_done,
            required: false,
            action: "focus-comm".into(),
        },
        OnboardingChecklistItem {
            id: "workspace_folder".into(),
            label: "Primary Workspace Folder".into(),
            detail: if workspace_done {
                work_dir.to_string_lossy().into_owned()
            } else {
                "Pick your default code/project directory (optional)".into()
            },
            done: workspace_done,
            required: false,
            action: "pick-workspace".into(),
        },
        OnboardingChecklistItem {
            id: "local_ai_models".into(),
            label: "Ollama Runtime & Local Models".into(),
            detail: if can_chat_now {
                "Online and ready for local chat".into()
            } else {
                "Install Ollama & pull fast GPU-matched model".into()
            },
            done: can_chat_now,
            required: true,
            action: "run-prereq-setup".into(),
        },
        OnboardingChecklistItem {
            id: "privacy_shield".into(),
            label: "Tor Zero-Trace Shield".into(),
            detail: if tor_ready {
                "Tor bundle ready on 127.0.0.1:9050".into()
            } else {
                "Install or verify Tor Expert Bundle".into()
            },
            done: tor_ready,
            required: false,
            action: "open-privacy".into(),
        },
    ];

    let total_count = items.len();
    let completed_count = items.iter().filter(|i| i.done).count();
    let pct = ((completed_count * 100) / total_count.max(1)) as u8;
    let is_initial_run = !persisted.onboarding_completed && persisted.sessions.is_empty() && !identity_done;
    let needs_customization = !identity_done || !role_done;
    let should_auto_open = !persisted.onboarding_completed
        && !persisted.onboarding_dismissed
        && (is_initial_run || needs_customization);

    OnboardingStatus {
        is_initial_run,
        needs_customization,
        should_auto_open,
        onboarding_completed: persisted.onboarding_completed,
        onboarding_dismissed: persisted.onboarding_dismissed,
        completed_count,
        total_count,
        pct,
        auto_location,
        location_source,
        items,
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::weather::offline_fallback_weather;

    #[test]
    fn onboarding_detects_initial_run_and_customization_completion() {
        let work_dir = PathBuf::from(".");
        let wx = offline_fallback_weather();
        let fresh = CorsetPersistedState::default();
        let st1 = compute_onboarding_status(&fresh, &work_dir, &wx, &Value::Null, true, true, false);
        assert!(st1.is_initial_run);
        assert!(st1.needs_customization);
        assert!(st1.should_auto_open);
        assert_eq!(st1.items.len(), 7);

        let mut custom = CorsetPersistedState {
            operator_profile: Some(CorsetOperatorProfile {
                display_name: "Alex".into(),
                preferred_name: "Alex".into(),
                role_or_title: "Developer".into(),
                organization: "Lab".into(),
                location: "Austin, Texas".into(),
                communication: "Concise".into(),
                bio_and_notes: String::new(),
            }),
            onboarding_completed: true,
            ..Default::default()
        };
        let st2 = compute_onboarding_status(&custom, &work_dir, &wx, &Value::Null, true, true, true);
        assert!(!st2.is_initial_run);
        assert!(!st2.needs_customization);
        assert!(!st2.should_auto_open);
        assert_eq!(st2.completed_count, 7);

        let mut dismissed = fresh;
        dismissed.onboarding_dismissed = true;
        let st3 = compute_onboarding_status(&dismissed, &work_dir, &wx, &Value::Null, false, false, false);
        assert!(!st3.should_auto_open);

        custom.operator_profile = None;
        custom.onboarding_completed = false;
        let st4 = compute_onboarding_status(&custom, &work_dir, &wx, &Value::Null, false, false, false);
        assert!(st4.needs_customization);
        assert!(st4.should_auto_open);
    }
}
