use crate::error::CoreError;
use crate::ollama::OllamaClient;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameModeState {
    pub gaming_mode: bool,
    pub enabled: bool,
    pub paused_daemons: bool,
    pub unloaded: Vec<String>,
    pub updated_at: String,
}

impl Default for GameModeState {
    fn default() -> Self {
        Self {
            gaming_mode: false,
            enabled: false,
            paused_daemons: false,
            unloaded: Vec::new(),
            updated_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        }
    }
}

pub struct GameModeManager {
    state_path: PathBuf,
    inner: Mutex<GameModeState>,
}

impl GameModeManager {
    pub fn load(repo_dir: &Path) -> Self {
        let state_path = repo_dir.join("state").join("corset").join("gamemode.json");
        let loaded = fs::read_to_string(&state_path)
            .ok()
            .and_then(|s| serde_json::from_str::<GameModeState>(&s).ok())
            .unwrap_or_default();
        Self {
            state_path,
            inner: Mutex::new(loaded),
        }
    }

    pub fn current(&self) -> GameModeState {
        self.inner.lock().expect("gamemode mutex").clone()
    }

    pub fn is_active(&self) -> bool {
        self.inner.lock().expect("gamemode mutex").gaming_mode
    }

    fn persist(&self, state: &GameModeState) -> Result<(), CoreError> {
        if let Some(parent) = self.state_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(state)?;
        fs::write(&self.state_path, json)?;
        Ok(())
    }

    pub async fn engage(&self, ollama: &OllamaClient) -> Result<GameModeState, CoreError> {
        let unloaded = ollama.evict_all_models().await;
        let next = GameModeState {
            gaming_mode: true,
            enabled: true,
            paused_daemons: true,
            unloaded,
            updated_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        };
        self.persist(&next)?;
        *self.inner.lock().expect("gamemode mutex") = next.clone();
        Ok(next)
    }

    pub fn disengage(&self) -> Result<GameModeState, CoreError> {
        let next = GameModeState {
            gaming_mode: false,
            enabled: false,
            paused_daemons: false,
            unloaded: Vec::new(),
            updated_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        };
        self.persist(&next)?;
        *self.inner.lock().expect("gamemode mutex") = next.clone();
        Ok(next)
    }

    pub async fn toggle(&self, ollama: &OllamaClient) -> Result<GameModeState, CoreError> {
        if self.is_active() {
            self.disengage()
        } else {
            self.engage(ollama).await
        }
    }
}
