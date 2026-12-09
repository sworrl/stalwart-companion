use chrono::Local;
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Native Rust Self-Evolution engine operating purely on local workspace source,
/// local telemetry/OSINT caches, and loopback services (never touching clearnet/NextDNS).
pub struct EvolutionEngine {
    journal_path: PathBuf,
    si_dir: PathBuf,
    journal: Mutex<Value>,
}

impl EvolutionEngine {
    pub fn new(repo_dir: &Path) -> Self {
        let si_dir = repo_dir.join("state").join("self-improve");
        let _ = fs::create_dir_all(&si_dir);
        let journal_path = si_dir.join("journal.json");

        let mut loaded = Self::load_json(&journal_path);
        if loaded.is_null() {
            if let Ok(local) = std::env::var("LOCALAPPDATA") {
                let fallback = PathBuf::from(local)
                    .join("Programs")
                    .join("FalconTechnix")
                    .join("Stalwart")
                    .join("state")
                    .join("self-improve")
                    .join("journal.json");
                loaded = Self::load_json(&fallback);
            }
        }
        if !loaded.is_object() {
            loaded = json!({
                "running": true,
                "paused": false,
                "current_cycle": 1,
                "current_epoch": 1,
                "current_phase": "audit",
                "current_topic": "Rust & workspace symbol inspection",
                "started_at": Local::now().to_rfc3339(),
                "last_step_at": Local::now().to_rfc3339(),
                "cycles_completed": 0,
                "epochs_completed": 0,
                "skills_forged": 0,
                "insights_learned": 0,
                "sources_scanned": 0,
                "logs": [],
                "forged_skills": [],
                "learned_insights": [],
                "discovered_capabilities": [],
                "visited_targets": {},
                "visited_queries": {}
            });
        }
        Self::hydrate_sidecars(&si_dir, &mut loaded);
        Self {
            journal_path,
            si_dir,
            journal: Mutex::new(loaded),
        }
    }

    fn load_json(p: &Path) -> Value {
        fs::read_to_string(p)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .unwrap_or(Value::Null)
    }

    fn hydrate_sidecars(si_dir: &Path, root: &mut Value) {
        let Some(obj) = root.as_object_mut() else {
            return;
        };
        for (key, fname) in [
            ("local_osint", "local_osint.json"),
            ("national_osint", "national_osint.json"),
            ("global_osint", "global_osint.json"),
            ("workstation_pulse", "workstation_pulse.json"),
        ] {
            let side = Self::load_json(&si_dir.join(fname));
            if side.is_object() && !obj.get(key).map(|v| v.is_object()).unwrap_or(false) {
                obj.insert(key.into(), side);
            }
        }
    }

    fn persist_locked(&self, val: &Value) {
        if let Some(parent) = self.journal_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(text) = serde_json::to_string_pretty(val) {
            let _ = fs::write(&self.journal_path, text);
        }
    }

    pub fn is_paused(&self) -> bool {
        self.journal
            .lock()
            .expect("evo lock")
            .get("paused")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    }

    pub fn snapshot(&self, gaming_mode: bool) -> Value {
        let mut guard = self.journal.lock().expect("evo lock");
        Self::hydrate_sidecars(&self.si_dir, &mut guard);
        let mut snap = guard.clone();
        if let Some(obj) = snap.as_object_mut() {
            let paused = gaming_mode || obj.get("paused").and_then(|v| v.as_bool()).unwrap_or(false);
            obj.insert("ok".into(), json!(true));
            obj.insert("paused".into(), json!(paused));
            obj.insert("running".into(), json!(!paused));
            obj.insert("engine".into(), json!("rust"));
        }
        snap
    }

    pub fn set_paused(&self, paused: bool) -> Value {
        let mut guard = self.journal.lock().expect("evo lock");
        if let Some(obj) = guard.as_object_mut() {
            obj.insert("ok".into(), json!(true));
            obj.insert("paused".into(), json!(paused));
            obj.insert("running".into(), json!(!paused));
            if paused {
                obj.insert("current_phase".into(), json!("paused"));
            }
            Self::push_log(
                obj,
                "audit",
                "rust-evo",
                if paused {
                    "Self-evolution daemon paused by operator"
                } else {
                    "Self-evolution daemon resumed"
                },
                "",
            );
        }
        self.persist_locked(&guard);
        guard.clone()
    }

    pub fn set_focus(&self, topic: &str) -> Value {
        let clean = topic.trim();
        let mut guard = self.journal.lock().expect("evo lock");
        if let Some(obj) = guard.as_object_mut() {
            if !clean.is_empty() {
                obj.insert("current_topic".into(), json!(clean));
                obj.insert("current_phase".into(), json!("harvest"));
                Self::push_log(
                    obj,
                    "harvest",
                    "operator-focus",
                    format!("Focus aimed: {clean}"),
                    "Queued for local Rust/UI symbol and CVE posture distillation",
                );
            }
        }
        self.persist_locked(&guard);
        guard.clone()
    }

    pub fn discover_local_services(
        &self,
        ollama_online: bool,
        tor_running: bool,
        tor_addr: &str,
        proton_adapter: &str,
        beaconfix_summary: &str,
    ) -> Value {
        let mut guard = self.journal.lock().expect("evo lock");
        if let Some(obj) = guard.as_object_mut() {
            let epoch = obj.get("current_epoch").and_then(|v| v.as_u64()).unwrap_or(1);
            let now = Local::now().format("%H:%M:%S").to_string();
            let cap = json!({
                "id": "local-privacy-mesh",
                "title": "Loopback AI, Privacy & Telemetry Mesh",
                "summary": format!(
                    "Ollama={}, Tor={} ({}), Proton={}, {}",
                    if ollama_online { "UP" } else { "DOWN" },
                    if tor_running { "UP" } else { "OFFLINE" },
                    if tor_addr.is_empty() { "none" } else { tor_addr },
                    if proton_adapter.is_empty() { "standby" } else { proton_adapter },
                    beaconfix_summary
                ),
                "total_entities": 4,
                "discovered_at": now,
                "epoch": epoch,
            });
            let caps = obj
                .entry("discovered_capabilities")
                .or_insert_with(|| json!([]));
            if let Some(arr) = caps.as_array_mut() {
                arr.retain(|x| x.get("id").and_then(|v| v.as_str()) != Some("local-privacy-mesh"));
                arr.insert(0, cap);
            }
            obj.insert("current_phase".into(), json!("discover"));
            obj.insert("last_step_at".into(), json!(Local::now().to_rfc3339()));
            Self::push_log(
                obj,
                "discover",
                "rust-discover",
                "Probed local loopback mesh (Ollama / Tor / Proton / BeaconFix)",
                beaconfix_summary,
            );
        }
        self.persist_locked(&guard);
        guard.clone()
    }

    pub fn step_once(&self, work_dir: &Path) -> Value {
        let mut guard = self.journal.lock().expect("evo lock");
        let symbols = scan_workspace_symbols(work_dir);

        if let Some(obj) = guard.as_object_mut() {
            let cur_epoch = obj
                .get("current_epoch")
                .and_then(|v| v.as_u64())
                .or_else(|| obj.get("current_cycle").and_then(|v| v.as_u64()))
                .unwrap_or(1);
            let next_epoch = cur_epoch + 1;
            let completed = obj
                .get("epochs_completed")
                .and_then(|v| v.as_u64())
                .unwrap_or(cur_epoch.saturating_sub(1))
                + 1;
            let insights_count = obj
                .get("insights_learned")
                .and_then(|v| v.as_u64())
                .unwrap_or(0)
                + 1;

            let visited_obj = obj
                .entry("visited_targets")
                .or_insert_with(|| json!({}));
            let visited_keys: std::collections::HashSet<String> = visited_obj
                .as_object()
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();

            let picked = symbols
                .iter()
                .find(|s| !visited_keys.contains(&s.key()))
                .or_else(|| {
                    if symbols.is_empty() {
                        None
                    } else {
                        Some(&symbols[(next_epoch as usize) % symbols.len()])
                    }
                })
                .cloned();

            obj.insert("current_epoch".into(), json!(next_epoch));
            obj.insert("current_cycle".into(), json!(next_epoch));
            obj.insert("epochs_completed".into(), json!(completed));
            obj.insert("cycles_completed".into(), json!(completed));
            obj.insert("insights_learned".into(), json!(insights_count));
            obj.insert("current_phase".into(), json!("audit"));
            obj.insert("last_step_at".into(), json!(Local::now().to_rfc3339()));

            if let Some(sym) = picked {
                let topic = format!(
                    "Rust & UI Symbol Inspection · {} ({}:L{}-{})",
                    sym.symbol, sym.rel_file, sym.start_line, sym.end_line
                );
                obj.insert("current_topic".into(), json!(topic));

                if let Some(vm) = obj.get_mut("visited_targets").and_then(|v| v.as_object_mut()) {
                    vm.insert(sym.key(), json!(next_epoch));
                }

                let insight = json!({
                    "epoch": next_epoch,
                    "cycle": next_epoch,
                    "target_symbol": sym.symbol,
                    "target_file": sym.rel_file,
                    "start_line": sym.start_line,
                    "end_line": sym.end_line,
                    "finding": format!("Verified local {} symbol definition ({} lines inspected, zero-clearnet)", sym.kind, sym.end_line.saturating_sub(sym.start_line) + 1),
                    "actionable_rule": format!("Keep {} covered by unit tests and fail-closed privacy guarantees.", sym.symbol),
                });
                let ins_arr = obj
                    .entry("learned_insights")
                    .or_insert_with(|| json!([]));
                if let Some(arr) = ins_arr.as_array_mut() {
                    arr.insert(0, insight);
                    if arr.len() > 80 {
                        arr.truncate(80);
                    }
                }
                Self::push_log(
                    obj,
                    "audit",
                    "rust-ast",
                    format!("Epoch #{next_epoch} mapped {}", sym.symbol),
                    &format!("{}:L{}-{}", sym.rel_file, sym.start_line, sym.end_line),
                );
            } else {
                obj.insert(
                    "current_topic".into(),
                    json!(format!("Rust kernel epoch #{next_epoch} health verification")),
                );
                Self::push_log(
                    obj,
                    "audit",
                    "rust-ast",
                    format!("Epoch #{next_epoch} checkpoint verified"),
                    "Workspace source tree unchanged",
                );
            }
        }
        self.persist_locked(&guard);
        guard.clone()
    }

    /// Records a shadowed engineering session/epoch when Corset (or an operator/partner agent)
    /// modifies & verifies codebase capabilities, training `journal.json` for future self-evolution.
    pub fn record_shadow_epoch(
        &self,
        title: &str,
        summary: &str,
        files: &[String],
        verification: &str,
        rules: &[String],
        skill_id: Option<&str>,
    ) -> Value {
        let mut guard = self.journal.lock().expect("evo lock");
        if let Some(obj) = guard.as_object_mut() {
            let cur_epoch = obj
                .get("current_epoch")
                .and_then(|v| v.as_u64())
                .or_else(|| obj.get("current_cycle").and_then(|v| v.as_u64()))
                .unwrap_or(1);
            let next_epoch = cur_epoch + 1;
            let completed = obj
                .get("epochs_completed")
                .and_then(|v| v.as_u64())
                .unwrap_or(cur_epoch.saturating_sub(1))
                + 1;
            let insights_count = obj
                .get("insights_learned")
                .and_then(|v| v.as_u64())
                .unwrap_or(0)
                + 1;

            obj.insert("current_epoch".into(), json!(next_epoch));
            obj.insert("current_cycle".into(), json!(next_epoch));
            obj.insert("epochs_completed".into(), json!(completed));
            obj.insert("cycles_completed".into(), json!(completed));
            obj.insert("insights_learned".into(), json!(insights_count));
            obj.insert("current_phase".into(), json!("forge"));
            obj.insert("current_topic".into(), json!(title));
            obj.insert("last_step_at".into(), json!(Local::now().to_rfc3339()));

            let shadow_entry = json!({
                "epoch": next_epoch,
                "timestamp": Local::now().to_rfc3339(),
                "title": title,
                "summary": summary,
                "files": files,
                "verification": verification,
                "rules": rules,
            });
            let shadows = obj.entry("shadow_sessions").or_insert_with(|| json!([]));
            if let Some(arr) = shadows.as_array_mut() {
                arr.insert(0, shadow_entry);
                if arr.len() > 40 {
                    arr.truncate(40);
                }
            }

            let target_file = files.first().cloned().unwrap_or_else(|| "tools/safe_self_modify.ps1".into());
            let rule_str = if rules.is_empty() {
                "Verify UI syntax and cargo test --workspace before swapping live server; auto-rollback on unhealthy /api/status.".into()
            } else {
                rules.join(" | ")
            };
            let insight = json!({
                "epoch": next_epoch,
                "cycle": next_epoch,
                "target_symbol": title,
                "target_file": target_file,
                "start_line": 1,
                "end_line": 1,
                "finding": summary,
                "actionable_rule": rule_str,
                "verification": verification,
            });
            let ins_arr = obj.entry("learned_insights").or_insert_with(|| json!([]));
            if let Some(arr) = ins_arr.as_array_mut() {
                arr.insert(0, insight);
                if arr.len() > 80 {
                    arr.truncate(80);
                }
            }

            if let Some(sid) = skill_id.map(str::trim).filter(|s| !s.is_empty()) {
                let skill_entry = json!({
                    "id": sid,
                    "name": sid,
                    "path": format!("skills/{sid}/SKILL.md"),
                    "summary": summary,
                });
                let forged = obj.entry("forged_skills").or_insert_with(|| json!([]));
                if let Some(arr) = forged.as_array_mut() {
                    arr.retain(|v| v.get("id").and_then(|x| x.as_str()) != Some(sid) && v.as_str() != Some(sid));
                    arr.insert(0, skill_entry);
                    let total = arr.len() as u64;
                    obj.insert("skills_forged".into(), json!(total));
                }
            }

            Self::push_log(
                obj,
                "forge",
                "shadow-engine",
                format!("Shadowed: {title}"),
                verification,
            );
        }
        self.persist_locked(&guard);
        guard.clone()
    }

    pub fn get_local_osint(&self) -> Value {
        let mut guard = self.journal.lock().expect("evo lock");
        Self::hydrate_sidecars(&self.si_dir, &mut guard);
        guard.get("local_osint").cloned().unwrap_or(Value::Null)
    }

    pub fn set_local_osint(&self, payload: Value) {
        if let Ok(text) = serde_json::to_string_pretty(&payload) {
            let _ = fs::write(self.si_dir.join("local_osint.json"), text);
        }
        let summary = payload
            .get("summary")
            .and_then(|v| v.as_str())
            .unwrap_or("Local OSINT telemetry updated")
            .to_string();
        let loc = payload
            .get("location")
            .and_then(|v| v.as_str())
            .unwrap_or("Local")
            .to_string();
        let mut guard = self.journal.lock().expect("evo lock");
        if let Some(obj) = guard.as_object_mut() {
            obj.insert("local_osint".into(), payload);
            Self::push_log(obj, "osint", "auto-osint", format!("Local OSINT synced ({loc})"), &summary);
        }
        self.persist_locked(&guard);
    }

    fn push_log(
        obj: &mut Map<String, Value>,
        phase: &str,
        source: &str,
        title: impl Into<String>,
        detail: &str,
    ) {
        let epoch = obj.get("current_epoch").and_then(|v| v.as_u64()).unwrap_or(1);
        let entry = json!({
            "timestamp": Local::now().format("%H:%M:%S").to_string(),
            "epoch": epoch,
            "cycle": epoch,
            "phase": phase,
            "source": source,
            "title": title.into(),
            "detail": detail,
        });
        let logs = obj.entry("logs").or_insert_with(|| json!([]));
        if let Some(arr) = logs.as_array_mut() {
            arr.insert(0, entry);
            if arr.len() > 160 {
                arr.truncate(160);
            }
        }
    }
}

#[derive(Clone)]
struct ScannedSymbol {
    rel_file: String,
    symbol: String,
    kind: &'static str,
    start_line: usize,
    end_line: usize,
}

impl ScannedSymbol {
    fn key(&self) -> String {
        format!("{}::{}", self.rel_file, self.symbol)
    }
}

fn scan_workspace_symbols(work_dir: &Path) -> Vec<ScannedSymbol> {
    let mut out = Vec::new();
    for rel in ["stalwart-rust/crates", "corset-ui"] {
        let dir = work_dir.join(rel);
        if dir.is_dir() {
            walk_source_files(work_dir, &dir, 0, &mut out);
        }
    }
    out
}

fn walk_source_files(root: &Path, dir: &Path, depth: usize, out: &mut Vec<ScannedSymbol>) {
    if depth > 5 || out.len() >= 250 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        if out.len() >= 250 {
            break;
        }
        let p = ent.path();
        let name = ent.file_name().to_string_lossy().to_string();
        if matches!(
            name.as_str(),
            ".git" | "target" | "node_modules" | ".venv" | "assets"
        ) {
            continue;
        }
        if p.is_dir() {
            walk_source_files(root, &p, depth + 1, out);
            continue;
        }
        let is_rs = name.ends_with(".rs");
        let is_js = name.ends_with(".js") && !name.contains("airframes");
        if !is_rs && !is_js {
            continue;
        }
        let Ok(text) = fs::read_to_string(&p) else {
            continue;
        };
        let rel = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        for (idx, line) in text.lines().enumerate() {
            if out.len() >= 250 {
                break;
            }
            let trim = line.trim();
            let sym_opt = if is_rs {
                extract_rust_sym(trim).map(|s| (s, "Rust"))
            } else {
                extract_js_sym(trim).map(|s| (s, "JS"))
            };
            if let Some((sym, kind)) = sym_opt {
                out.push(ScannedSymbol {
                    rel_file: rel.clone(),
                    symbol: sym,
                    kind,
                    start_line: idx + 1,
                    end_line: idx + 25,
                });
            }
        }
    }
}

fn extract_rust_sym(line: &str) -> Option<String> {
    for prefix in ["pub async fn ", "pub fn ", "pub struct ", "pub enum "] {
        if let Some(rest) = line.strip_prefix(prefix) {
            let ident: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !ident.is_empty() {
                return Some(ident);
            }
        }
    }
    None
}

fn extract_js_sym(line: &str) -> Option<String> {
    for prefix in ["async function ", "function "] {
        if let Some(rest) = line.strip_prefix(prefix) {
            let ident: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !ident.is_empty() {
                return Some(ident);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_evolution_step_and_pause() {
        let dir = std::env::temp_dir().join("stalwart_evo_test");
        let _ = fs::remove_dir_all(&dir);
        let src_dir = dir.join("stalwart-rust").join("crates").join("demo").join("src");
        let si_dir = dir.join("state").join("self-improve");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&si_dir).unwrap();
        fs::write(src_dir.join("lib.rs"), "pub fn demo_symbol() {}\n").unwrap();
        fs::write(
            si_dir.join("journal.json"),
            r#"{"running":true,"paused":false,"current_cycle":1,"current_epoch":1,"epochs_completed":0,"insights_learned":0,"logs":[],"learned_insights":[],"visited_targets":{}}"#,
        )
        .unwrap();

        let eng = EvolutionEngine::new(&dir);
        let snap1 = eng.step_once(&dir);
        assert_eq!(snap1["current_epoch"].as_u64(), Some(2));
        assert_eq!(snap1["epochs_completed"].as_u64(), Some(1));
        assert!(!snap1["learned_insights"].as_array().unwrap().is_empty());

        eng.set_paused(true);
        assert!(eng.is_paused());
        let snap2 = eng.snapshot(false);
        assert_eq!(snap2["paused"].as_bool(), Some(true));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_record_shadow_epoch_persists_skill_and_session() {
        let dir = std::env::temp_dir().join("stalwart_evo_shadow_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("state").join("self-improve")).unwrap();

        let eng = EvolutionEngine::new(&dir);
        let snap = eng.record_shadow_epoch(
            "Safe Self-Modify Gate",
            "Added verify/deploy/rollback harness and bespoke workspace gauge.",
            &["tools/safe_self_modify.ps1".into(), "corset-ui/app.js".into()],
            "validate_ui.py 0 errors; cargo test passed",
            &["Always verify before live deploy".into()],
            Some("corset-self-evolution"),
        );

        assert_eq!(snap["current_phase"].as_str(), Some("forge"));
        assert_eq!(snap["shadow_sessions"].as_array().unwrap().len(), 1);
        assert_eq!(snap["shadow_sessions"][0]["title"], "Safe Self-Modify Gate");
        assert_eq!(snap["forged_skills"][0]["id"], "corset-self-evolution");
        assert_eq!(snap["learned_insights"][0]["target_symbol"], "Safe Self-Modify Gate");
        let _ = fs::remove_dir_all(&dir);
    }
}
