use crate::ollama::OllamaClient;
use crate::process::run_hidden_command;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sysinfo::{Pid, ProcessesToUpdate, System};
use tokio::sync::Mutex as AsyncMutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuTelemetry {
    pub name: String,
    pub ollama_online: bool,
    pub loaded_models: Vec<String>,
    pub agent_vram_mb: f64,
    pub agent_vram_gb: f64,
    pub total_vram_mb: f64,
    pub free_vram_mb: f64,
    pub util_pct: f64,
    pub power_watts: f64,
    pub temp_c: f64,
    pub placement: String,
    pub tok_per_sec: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NpuTelemetry {
    pub device: String,
    pub state: String,
    pub last_latency_ms: f64,
    pub total_calls: u64,
    pub index_chunks: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuTelemetry {
    pub go_heap_mb: f64,
    pub go_sys_mb: f64,
    pub agent_rss_mb: f64,
    pub goroutines: usize,
    pub worker_threads: usize,
    pub engine: String,
    pub num_cpu: usize,
    pub cpu_usage_pct: f32,
    pub total_ram_mb: f64,
    pub used_ram_mb: f64,
    pub running_turn: bool,
    pub self_improving: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffEvent {
    pub timestamp: String,
    pub from: String,
    pub to: String,
    pub reason: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub tool: String,
    #[serde(default)]
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub active_device: String,
    pub active_task: String,
    pub active_model: String,
    pub gpu: GpuTelemetry,
    pub npu: NpuTelemetry,
    pub cpu: CpuTelemetry,
    pub handoffs: Vec<HandoffEvent>,
}

#[derive(Debug, Clone, Default)]
struct GpuSample {
    name: String,
    total_vram_mb: f64,
    free_vram_mb: f64,
    util_pct: f64,
    power_watts: f64,
    temp_c: f64,
}

pub struct TelemetryCollector {
    sys: Arc<Mutex<System>>,
    has_nvidia_smi: AtomicBool,
    cached_windows_gpu: Arc<AsyncMutex<Option<Option<(String, f64)>>>>,
}

impl Default for TelemetryCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryCollector {
    pub fn new() -> Self {
        let mut sys = System::new();
        sys.refresh_memory();
        sys.refresh_cpu_usage();
        Self {
            sys: Arc::new(Mutex::new(sys)),
            has_nvidia_smi: AtomicBool::new(true),
            cached_windows_gpu: Arc::new(AsyncMutex::new(None)),
        }
    }

    async fn query_nvidia_smi() -> Option<GpuSample> {
        let (ok, out) = run_hidden_command(
            "nvidia-smi",
            &[
                "--query-gpu=name,memory.total,memory.free,utilization.gpu,power.draw,temperature.gpu",
                "--format=csv,noheader,nounits",
            ],
            None,
            Duration::from_millis(1800),
        )
        .await
        .ok()?;
        if !ok {
            return None;
        }
        let line = out.lines().find(|l| !l.trim().is_empty())?;
        let cols: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
        if cols.len() < 6 {
            return None;
        }
        Some(GpuSample {
            name: cols[0].to_string(),
            total_vram_mb: cols[1].parse().unwrap_or(24576.0),
            free_vram_mb: cols[2].parse().unwrap_or(0.0),
            util_pct: cols[3].parse().unwrap_or(0.0),
            power_watts: cols[4].parse().unwrap_or(0.0),
            temp_c: cols[5].parse().unwrap_or(0.0),
        })
    }

    async fn resolve_fallback_adapter(&self) -> Option<(String, f64)> {
        let mut guard = self.cached_windows_gpu.lock().await;
        if let Some(cached) = guard.as_ref() {
            return cached.clone();
        }
        let detected = crate::setup::detect_windows_gpu_adapter().await;
        *guard = Some(detected.clone());
        detected
    }

    async fn query_wddm_dedicated_used_mb() -> Option<f64> {
        #[cfg(not(windows))]
        {
            return None;
        }
        #[cfg(windows)]
        {
            let script = "(Get-Counter '\\GPU Adapter Memory(*)\\Dedicated Usage' -ErrorAction SilentlyContinue).CounterSamples | Measure-Object CookedValue -Maximum | Select-Object -ExpandProperty Maximum";
            let (ok, out) = run_hidden_command(
                "powershell.exe",
                &["-NoProfile", "-Command", script],
                None,
                Duration::from_millis(1800),
            )
            .await
            .ok()?;
            if !ok {
                return None;
            }
            let bytes: f64 = out.lines().find(|l| !l.trim().is_empty())?.trim().parse().ok()?;
            if bytes >= 0.0 {
                Some(bytes / (1024.0 * 1024.0))
            } else {
                None
            }
        }
    }

    pub async fn collect(
        &self,
        ollama: &OllamaClient,
        active_device: &str,
        active_task: &str,
        active_model: &str,
        tok_per_sec: u32,
        running_turn: bool,
        gaming_mode: bool,
        handoffs: Vec<HandoffEvent>,
    ) -> TelemetrySnapshot {
        let try_nvidia = self.has_nvidia_smi.load(Ordering::Relaxed);
        let (nvidia_res, running_res) = if try_nvidia {
            tokio::join!(Self::query_nvidia_smi(), ollama.list_running())
        } else {
            (None, ollama.list_running().await)
        };
        if try_nvidia && nvidia_res.is_none() {
            self.has_nvidia_smi.store(false, Ordering::Relaxed);
        }

        let (num_cpu, cpu_usage_pct, total_ram_mb, used_ram_mb, rss_mb) = {
            let mut sys = self.sys.lock().expect("sysinfo mutex");
            sys.refresh_memory();
            sys.refresh_cpu_usage();
            let pid = Pid::from_u32(std::process::id());
            sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
            let num_cpu = sys.cpus().len().max(1);
            let cpu_usage = sys.global_cpu_usage();
            let total_ram = (sys.total_memory() as f64) / (1024.0 * 1024.0);
            let used_ram = (sys.used_memory() as f64) / (1024.0 * 1024.0);
            let rss = sys
                .process(pid)
                .map(|p| (p.memory() as f64) / (1024.0 * 1024.0))
                .unwrap_or(18.0);
            (num_cpu, cpu_usage, total_ram, used_ram, rss)
        };

        let (ollama_online, loaded_models, agent_vram_mb) = match running_res {
            Ok(list) => {
                let mut names = Vec::new();
                let mut vram_bytes: u64 = 0;
                for m in list {
                    let n = if m.name.is_empty() { m.model } else { m.name };
                    if !n.is_empty() {
                        names.push(n);
                    }
                    vram_bytes = vram_bytes.saturating_add(m.size_vram);
                }
                (true, names, (vram_bytes as f64) / (1024.0 * 1024.0))
            }
            Err(_) => (false, Vec::new(), 0.0),
        };

        let nv = if let Some(sample) = nvidia_res {
            sample
        } else {
            let (adapter_opt, wddm_used_opt) = tokio::join!(
                self.resolve_fallback_adapter(),
                Self::query_wddm_dedicated_used_mb()
            );
            if let Some((name, total_vram_mb)) = adapter_opt {
                let effective_agent = if gaming_mode { 0.0 } else { agent_vram_mb };
                let used_mb = wddm_used_opt.unwrap_or(effective_agent).max(effective_agent);
                let free_vram_mb = (total_vram_mb - used_mb).max(0.0);
                GpuSample {
                    name,
                    total_vram_mb,
                    free_vram_mb,
                    util_pct: 0.0,
                    power_watts: 0.0,
                    temp_c: 0.0,
                }
            } else {
                GpuSample {
                    name: "Local GPU".into(),
                    total_vram_mb: 0.0,
                    free_vram_mb: 0.0,
                    util_pct: 0.0,
                    power_watts: 0.0,
                    temp_c: 0.0,
                }
            }
        };

        let final_agent_mb = if gaming_mode { 0.0 } else { agent_vram_mb };
        let final_agent_gb = final_agent_mb / 1024.0;
        let placement = if gaming_mode {
            "Gaming Mode (0 MB agent VRAM)".to_string()
        } else if loaded_models.is_empty() {
            "Idle (0 MB agent VRAM)".to_string()
        } else {
            format!("Resident ({:.1} GB VRAM)", final_agent_gb)
        };

        TelemetrySnapshot {
            active_device: active_device.to_string(),
            active_task: active_task.to_string(),
            active_model: active_model.to_string(),
            gpu: GpuTelemetry {
                name: nv.name,
                ollama_online,
                loaded_models: if gaming_mode {
                    Vec::new()
                } else {
                    loaded_models
                },
                agent_vram_mb: final_agent_mb,
                agent_vram_gb: final_agent_gb,
                total_vram_mb: nv.total_vram_mb,
                free_vram_mb: nv.free_vram_mb,
                util_pct: nv.util_pct,
                power_watts: nv.power_watts,
                temp_c: nv.temp_c,
                placement,
                tok_per_sec: if gaming_mode { 0 } else { tok_per_sec },
            },
            npu: NpuTelemetry {
                device: "Optional NPU".into(),
                state: "ready".into(),
                last_latency_ms: 0.0,
                total_calls: 0,
                index_chunks: 0,
            },
            cpu: CpuTelemetry {
                go_heap_mb: (rss_mb * 0.45 * 10.0).round() / 10.0,
                go_sys_mb: (rss_mb * 10.0).round() / 10.0,
                agent_rss_mb: (rss_mb * 10.0).round() / 10.0,
                goroutines: num_cpu,
                worker_threads: num_cpu,
                engine: "rust".into(),
                num_cpu,
                cpu_usage_pct,
                total_ram_mb: (total_ram_mb * 10.0).round() / 10.0,
                used_ram_mb: (used_ram_mb * 10.0).round() / 10.0,
                running_turn,
                self_improving: !gaming_mode,
            },
            handoffs,
        }
    }
}
