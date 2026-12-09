use crate::browser::{BrowserActionReq, BrowserController, BrowserState};
use crate::error::CoreError;
use crate::privacy::PrivacyManager;
use crate::process::run_hidden_command;
use crate::search::{SearchEngine, SearchReport};
use crate::cve_db::CveDatabase;
use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnInterface {
    pub name: String,
    pub description: String,
    pub status: String,
    pub ipv4: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MuxLaneConfig {
    pub lane_id: String,
    pub kind: String, // "tor" | "vpn" | "secure_browser" | "direct"
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub vpn_interface: String,
    #[serde(default)]
    pub vpn_ip: String,
    #[serde(default)]
    pub socks_proxy: String,
    #[serde(default = "default_true")]
    pub ephemeral: bool,
    #[serde(default)]
    pub clandestine: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MuxLaneSummary {
    pub lane_id: String,
    pub kind: String,
    pub label: String,
    pub proxy: String,
    pub vpn_interface: String,
    pub vpn_ip: String,
    pub ephemeral: bool,
    pub clandestine: bool,
    pub dns_leak_protection: bool,
    pub browser: BrowserState,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct MuxOpenReq {
    #[serde(default)]
    pub lane_id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub vpn_interface: String,
    #[serde(default)]
    pub vpn_ip: String,
    #[serde(default)]
    pub socks_proxy: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub ephemeral: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct MuxActionReq {
    #[serde(default)]
    pub lane_id: String,
    #[serde(default)]
    pub lanes: Vec<String>,
    #[serde(flatten)]
    pub browser_req: BrowserActionReq,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MuxStatus {
    pub ok: bool,
    pub active_lanes: usize,
    pub lanes: Vec<MuxLaneSummary>,
    pub vpn_interfaces: Vec<VpnInterface>,
    pub tor_running: bool,
    pub tor_socks_addr: String,
    pub clandestine_active: bool,
}

struct MuxLane {
    config: MuxLaneConfig,
    browser: Arc<BrowserController>,
    http_client: reqwest::Client,
}

pub struct NetworkMuxer {
    repo_dir: PathBuf,
    privacy: Arc<PrivacyManager>,
    lanes: Mutex<HashMap<String, Arc<MuxLane>>>,
    seq: std::sync::atomic::AtomicUsize,
}

pub fn classify_anonymous_vpn(name: &str, description: &str) -> Option<&'static str> {
    let combined = format!(
        "{} {}",
        name.trim().to_ascii_lowercase(),
        description.trim().to_ascii_lowercase()
    );
    if combined.trim().is_empty() {
        return None;
    }

    // Hard denylist checked first: work/personal/corporate/split tunnels must never be exposed or routable.
    const DENIED: &[&str] = &[
        "ft-",
        "falcon",
        "split",
        "udr",
        "korva",
        "jb-",
        "corp",
        "work",
        "office",
        "client",
        "tailscale",
        "zerotier",
        "cisco",
        "anyconnect",
        "forti",
        "globalprotect",
        "paloalto",
        "pulse",
        "sonicwall",
        "sophos",
        "hyper-v",
        "vethernet",
        "wsl",
    ];
    if DENIED.iter().any(|kw| combined.contains(kw)) {
        return None;
    }

    if combined.contains("proton") || combined.contains("pvpn") {
        return Some("proton_vpn");
    }
    if combined.contains("mullvad") {
        return Some("mullvad_vpn");
    }
    if combined.contains("ivpn") {
        return Some("ivpn");
    }
    if combined.contains("airvpn") {
        return Some("airvpn");
    }
    if combined.contains("njalla") {
        return Some("njalla_vpn");
    }
    if combined.contains("azirevpn") {
        return Some("azire_vpn");
    }
    if combined.contains("cryptostorm") {
        return Some("cryptostorm_vpn");
    }
    if combined.contains("riseup") {
        return Some("riseup_vpn");
    }
    if combined.contains("ovpn") {
        return Some("ovpn");
    }
    if combined.contains("windscribe") {
        return Some("windscribe_vpn");
    }
    if combined.contains("nordlynx") || combined.contains("nordvpn") {
        return Some("nord_vpn");
    }
    if combined.contains("surfshark") {
        return Some("surfshark_vpn");
    }
    let has_pia_token = combined
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| tok == "pia" || tok == "piavpn");
    if combined.contains("private internet access") || has_pia_token {
        return Some("pia_vpn");
    }
    if combined.contains("torguard") {
        return Some("torguard_vpn");
    }
    if combined.contains("lokinet") || combined.contains("i2p") {
        return Some("anon_overlay");
    }

    None
}

impl NetworkMuxer {
    pub fn new(repo_dir: &Path, privacy: Arc<PrivacyManager>) -> Arc<Self> {
        Arc::new(Self {
            repo_dir: repo_dir.to_path_buf(),
            privacy,
            lanes: Mutex::new(HashMap::new()),
            seq: std::sync::atomic::AtomicUsize::new(1),
        })
    }

    pub async fn discover_vpn_interfaces(&self) -> Vec<VpnInterface> {
        #[cfg(not(windows))]
        {
            return Vec::new();
        }
        #[cfg(windows)]
        {
            let ps = r#"$ips=@{}; Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { if(-not $ips.ContainsKey($_.ifIndex)){ $ips[$_.ifIndex]=$_.IPAddress } }; $out=@(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'Proton|PVPN|Mullvad|IVPN|AirVPN|Njalla|Azire|Cryptostorm|Riseup|Windscribe|Nord|Surfshark|Private Internet|TorGuard|Lokinet|OVPN' -or $_.InterfaceDescription -match 'Proton|PVPN|Mullvad|IVPN|AirVPN|Njalla|Azire|Cryptostorm|Riseup|Windscribe|Nord|Surfshark|Private Internet|TorGuard|Lokinet|OVPN' } | ForEach-Object { [PSCustomObject]@{ name=$_.Name; description=$_.InterfaceDescription; status=[string]$_.Status; ipv4=if($ips.ContainsKey($_.ifIndex)){$ips[$_.ifIndex]}else{''}; kind='anonymous_vpn' } }); ConvertTo-Json -InputObject $out -Compress"#;
            match run_hidden_command(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-Command", ps],
                None,
                Duration::from_secs(5),
            )
            .await
            {
                Ok((true, raw)) => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() || trimmed == "null" {
                        return Vec::new();
                    }
                    let parsed = if trimmed.starts_with('[') {
                        serde_json::from_str::<Vec<VpnInterface>>(trimmed).unwrap_or_default()
                    } else if let Ok(single) = serde_json::from_str::<VpnInterface>(trimmed) {
                        vec![single]
                    } else {
                        Vec::new()
                    };
                    parsed
                        .into_iter()
                        .filter_map(|mut v| {
                            classify_anonymous_vpn(&v.name, &v.description).map(|kind| {
                                v.kind = kind.to_string();
                                v
                            })
                        })
                        .collect()
                }
                _ => Vec::new(),
            }
        }
    }

    pub async fn status(&self) -> MuxStatus {
        let pstat = self.privacy.status().await;
        let vpns = self.discover_vpn_interfaces().await;
        let mut summaries = {
            let guard = self.lanes.lock().expect("muxer lanes lock");
            guard
                .values()
                .map(|l| MuxLaneSummary {
                    lane_id: l.config.lane_id.clone(),
                    kind: l.config.kind.clone(),
                    label: l.config.label.clone(),
                    proxy: l.config.socks_proxy.clone(),
                    vpn_interface: l.config.vpn_interface.clone(),
                    vpn_ip: l.config.vpn_ip.clone(),
                    ephemeral: l.config.ephemeral,
                    clandestine: l.config.clandestine,
                    dns_leak_protection: !l.config.socks_proxy.is_empty() || l.config.clandestine,
                    browser: l.browser.current_state(),
                })
                .collect::<Vec<_>>()
        };
        summaries.sort_by(|a, b| a.lane_id.cmp(&b.lane_id));
        MuxStatus {
            ok: true,
            active_lanes: summaries.len(),
            lanes: summaries,
            vpn_interfaces: vpns,
            tor_running: pstat.tor_running,
            tor_socks_addr: pstat.tor_socks_addr,
            clandestine_active: pstat.clandestine,
        }
    }

    /// Returns an existing muxer lane if already open, or opens a fresh one without disturbing live Chromium state.
    pub async fn ensure_lane(&self, req: MuxOpenReq) -> Result<MuxLaneSummary, CoreError> {
        let lid = req.lane_id.trim();
        if !lid.is_empty() {
            let existing = {
                let guard = self.lanes.lock().expect("muxer lanes lock");
                guard.get(lid).cloned()
            };
            if let Some(lane) = existing {
                if !req.url.trim().is_empty() {
                    let _ = lane
                        .browser
                        .execute_action(BrowserActionReq {
                            action: "navigate".into(),
                            url: req.url.trim().to_string(),
                            clandestine: lane.config.clandestine,
                            ..Default::default()
                        })
                        .await;
                }
                let strict_dns = !lane.config.socks_proxy.is_empty() || lane.config.clandestine;
                return Ok(MuxLaneSummary {
                    lane_id: lane.config.lane_id.clone(),
                    kind: lane.config.kind.clone(),
                    label: lane.config.label.clone(),
                    proxy: lane.config.socks_proxy.clone(),
                    vpn_interface: lane.config.vpn_interface.clone(),
                    vpn_ip: lane.config.vpn_ip.clone(),
                    ephemeral: lane.config.ephemeral,
                    clandestine: lane.config.clandestine,
                    dns_leak_protection: strict_dns,
                    browser: lane.browser.current_state(),
                });
            }
        }
        self.open_lane(req).await
    }

    pub async fn open_lane(&self, req: MuxOpenReq) -> Result<MuxLaneSummary, CoreError> {
        let existing_id = req.lane_id.trim();
        if !existing_id.is_empty() && req.url.trim().is_empty() {
            let existing = {
                let guard = self.lanes.lock().expect("muxer lanes lock");
                guard.get(existing_id).cloned()
            };
            if let Some(lane) = existing {
                let strict_dns = !lane.config.socks_proxy.is_empty() || lane.config.clandestine;
                return Ok(MuxLaneSummary {
                    lane_id: lane.config.lane_id.clone(),
                    kind: lane.config.kind.clone(),
                    label: lane.config.label.clone(),
                    proxy: lane.config.socks_proxy.clone(),
                    vpn_interface: lane.config.vpn_interface.clone(),
                    vpn_ip: lane.config.vpn_ip.clone(),
                    ephemeral: lane.config.ephemeral,
                    clandestine: lane.config.clandestine,
                    dns_leak_protection: strict_dns,
                    browser: lane.browser.current_state(),
                });
            }
        }
        let kind_norm = match req.kind.trim().to_ascii_lowercase().as_str() {
            "tor" | "onion" | "clandestine" => "tor",
            "vpn" => "vpn",
            "direct" => "direct",
            _ => "secure_browser",
        };
        let pcfg = self.privacy.config();
        if (pcfg.block_standard_wire || pcfg.clandestine) && kind_norm == "direct" {
            return Err(CoreError::Upstream(
                "CLANDESTINE_FAIL_CLOSED: Cannot open a direct clearnet/NextDNS lane while Proton/Tor privacy mode is active; open a Tor or Proton VPN lane instead.".into(),
            ));
        }

        let seq = self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let lane_id = if req.lane_id.trim().is_empty() {
            format!("{kind_norm}-{seq}")
        } else {
            req.lane_id.trim().to_string()
        };

        let ephemeral = req.ephemeral.unwrap_or(true);
        let mut socks_proxy = req.socks_proxy.trim().to_string();
        let mut vpn_iface = req.vpn_interface.trim().to_string();
        let mut vpn_ip = req.vpn_ip.trim().to_string();
        let mut clandestine = kind_norm == "tor" || pcfg.clandestine;

        let http_client = match kind_norm {
            "tor" => {
                let tor_addr = self.privacy.ensure_tor_ready().await?;
                socks_proxy = format!("socks5://{tor_addr}");
                clandestine = true;
                self.privacy.build_tor_client(&tor_addr, Some(&lane_id))?
            }
            "vpn" => {
                if !socks_proxy.is_empty() {
                    let proxy = reqwest::Proxy::all(&socks_proxy)
                        .map_err(|e| CoreError::Upstream(format!("Invalid VPN proxy URL: {e}")))?;
                    reqwest::Client::builder()
                        .proxy(proxy)
                        .connect_timeout(Duration::from_secs(10))
                        .timeout(Duration::from_secs(25))
                        .build()?
                } else {
                    if !vpn_iface.is_empty() && classify_anonymous_vpn(&vpn_iface, "").is_none() {
                        return Err(CoreError::Upstream(format!(
                            "OPSEC_BLOCKED: Interface '{vpn_iface}' is not an approved anonymous privacy VPN (personal/work/split tunnels like FT-*, generic WireGuard, Tailscale, Cisco, Forti are blocked). Use Tor (socks5h://127.0.0.1:9050) or an approved anonymous VPN (Proton, Mullvad, IVPN, AirVPN, etc.)."
                        )));
                    }
                    if !vpn_ip.is_empty() && vpn_iface.is_empty() {
                        return Err(CoreError::Upstream(
                            "OPSEC_BLOCKED: Raw vpn_ip without a verified approved anonymous VPN adapter is blocked; specify an approved anonymous VPN interface or use a Tor lane.".into(),
                        ));
                    }
                    let vpns = self.discover_vpn_interfaces().await;
                    let chosen = if vpn_iface.is_empty() {
                        vpns.into_iter()
                            .find(|v| v.status.eq_ignore_ascii_case("Up") && !v.ipv4.is_empty())
                    } else {
                        vpns.into_iter().find(|v| {
                            v.status.eq_ignore_ascii_case("Up")
                                && !v.ipv4.is_empty()
                                && (v.name.eq_ignore_ascii_case(&vpn_iface) || v.ipv4 == vpn_iface)
                        })
                    };
                    if let Some(chosen) = chosen {
                        vpn_iface = chosen.name;
                        vpn_ip = chosen.ipv4;
                        self.privacy.build_vpn_client(&vpn_ip)?
                    } else {
                        return Err(CoreError::NotFound(
                            "OPSEC_BLOCKED: No approved anonymous privacy VPN interface is active (personal/work/split tunnels are excluded). Open a Tor lane (kind=\"tor\") or connect Proton/Mullvad/IVPN/AirVPN first.".into(),
                        ));
                    }
                }
            }
            _ => {
                if pcfg.clandestine || pcfg.block_standard_wire {
                    let transport = self.privacy.resolve_outbound_client(Some(&lane_id)).await?;
                    if !transport.tor_addr.is_empty() {
                        let raw = transport.tor_addr.trim();
                        if let Some(rest) = raw.strip_prefix("socks5h://") {
                            socks_proxy = format!("socks5://{rest}");
                        } else if raw.contains("://") {
                            socks_proxy = raw.to_string();
                        } else {
                            socks_proxy = format!("socks5://{raw}");
                        }
                    }
                    clandestine = true;
                    transport.client
                } else {
                    self.privacy.build_secure_direct_client()?
                }
            }
        };

        let strict_dns = !socks_proxy.is_empty();
        let browser = BrowserController::new_lane(
            &self.repo_dir,
            &lane_id,
            ephemeral,
            &socks_proxy,
            strict_dns,
            clandestine,
        );
        let label = if !req.label.trim().is_empty() {
            req.label.trim().to_string()
        } else if !vpn_iface.is_empty() {
            format!("VPN {vpn_iface} ({vpn_ip})")
        } else if kind_norm == "tor" {
            format!("Tor Circuit {lane_id}")
        } else {
            format!("Secure Ephemeral {lane_id}")
        };

        let lane = Arc::new(MuxLane {
            config: MuxLaneConfig {
                lane_id: lane_id.clone(),
                kind: kind_norm.into(),
                label,
                vpn_interface: vpn_iface,
                vpn_ip,
                socks_proxy,
                ephemeral,
                clandestine,
            },
            browser,
            http_client,
        });

        {
            let mut guard = self.lanes.lock().expect("muxer lanes lock");
            guard.insert(lane_id.clone(), Arc::clone(&lane));
        }

        if !req.url.trim().is_empty() {
            let mut nav = BrowserActionReq {
                action: "navigate".into(),
                url: req.url.trim().to_string(),
                clandestine,
                ..Default::default()
            };
            let _ = lane.browser.execute_action(std::mem::take(&mut nav)).await;
        }

        Ok(MuxLaneSummary {
            lane_id: lane.config.lane_id.clone(),
            kind: lane.config.kind.clone(),
            label: lane.config.label.clone(),
            proxy: lane.config.socks_proxy.clone(),
            vpn_interface: lane.config.vpn_interface.clone(),
            vpn_ip: lane.config.vpn_ip.clone(),
            ephemeral: lane.config.ephemeral,
            clandestine: lane.config.clandestine,
            dns_leak_protection: strict_dns,
            browser: lane.browser.current_state(),
        })
    }

    pub async fn close_lane(&self, lane_id: &str) -> bool {
        let removed = {
            let mut guard = self.lanes.lock().expect("muxer lanes lock");
            guard.remove(lane_id)
        };
        if let Some(lane) = removed {
            lane.browser.wipe_ephemeral().await;
            true
        } else {
            false
        }
    }

    pub async fn wipe_all(&self) -> usize {
        let all: Vec<Arc<MuxLane>> = {
            let mut guard = self.lanes.lock().expect("muxer lanes lock");
            guard.drain().map(|(_, v)| v).collect()
        };
        let count = all.len();
        join_all(all.into_iter().map(|l| async move { l.browser.wipe_ephemeral().await })).await;
        count
    }

    /// Executes a browser action on one lane OR concurrently across all specified lanes (`lanes: ["all"]` or explicit IDs).
    pub async fn execute_action(&self, req: MuxActionReq) -> Result<Vec<Value>, CoreError> {
        let target_lanes: Vec<Arc<MuxLane>> = {
            let guard = self.lanes.lock().expect("muxer lanes lock");
            if !req.lanes.is_empty() {
                if req.lanes.iter().any(|l| l.eq_ignore_ascii_case("all")) {
                    guard.values().cloned().collect()
                } else {
                    req.lanes
                        .iter()
                        .filter_map(|id| guard.get(id).cloned())
                        .collect()
                }
            } else if !req.lane_id.trim().is_empty() {
                guard.get(req.lane_id.trim()).cloned().into_iter().collect()
            } else {
                guard.values().cloned().collect()
            }
        };

        if target_lanes.is_empty() {
            return Err(CoreError::NotFound(
                "No matching active muxer lane(s); open a lane via /api/corset/mux/lane first".into(),
            ));
        }

        let base_req = req.browser_req.clone();
        let results = join_all(target_lanes.into_iter().map(|lane| {
            let mut action = base_req.clone();
            action.clandestine = action.clandestine || lane.config.clandestine;
            async move {
                match lane.browser.execute_action(action).await {
                    Ok((st, eval)) => json!({
                        "ok": true,
                        "lane_id": lane.config.lane_id,
                        "kind": lane.config.kind,
                        "vpn_interface": lane.config.vpn_interface,
                        "proxy": lane.config.socks_proxy,
                        "eval": eval,
                        "state": st,
                    }),
                    Err(e) => json!({
                        "ok": false,
                        "lane_id": lane.config.lane_id,
                        "error": e.to_string(),
                    }),
                }
            }
        }))
        .await;

        Ok(results)
    }

    /// Runs a simultaneous HTTP/search fanout across specified lanes (`lanes` or all active lanes).
    pub async fn fanout_search(
        &self,
        lane_ids: &[String],
        query: &str,
        scope: &str,
        search: &SearchEngine,
        cve_db: &CveDatabase,
    ) -> Result<Vec<Value>, CoreError> {
        let targets: Vec<Arc<MuxLane>> = {
            let guard = self.lanes.lock().expect("muxer lanes lock");
            if lane_ids.is_empty() || lane_ids.iter().any(|l| l.eq_ignore_ascii_case("all")) {
                guard.values().cloned().collect()
            } else {
                lane_ids.iter().filter_map(|id| guard.get(id).cloned()).collect()
            }
        };
        if targets.is_empty() {
            return Err(CoreError::NotFound(
                "No active muxer lanes for fanout".into(),
            ));
        }

        let results = join_all(targets.into_iter().map(|lane| {
            let q = query.to_string();
            let sc = scope.to_string();
            async move {
                let rep: SearchReport = search
                    .scour_with_client(
                        &q,
                        &sc,
                        6,
                        cve_db,
                        lane.config.clandestine,
                        Some(&lane.http_client),
                        if lane.config.socks_proxy.is_empty() { None } else { Some(lane.config.socks_proxy.as_str()) },
                    )
                    .await;
                json!({
                    "lane_id": lane.config.lane_id,
                    "kind": lane.config.kind,
                    "vpn_interface": lane.config.vpn_interface,
                    "report": rep,
                })
            }
        }))
        .await;
        Ok(results)
    }

    pub fn screenshot_for(&self, lane_id: &str) -> Option<Vec<u8>> {
        let lane = self.lanes.lock().expect("muxer lanes lock").get(lane_id).cloned()?;
        let bytes = lane.browser.current_screenshot_png();
        if bytes.is_empty() { None } else { Some(bytes) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_muxer_blocks_direct_in_clandestine_mode() {
        let pm = PrivacyManager::new(Path::new("."));
        pm.set_mode(Some(true), Some(true), Some(false), None, None, Some(true));
        let mux = NetworkMuxer::new(Path::new("."), pm);
        let res = mux
            .open_lane(MuxOpenReq {
                kind: "direct".into(),
                ..Default::default()
            })
            .await;
        assert!(res.is_err());
    }

    #[test]
    fn test_classify_anonymous_vpn_blocks_work_and_split_tunnels() {
        assert_eq!(classify_anonymous_vpn("FT-Korva-Split", "WireGuard Tunnel"), None);
        assert_eq!(classify_anonymous_vpn("FT-UDR", "WireGuard Tunnel"), None);
        assert_eq!(classify_anonymous_vpn("FT-JB-Split", "WireGuard Tunnel"), None);
        assert_eq!(classify_anonymous_vpn("Tailscale", "Tailscale Tunnel"), None);
        assert_eq!(classify_anonymous_vpn("Work-Corp", "Cisco AnyConnect"), None);
        assert_eq!(classify_anonymous_vpn("wg0", "WireGuard Tunnel"), None);

        assert_eq!(classify_anonymous_vpn("ProtonVPN", "ProtonVPN Tunnel"), Some("proton_vpn"));
        assert_eq!(classify_anonymous_vpn("Mullvad", "WireGuard Tunnel"), Some("mullvad_vpn"));
        assert_eq!(classify_anonymous_vpn("Mullvad", "Mullvad WireGuard"), Some("mullvad_vpn"));
        assert_eq!(classify_anonymous_vpn("IVPN", "Wintun Userspace Tunnel"), Some("ivpn"));
        assert_eq!(classify_anonymous_vpn("AirVPN", "Eddie Tunnel"), Some("airvpn"));
        assert_eq!(classify_anonymous_vpn("Mullvad-Split", "Mullvad WireGuard"), None);
    }

    #[tokio::test]
    async fn test_muxer_blocks_work_vpn_lanes() {
        let pm = PrivacyManager::new(Path::new("."));
        let mux = NetworkMuxer::new(Path::new("."), pm);

        for name in ["FT-Korva-Split", "FT-UDR", "FT-JB-Split", "wg0"] {
            let res = mux
                .open_lane(MuxOpenReq {
                    kind: "vpn".into(),
                    vpn_interface: name.into(),
                    ..Default::default()
                })
                .await;
            let err = res.expect_err("expected work tunnel to be blocked").to_string();
            assert!(err.contains("OPSEC_BLOCKED"), "unexpected error for {name}: {err}");
        }

        let raw_ip_res = mux
            .open_lane(MuxOpenReq {
                kind: "vpn".into(),
                vpn_ip: "10.99.0.2".into(),
                ..Default::default()
            })
            .await;
        let err = raw_ip_res.expect_err("expected raw vpn_ip to be blocked").to_string();
        assert!(err.contains("OPSEC_BLOCKED"), "unexpected error for raw ip: {err}");
    }
}
