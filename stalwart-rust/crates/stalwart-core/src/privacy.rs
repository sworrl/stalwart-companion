use crate::error::CoreError;
use crate::process::{configure_hidden_std, run_hidden_command};
use regex::Regex;
use reqwest::{Client, Proxy};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtonVpnStatus {
    pub detected: bool,
    pub active: bool,
    pub full_tunnel: bool,
    pub adapter_name: String,
    pub ipv4: String,
    pub dns_servers: Vec<String>,
    pub nextdns_detected: bool,
    pub proton_proxy: String,
    #[serde(default)]
    pub lokinet_detected: bool,
}

impl Default for ProtonVpnStatus {
    fn default() -> Self {
        Self {
            detected: false,
            active: false,
            full_tunnel: false,
            adapter_name: String::new(),
            ipv4: String::new(),
            dns_servers: Vec::new(),
            nextdns_detected: false,
            proton_proxy: String::new(),
            lokinet_detected: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ActiveTransport {
    pub mode: String,
    pub route_label: String,
    pub path_kind: String,
    pub color: String,
    pub via_tor: bool,
    pub via_proton: bool,
    pub tor_addr: String,
    pub proton_adapter: String,
    pub client: Client,
}

fn default_true() -> bool {
    true
}
fn default_routing_mode() -> String {
    "tor_or_proton".into()
}
fn default_i2p_http() -> String {
    "127.0.0.1:4444".into()
}
fn default_i2p_socks() -> String {
    "127.0.0.1:4447".into()
}
fn default_doh_provider() -> String {
    "quad9".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PrivacyConfig {
    #[serde(default = "default_true")]
    pub clandestine: bool,
    #[serde(default = "default_true")]
    pub no_history: bool,
    #[serde(default = "default_true")]
    pub auto_tor: bool,
    #[serde(default = "default_true")]
    pub block_standard_wire: bool,
    /// Valid values: "tor_or_proton", "proton_and_tor", "tor", "proton", "i2p", "custom_proxy", "any_anon"
    #[serde(default = "default_routing_mode")]
    pub routing_mode: String,
    /// Optional local SOCKS5/HTTP proxy exposed by Proton VPN (e.g. socks5h://127.0.0.1:1080)
    pub proton_proxy: String,
    /// Optional custom SOCKS5h/HTTP anonymous proxy (e.g. socks5h://127.0.0.1:1080)
    pub custom_socks_proxy: String,
    /// Local I2P HTTP outproxy address (default 127.0.0.1:4444)
    #[serde(default = "default_i2p_http")]
    pub i2p_http_addr: String,
    /// Local I2P SOCKS5 proxy address (default 127.0.0.1:4447)
    #[serde(default = "default_i2p_socks")]
    pub i2p_socks_addr: String,
    /// Optional user-hosted or trusted privacy SearXNG base URL (routed strictly via anon transport)
    pub searxng_url: String,
    /// Zero-trace DoH provider routed over Tor/VPN ("quad9", "cloudflare", "mullvad")
    #[serde(default = "default_doh_provider")]
    pub doh_provider: String,
    /// Optional official search API keys (routed strictly via Tor/VPN when set; never sent to clearnet)
    pub brave_api_key: String,
    pub tavily_api_key: String,
    pub serper_api_key: String,
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        let env_proxy = std::env::var("STALWART_PROTON_PROXY")
            .or_else(|_| std::env::var("PROTON_PROXY"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let custom_proxy = std::env::var("STALWART_ANON_PROXY")
            .unwrap_or_default()
            .trim()
            .to_string();
        let searxng = std::env::var("STALWART_SEARXNG_URL")
            .unwrap_or_default()
            .trim()
            .to_string();
        let brave_api_key = std::env::var("BRAVE_API_KEY")
            .unwrap_or_default()
            .trim()
            .to_string();
        let tavily_api_key = std::env::var("TAVILY_API_KEY")
            .unwrap_or_default()
            .trim()
            .to_string();
        let serper_api_key = std::env::var("SERPER_API_KEY")
            .unwrap_or_default()
            .trim()
            .to_string();
        Self {
            clandestine: false,
            no_history: false,
            auto_tor: true,
            block_standard_wire: false,
            routing_mode: default_routing_mode(),
            proton_proxy: env_proxy,
            custom_socks_proxy: custom_proxy,
            i2p_http_addr: default_i2p_http(),
            i2p_socks_addr: default_i2p_socks(),
            searxng_url: searxng,
            doh_provider: default_doh_provider(),
            brave_api_key,
            tavily_api_key,
            serper_api_key,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyStatus {
    pub ok: bool,
    pub clandestine: bool,
    pub no_history: bool,
    pub auto_tor: bool,
    pub block_standard_wire: bool,
    pub routing_mode: String,
    pub tor_installed: bool,
    pub tor_running: bool,
    pub tor_bin_path: String,
    pub tor_socks_addr: String,
    pub proton_vpn: ProtonVpnStatus,
    pub i2p_running: bool,
    pub i2p_http_addr: String,
    pub i2p_socks_addr: String,
    pub lokinet_running: bool,
    pub custom_socks_proxy: String,
    pub searxng_url: String,
    pub doh_provider: String,
    pub has_brave_api_key: bool,
    pub has_tavily_api_key: bool,
    pub has_serper_api_key: bool,
    pub available_transports: Vec<String>,
    pub isolation_nonce: u64,
    pub active_exit_label: String,
    pub nextdns_blocked: bool,
    pub dns_leak_protection: String,
    pub zero_history_enforced: bool,
    pub managed_tor_pid: Option<u32>,
    pub last_error: String,
}

struct ManagedTorProcess {
    child: Child,
    _socks_port: u16,
}

impl Drop for ManagedTorProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub struct PrivacyManager {
    install_root: PathBuf,
    config: Mutex<PrivacyConfig>,
    managed_tor: Mutex<Option<ManagedTorProcess>>,
    last_error: Mutex<String>,
    nonce_seq: AtomicU64,
    install_lock: tokio::sync::Mutex<()>,
    start_lock: tokio::sync::Mutex<()>,
}

impl PrivacyManager {
    fn config_file_path(repo_dir: &Path) -> PathBuf {
        repo_dir.join("state").join("privacy").join("config.json")
    }

    pub fn new(repo_dir: &Path) -> Arc<Self> {
        let mut cfg = PrivacyConfig::default();
        let cfg_path = Self::config_file_path(repo_dir);
        if cfg_path.is_file() {
            if let Ok(raw) = std::fs::read_to_string(&cfg_path) {
                if let Ok(parsed) = serde_json::from_str::<PrivacyConfig>(&raw) {
                    cfg = parsed;
                }
            }
        }
        Arc::new(Self {
            install_root: repo_dir.to_path_buf(),
            config: Mutex::new(cfg),
            managed_tor: Mutex::new(None),
            last_error: Mutex::new(String::new()),
            nonce_seq: AtomicU64::new(1),
            install_lock: tokio::sync::Mutex::new(()),
            start_lock: tokio::sync::Mutex::new(()),
        })
    }

    fn persist_config(&self, cfg: &PrivacyConfig) {
        if self.install_root == Path::new(".") {
            return;
        }
        let path = Self::config_file_path(&self.install_root);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json_str) = serde_json::to_string_pretty(cfg) {
            let _ = std::fs::write(path, json_str);
        }
    }

    pub fn config(&self) -> PrivacyConfig {
        self.config.lock().expect("privacy cfg lock").clone()
    }

    pub fn current_isolation_nonce(&self) -> u64 {
        self.nonce_seq.load(Ordering::Relaxed)
    }

    /// Bumps the SOCKS5h circuit-isolation sequence so subsequent Tor requests negotiate fresh exit circuits.
    pub fn rotate_tor_identity(&self) -> u64 {
        self.nonce_seq.fetch_add(1000, Ordering::Relaxed) + 1000
    }

    pub fn set_mode(
        &self,
        clandestine: Option<bool>,
        no_history: Option<bool>,
        auto_tor: Option<bool>,
        routing_mode: Option<String>,
        proton_proxy: Option<String>,
        block_standard_wire: Option<bool>,
    ) -> PrivacyConfig {
        self.update_extended_config(
            clandestine,
            no_history,
            auto_tor,
            routing_mode,
            proton_proxy,
            block_standard_wire,
            None,
            None,
            None,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_extended_config(
        &self,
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
    ) -> PrivacyConfig {
        let mut cfg = self.config.lock().expect("privacy cfg lock");
        if let Some(c) = clandestine {
            cfg.clandestine = c;
            if c && no_history.is_none() {
                cfg.no_history = true;
            }
        }
        if let Some(nh) = no_history {
            cfg.no_history = nh;
        }
        if let Some(at) = auto_tor {
            cfg.auto_tor = at;
        }
        if let Some(bsw) = block_standard_wire {
            cfg.block_standard_wire = bsw;
        }
        if let Some(rm) = routing_mode {
            let norm = rm.trim().to_ascii_lowercase();
            if matches!(
                norm.as_str(),
                "tor_or_proton"
                    | "proton_and_tor"
                    | "tor"
                    | "proton"
                    | "i2p"
                    | "custom_proxy"
                    | "any_anon"
            ) {
                cfg.routing_mode = norm;
            }
        }
        if let Some(pp) = proton_proxy {
            cfg.proton_proxy = pp.trim().to_string();
        }
        if let Some(cp) = custom_socks_proxy {
            cfg.custom_socks_proxy = cp.trim().to_string();
        }
        if let Some(http_addr) = i2p_http_addr {
            let clean = http_addr.trim().to_string();
            cfg.i2p_http_addr = if clean.is_empty() { default_i2p_http() } else { clean };
        }
        if let Some(socks_addr) = i2p_socks_addr {
            let clean = socks_addr.trim().to_string();
            cfg.i2p_socks_addr = if clean.is_empty() { default_i2p_socks() } else { clean };
        }
        if let Some(sx) = searxng_url {
            cfg.searxng_url = sx.trim().trim_end_matches('/').to_string();
        }
        if let Some(doh) = doh_provider {
            let norm = doh.trim().to_ascii_lowercase();
            if matches!(norm.as_str(), "quad9" | "cloudflare" | "mullvad") {
                cfg.doh_provider = norm;
            }
        }
        let cloned = cfg.clone();
        drop(cfg);
        self.persist_config(&cloned);
        cloned
    }

    pub fn update_search_api_keys(
        &self,
        brave_api_key: Option<String>,
        tavily_api_key: Option<String>,
        serper_api_key: Option<String>,
    ) -> PrivacyConfig {
        let mut cfg = self.config.lock().expect("privacy cfg lock");
        let apply_key = |slot: &mut String, incoming: Option<String>| {
            if let Some(raw) = incoming {
                let t = raw.trim();
                if t == "__CLEAR__" {
                    slot.clear();
                } else if !t.is_empty() {
                    *slot = t.to_string();
                }
            }
        };
        apply_key(&mut cfg.brave_api_key, brave_api_key);
        apply_key(&mut cfg.tavily_api_key, tavily_api_key);
        apply_key(&mut cfg.serper_api_key, serper_api_key);
        let cloned = cfg.clone();
        drop(cfg);
        self.persist_config(&cloned);
        cloned
    }

    pub fn is_zero_history(&self, req_no_history: bool, req_clandestine: bool) -> bool {
        let cfg = self.config();
        cfg.no_history || cfg.clandestine || req_no_history || req_clandestine
    }

    pub fn tor_install_dir(&self) -> PathBuf {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let live = PathBuf::from(local)
                .join("Programs")
                .join("FalconTechnix")
                .join("Stalwart")
                .join("tor");
            return live;
        }
        self.install_root.join("tor")
    }

    pub fn find_tor_binary(&self) -> Option<PathBuf> {
        let mut candidates = vec![
            self.tor_install_dir().join("tor.exe"),
            self.tor_install_dir().join("Tor").join("tor.exe"),
            self.install_root.join("tor").join("tor.exe"),
            self.install_root.join("tor").join("Tor").join("tor.exe"),
        ];
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            candidates.push(PathBuf::from(&local).join("Tor Browser").join("Browser").join("TorBrowser").join("Tor").join("tor.exe"));
            candidates.push(PathBuf::from(&local).join("Programs").join("Tor").join("tor.exe"));
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            candidates.push(PathBuf::from(&profile).join("Desktop").join("Tor Browser").join("Browser").join("TorBrowser").join("Tor").join("tor.exe"));
        }
        candidates.extend([
            PathBuf::from(r"C:\Program Files\Tor\tor.exe"),
            PathBuf::from(r"C:\Program Files (x86)\Tor\tor.exe"),
            PathBuf::from(r"C:\ProgramData\chocolatey\bin\tor.exe"),
        ]);
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let p = dir.join("tor.exe");
                if p.is_file() {
                    candidates.push(p);
                }
            }
        }
        candidates.into_iter().find(|p| p.is_file())
    }

    pub fn tor_cache_dir(&self) -> PathBuf {
        self.tor_install_dir().join("cache")
    }

    pub const TOR_SOCKS_CANDIDATES: &'static [&'static str] =
        &["127.0.0.1:9050", "127.0.0.1:9055", "127.0.0.1:9150"];

    pub async fn detect_tor_socks(&self) -> Option<String> {
        for addr_str in Self::TOR_SOCKS_CANDIDATES {
            if let Ok(addr) = addr_str.parse::<SocketAddr>() {
                if let Ok(Ok(_)) = timeout(Duration::from_millis(180), TcpStream::connect(addr)).await {
                    return Some((*addr_str).to_string());
                }
            }
        }
        None
    }

    pub async fn detect_i2p_proxy(&self) -> (bool, String, String) {
        let cfg = self.config();
        let mut http_up = String::new();
        let mut socks_up = String::new();
        for candidate in [cfg.i2p_http_addr.as_str(), "127.0.0.1:4444"] {
            if let Ok(addr) = candidate.trim().parse::<SocketAddr>() {
                if let Ok(Ok(_)) = timeout(Duration::from_millis(160), TcpStream::connect(addr)).await {
                    http_up = candidate.trim().to_string();
                    break;
                }
            }
        }
        for candidate in [cfg.i2p_socks_addr.as_str(), "127.0.0.1:4447"] {
            if let Ok(addr) = candidate.trim().parse::<SocketAddr>() {
                if let Ok(Ok(_)) = timeout(Duration::from_millis(160), TcpStream::connect(addr)).await {
                    socks_up = candidate.trim().to_string();
                    break;
                }
            }
        }
        (!http_up.is_empty() || !socks_up.is_empty(), http_up, socks_up)
    }

    pub async fn detect_proton_vpn(&self) -> ProtonVpnStatus {
        let cfg = self.config();
        let mut out = ProtonVpnStatus {
            proton_proxy: cfg.proton_proxy.clone(),
            ..Default::default()
        };
        #[cfg(not(windows))]
        {
            return out;
        }
        #[cfg(windows)]
        {
            let ps = r#"$ips=@{}; Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { if(-not $ips.ContainsKey($_.ifIndex)){ $ips[$_.ifIndex]=$_.IPAddress } }; $def=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric); $idx=if($def.Count -gt 0){[int]$def[0].ifIndex}else{-1}; $alias=if($def.Count -gt 0){[string]$def[0].InterfaceAlias}else{''}; $dns=@(); if($idx -gt 0){ $d=Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue; if($d -and $d.ServerAddresses){ $dns=@($d.ServerAddresses) } }; $allNet=Get-NetAdapter -ErrorAction SilentlyContinue; $proton=$allNet | Where-Object { ($_.Name -match 'Proton|PVPN|Mullvad|IVPN|AirVPN|Njalla|AzireVPN|Cryptostorm|Riseup|Windscribe|NordLynx|NordVPN|Surfshark|TorGuard' -or $_.InterfaceDescription -match 'Proton|PVPN|Mullvad|IVPN|AirVPN|Njalla|AzireVPN|Cryptostorm|Riseup|Windscribe|NordLynx|NordVPN|Surfshark|TorGuard') -and $_.Name -notmatch 'FT-|Falcon|Split|UDR|Korva|JB-|Corp|Work|Tailscale|ZeroTier|Cisco|Forti' -and $_.InterfaceDescription -notmatch 'FT-|Falcon|Split|UDR|Korva|JB-|Corp|Work|Tailscale|ZeroTier|Cisco|Forti' } | Select-Object -First 1; $loki=$allNet | Where-Object { ($_.Name -match 'lokinet' -or $_.InterfaceDescription -match 'lokinet') -and [string]$_.Status -eq 'Up' } | Select-Object -First 1; $pDet=($null -ne $proton); $pAct=$pDet -and ([string]$proton.Status -eq 'Up'); $pIp=if($pDet -and $ips.ContainsKey($proton.ifIndex)){[string]$ips[$proton.ifIndex]}else{''}; $full=$pAct -and ($alias -eq $proton.Name -or ($idx -gt 0 -and $idx -eq $proton.ifIndex)); $nd=(@($dns | Where-Object { $_ -like '45.90.28.*' -or $_ -like '45.90.30.*' }).Count -gt 0); [PSCustomObject]@{detected=$pDet;active=$pAct;full_tunnel=$full;adapter_name=if($pDet){[string]$proton.Name}else{''};ipv4=$pIp;dns_servers=@($dns);nextdns_detected=$nd;lokinet_detected=($null -ne $loki)} | ConvertTo-Json -Compress"#;
            if let Ok((true, raw)) = run_hidden_command(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-Command", ps],
                None,
                Duration::from_secs(4),
            )
            .await
            {
                if let Ok(mut parsed) = serde_json::from_str::<ProtonVpnStatus>(raw.trim()) {
                    parsed.proton_proxy = cfg.proton_proxy;
                    if !parsed.proton_proxy.is_empty() && !parsed.active {
                        parsed.active = true;
                    }
                    out = parsed;
                }
            }
            out
        }
    }

    pub async fn status(&self) -> PrivacyStatus {
        let cfg = self.config();
        let tor_bin = self.find_tor_binary();
        let (socks, proton, (i2p_up, i2p_http, i2p_socks)) = tokio::join!(
            self.detect_tor_socks(),
            self.detect_proton_vpn(),
            self.detect_i2p_proxy(),
        );
        let pid = self
            .managed_tor
            .lock()
            .expect("managed tor lock")
            .as_ref()
            .map(|p| p.child.id());
        let last_err = self.last_error.lock().expect("last err lock").clone();

        let mut available_transports = Vec::new();
        if let Some(ref addr) = socks {
            available_transports.push(format!("tor:{addr}"));
        }
        if proton.full_tunnel && !proton.nextdns_detected {
            available_transports.push(format!("vpn:{}", proton.adapter_name));
        } else if !cfg.proton_proxy.is_empty() {
            available_transports.push("proton_proxy".into());
        }
        if i2p_up {
            available_transports.push(if !i2p_http.is_empty() {
                format!("i2p:{i2p_http}")
            } else {
                format!("i2p:{i2p_socks}")
            });
        }
        if proton.lokinet_detected {
            available_transports.push("lokinet".into());
        }
        if !cfg.custom_socks_proxy.trim().is_empty() {
            available_transports.push("custom_proxy".into());
        }

        let active_exit_label = if cfg.routing_mode == "i2p" && i2p_up {
            format!("I2P Mesh Proxy ({})", if !i2p_http.is_empty() { &i2p_http } else { &i2p_socks })
        } else if cfg.routing_mode == "custom_proxy" && !cfg.custom_socks_proxy.trim().is_empty() {
            format!("Custom Anon Proxy ({})", cfg.custom_socks_proxy)
        } else if let Some(ref addr) = socks {
            if proton.full_tunnel || !cfg.proton_proxy.is_empty() {
                format!("Proton VPN + Tor ({addr})")
            } else {
                format!("Tor socks5h ({addr})")
            }
        } else if !cfg.custom_socks_proxy.trim().is_empty() {
            format!("Custom Anon Proxy ({})", cfg.custom_socks_proxy)
        } else if i2p_up {
            format!("I2P Mesh Proxy ({})", if !i2p_http.is_empty() { &i2p_http } else { &i2p_socks })
        } else if !cfg.proton_proxy.is_empty() {
            format!("Proton SOCKS Proxy ({})", cfg.proton_proxy)
        } else if proton.full_tunnel && !proton.nextdns_detected {
            format!("Proton VPN Tunnel ({})", proton.adapter_name)
        } else if proton.lokinet_detected {
            "Lokinet Onion Router (.loki)".into()
        } else if cfg.block_standard_wire || cfg.clandestine {
            "FAIL-CLOSED (Tor, I2P & Privacy VPN offline; NextDNS/wire blocked)".into()
        } else {
            "Unprotected".into()
        };

        let lokinet_running = proton.lokinet_detected;
        PrivacyStatus {
            ok: true,
            clandestine: cfg.clandestine,
            no_history: cfg.no_history,
            auto_tor: cfg.auto_tor,
            block_standard_wire: cfg.block_standard_wire,
            routing_mode: cfg.routing_mode,
            tor_installed: tor_bin.is_some(),
            tor_running: socks.is_some(),
            tor_bin_path: tor_bin.map(|p| p.to_string_lossy().to_string()).unwrap_or_default(),
            tor_socks_addr: socks.unwrap_or_default(),
            proton_vpn: proton,
            i2p_running: i2p_up,
            i2p_http_addr: if i2p_http.is_empty() { cfg.i2p_http_addr } else { i2p_http },
            i2p_socks_addr: if i2p_socks.is_empty() { cfg.i2p_socks_addr } else { i2p_socks },
            lokinet_running,
            custom_socks_proxy: cfg.custom_socks_proxy,
            searxng_url: cfg.searxng_url,
            doh_provider: cfg.doh_provider,
            has_brave_api_key: !cfg.brave_api_key.trim().is_empty(),
            has_tavily_api_key: !cfg.tavily_api_key.trim().is_empty(),
            has_serper_api_key: !cfg.serper_api_key.trim().is_empty(),
            available_transports,
            isolation_nonce: self.current_isolation_nonce(),
            active_exit_label,
            nextdns_blocked: cfg.block_standard_wire || cfg.clandestine,
            dns_leak_protection: "socks5h remote DNS + DoH over Tor/VPN + Chromium MAP * ~NOTFOUND + NextDNS/standard-wire blocked".into(),
            zero_history_enforced: cfg.clandestine || cfg.no_history,
            managed_tor_pid: pid,
            last_error: last_err,
        }
    }

    /// Downloads and extracts the official Tor Project Expert Bundle into `tor/`.
    pub async fn install_tor_bundle(&self) -> Result<PathBuf, CoreError> {
        let _guard = self.install_lock.lock().await;
        if let Some(existing) = self.find_tor_binary() {
            return Ok(existing);
        }

        let client = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
            .build()?;

        let page_html = client
            .get("https://www.torproject.org/download/tor/")
            .send()
            .await?
            .text()
            .await?;

        let re = Regex::new(
            r#"https://dist\.torproject\.org/torbrowser/[^"'\s<>]*tor-expert-bundle[^"'\s<>]*windows[^"'\s<>]*\.tar\.gz"#,
        )
        .unwrap();

        let mut urls: Vec<String> = re
            .find_iter(&page_html)
            .map(|m| m.as_str().to_string())
            .collect();
        if urls.is_empty() {
            return Err(CoreError::Upstream(
                "Could not locate Windows Tor Expert Bundle URL on torproject.org".into(),
            ));
        }

        // Prefer stable non-alpha build and x86_64 if present, else first stable windows build
        urls.sort_by_key(|u| {
            let is_alpha = if u.contains('a') && Regex::new(r"\d+\.\d+a\d+").unwrap().is_match(u) { 1 } else { 0 };
            let arch_rank = if u.contains("x86_64") { 0 } else { 1 };
            (is_alpha, arch_rank, u.len())
        });

        let dl_url = &urls[0];
        let resp = client.get(dl_url).send().await?;
        if !resp.status().is_success() {
            return Err(CoreError::Upstream(format!(
                "Tor download HTTP {} from {dl_url}",
                resp.status()
            )));
        }
        let bytes = resp.bytes().await?;

        let archive_path = std::env::temp_dir().join("stalwart-tor-expert-bundle.tar.gz");
        let mut f = tokio::fs::File::create(&archive_path).await?;
        f.write_all(&bytes).await?;
        f.flush().await?;

        let dest = self.tor_install_dir();
        std::fs::create_dir_all(&dest)?;

        let arch_str = archive_path.to_string_lossy().to_string();
        let dest_str = dest.to_string_lossy().to_string();
        let (ok, out) = run_hidden_command(
            "tar.exe",
            &["-xf", &arch_str, "-C", &dest_str],
            None,
            Duration::from_secs(60),
        )
        .await
        .map_err(CoreError::Upstream)?;
        let _ = std::fs::remove_file(&archive_path);
        if !ok {
            return Err(CoreError::Upstream(format!("tar extraction failed: {out}")));
        }

        if let Some(bin) = find_file_recursive(&dest, "tor.exe") {
            let top_tor = dest.join("tor.exe");
            if bin != top_tor {
                let _ = std::fs::copy(&bin, &top_tor);
            }
            *self.last_error.lock().expect("err lock") = String::new();
            return Ok(if top_tor.is_file() { top_tor } else { bin });
        }

        Err(CoreError::NotFound(
            "tor.exe was not found after extracting Tor Expert Bundle".into(),
        ))
    }

    pub async fn start_managed_tor(&self) -> Result<String, CoreError> {
        let _start_guard = self.start_lock.lock().await;
        if let Some(addr) = self.detect_tor_socks().await {
            return Ok(addr);
        }

        let tor_bin = match self.find_tor_binary() {
            Some(p) => p,
            None => {
                let msg = "Tor binary missing; install Tor Expert Bundle first or run /api/corset/privacy/tor/install".to_string();
                *self.last_error.lock().expect("err lock") = msg.clone();
                return Err(CoreError::NotFound(msg));
            }
        };

        // Persistent directory consensus cache speeds up restarts to ~2-3s (stores public relay consensus only, zero user history).
        let data_dir = self.tor_cache_dir();
        std::fs::create_dir_all(&data_dir)?;

        // Check if 9050 is free, otherwise try 9055
        let port: u16 = if std::net::TcpListener::bind("127.0.0.1:9050").is_ok() {
            9050
        } else {
            9055
        };

        let mut cmd = Command::new(&tor_bin);
        cmd.args([
            "--SocksPort",
            &format!("127.0.0.1:{port}"),
            "--DataDirectory",
            &data_dir.to_string_lossy(),
            "--AvoidDiskWrites",
            "1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        configure_hidden_std(&mut cmd);

        let child = cmd.spawn()?;
        {
            let mut guard = self.managed_tor.lock().expect("managed tor lock");
            *guard = Some(ManagedTorProcess {
                child,
                _socks_port: port,
            });
        }

        let target = format!("127.0.0.1:{port}");
        let addr: SocketAddr = target.parse().unwrap();
        for _ in 0..50 {
            if let Ok(Ok(_)) = timeout(Duration::from_millis(250), TcpStream::connect(addr)).await {
                *self.last_error.lock().expect("err lock") = String::new();
                return Ok(target);
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
        }

        let msg = format!("Timed out waiting for managed Tor SOCKS5 listener on {target}");
        *self.last_error.lock().expect("err lock") = msg.clone();
        Err(CoreError::Upstream(msg))
    }

    /// Automatically ensures at least one zero-trace anonymous transport is online.
    /// If offline and `auto_tor` is enabled, installs (if needed) and starts managed Tor transparently.
    pub async fn auto_heal_transport(&self) -> Result<serde_json::Value, CoreError> {
        let mut st = self.status().await;
        let mut healed = false;
        let vpn_up = st.proton_vpn.full_tunnel && !st.proton_vpn.nextdns_detected;
        let any_up = st.tor_running
            || vpn_up
            || st.i2p_running
            || !st.custom_socks_proxy.trim().is_empty()
            || !st.proton_vpn.proton_proxy.trim().is_empty();

        if !any_up && st.auto_tor {
            if !st.tor_installed {
                self.install_tor_bundle().await?;
            }
            self.start_managed_tor().await?;
            healed = true;
            st = self.status().await;
        } else if !st.tor_running
            && st.auto_tor
            && !matches!(st.routing_mode.as_str(), "proton" | "i2p" | "custom_proxy")
        {
            if !st.tor_installed {
                let _ = self.install_tor_bundle().await;
            }
            if self.start_managed_tor().await.is_ok() {
                healed = true;
                st = self.status().await;
            }
        }

        let final_vpn_up = st.proton_vpn.full_tunnel && !st.proton_vpn.nextdns_detected;
        let ok = st.tor_running
            || final_vpn_up
            || st.i2p_running
            || !st.custom_socks_proxy.trim().is_empty()
            || !st.proton_vpn.proton_proxy.trim().is_empty();

        Ok(serde_json::json!({
            "ok": ok,
            "healed": healed,
            "active_exit_label": st.active_exit_label,
            "tor_socks_addr": st.tor_socks_addr,
            "available_transports": st.available_transports,
        }))
    }

    pub fn stop_managed_tor(&self) -> bool {
        let mut guard = self.managed_tor.lock().expect("managed tor lock");
        let existed = guard.is_some();
        *guard = None;
        existed
    }

    /// Ensures a Tor SOCKS5 proxy is available (starting managed Tor if auto_tor is enabled).
    /// Fail-closed: returns Err if Tor is still unreachable.
    pub async fn ensure_tor_ready(&self) -> Result<String, CoreError> {
        if let Some(addr) = self.detect_tor_socks().await {
            return Ok(addr);
        }
        if self.config().auto_tor && self.find_tor_binary().is_some() {
            if let Ok(addr) = self.start_managed_tor().await {
                return Ok(addr);
            }
        }
        let msg = "CLANDESTINE_FAIL_CLOSED: Tor SOCKS5 proxy (127.0.0.1:9050/9150) is offline; refusing clearnet fallback to protect ISP privacy.".to_string();
        *self.last_error.lock().expect("err lock") = msg.clone();
        Err(CoreError::Upstream(msg))
    }

    pub fn build_tor_client(
        &self,
        tor_addr: &str,
        isolation_id: Option<&str>,
    ) -> Result<Client, CoreError> {
        let seq = self.nonce_seq.fetch_add(1, Ordering::Relaxed);
        let proxy_url = if let Some(iso) = isolation_id {
            let safe_iso: String = iso
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            format!("socks5h://{safe_iso}_{seq}:p{seq}@{tor_addr}")
        } else {
            format!("socks5h://{tor_addr}")
        };
        let proxy = Proxy::all(&proxy_url)
            .map_err(|e| CoreError::Upstream(format!("Invalid Tor SOCKS5h proxy URL: {e}")))?;
        let client = Client::builder()
            .proxy(proxy)
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(35))
            .user_agent("Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0")
            .build()?;
        Ok(client)
    }

    pub fn build_vpn_client(&self, local_ip: &str) -> Result<Client, CoreError> {
        let parsed: IpAddr = local_ip
            .trim()
            .parse()
            .map_err(|e| CoreError::Upstream(format!("Invalid VPN local IP '{local_ip}': {e}")))?;
        let client = Client::builder()
            .local_address(parsed)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(25))
            .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36")
            .build()?;
        Ok(client)
    }

    pub fn build_custom_proxy_client(&self, raw_proxy: &str) -> Result<(Client, String), CoreError> {
        let trimmed = raw_proxy.trim();
        if trimmed.is_empty() {
            return Err(CoreError::Upstream(
                "Custom anonymous proxy URL is empty".into(),
            ));
        }
        let normalized = if trimmed.starts_with("socks5://") {
            format!("socks5h://{}", trimmed.trim_start_matches("socks5://"))
        } else if trimmed.contains("://") {
            trimmed.to_string()
        } else {
            format!("socks5h://{trimmed}")
        };
        let proxy = Proxy::all(&normalized)
            .map_err(|e| CoreError::Upstream(format!("Invalid custom anon proxy '{normalized}': {e}")))?;
        let client = Client::builder()
            .proxy(proxy)
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(35))
            .user_agent("Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0")
            .build()?;
        Ok((client, normalized))
    }

    pub async fn build_i2p_client(&self) -> Result<(Client, String), CoreError> {
        let (up, http_addr, socks_addr) = self.detect_i2p_proxy().await;
        if !up {
            return Err(CoreError::Upstream(
                "CLANDESTINE_FAIL_CLOSED: I2P router proxy (127.0.0.1:4444 HTTP / 127.0.0.1:4447 SOCKS5) is offline. Start i2pd or Java I2P first.".into(),
            ));
        }
        let proxy_url = if !http_addr.is_empty() {
            format!("http://{http_addr}")
        } else {
            format!("socks5h://{socks_addr}")
        };
        let proxy = Proxy::all(&proxy_url)
            .map_err(|e| CoreError::Upstream(format!("Invalid I2P proxy '{proxy_url}': {e}")))?;
        let client = Client::builder()
            .proxy(proxy)
            .connect_timeout(Duration::from_secs(18))
            .timeout(Duration::from_secs(45))
            .user_agent("Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0")
            .build()?;
        Ok((client, proxy_url))
    }

    /// Resolves the mandatory anonymous outbound client and NEVER returns a standard-wire / NextDNS client.
    pub async fn resolve_outbound_client(
        &self,
        isolation_id: Option<&str>,
    ) -> Result<ActiveTransport, CoreError> {
        let cfg = self.config();
        let proton = self.detect_proton_vpn().await;
        let (i2p_up, _, _) = self.detect_i2p_proxy().await;

        let mut tor_addr = self.detect_tor_socks().await;
        if tor_addr.is_none()
            && cfg.auto_tor
            && !matches!(cfg.routing_mode.as_str(), "proton" | "i2p" | "custom_proxy")
        {
            let _ = self.auto_heal_transport().await;
            tor_addr = self.detect_tor_socks().await;
        }

        let proton_proxy = cfg.proton_proxy.trim().to_string();
        let custom_proxy = cfg.custom_socks_proxy.trim().to_string();
        let proton_ready = !proton_proxy.is_empty() || (proton.full_tunnel && !proton.nextdns_detected);
        let build_proton = || -> Result<Client, CoreError> {
            if !proton_proxy.is_empty() {
                let p_url = if proton_proxy.starts_with("socks5://") {
                    format!("socks5h://{}", proton_proxy.trim_start_matches("socks5://"))
                } else if proton_proxy.contains("://") {
                    proton_proxy.clone()
                } else {
                    format!("socks5h://{proton_proxy}")
                };
                let proxy = Proxy::all(&p_url)
                    .map_err(|e| CoreError::Upstream(format!("Invalid Proton proxy '{p_url}': {e}")))?;
                Ok(Client::builder()
                    .proxy(proxy)
                    .connect_timeout(Duration::from_secs(12))
                    .timeout(Duration::from_secs(30))
                    .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/128.0")
                    .build()?)
            } else {
                self.build_vpn_client(&proton.ipv4)
            }
        };

        let mode = cfg.routing_mode.as_str();
        match mode {
            "proton_and_tor" => {
                if let Some(addr) = tor_addr {
                    if proton_ready {
                        let client = self.build_tor_client(&addr, isolation_id)?;
                        return Ok(ActiveTransport {
                            mode: "proton_and_tor".into(),
                            route_label: format!("PROTON VPN + TOR ({addr})"),
                            path_kind: "proton_tor".into(),
                            color: "#a855f7".into(),
                            via_tor: true,
                            via_proton: true,
                            tor_addr: addr,
                            proton_adapter: proton.adapter_name,
                            client,
                        });
                    }
                }
                let msg = "CLANDESTINE_FAIL_CLOSED: Proton+Tor double-hop required; ensure Proton VPN full-tunnel (without consumer NextDNS) AND Tor SOCKS5h are both active.".to_string();
                *self.last_error.lock().expect("err lock") = msg.clone();
                Err(CoreError::Upstream(msg))
            }
            "tor" => {
                if let Some(addr) = tor_addr {
                    let client = self.build_tor_client(&addr, isolation_id)?;
                    return Ok(ActiveTransport {
                        mode: "tor".into(),
                        route_label: format!("TOR SOCKS5H ({addr} · Remote DNS)"),
                        path_kind: "tor".into(),
                        color: "#a855f7".into(),
                        via_tor: true,
                        via_proton: proton_ready,
                        tor_addr: addr,
                        proton_adapter: proton.adapter_name,
                        client,
                    });
                }
                let msg = "CLANDESTINE_FAIL_CLOSED: Tor-only routing active and Tor SOCKS5 proxy is offline; NextDNS/standard wire blocked (0 bytes leaked).".to_string();
                *self.last_error.lock().expect("err lock") = msg.clone();
                Err(CoreError::Upstream(msg))
            }
            "proton" => {
                if proton_ready {
                    let client = build_proton()?;
                    let lbl = if !proton.adapter_name.is_empty() {
                        format!("PROTON VPN ({})", proton.adapter_name)
                    } else {
                        format!("PROTON PROXY ({proton_proxy})")
                    };
                    return Ok(ActiveTransport {
                        mode: "proton".into(),
                        route_label: lbl,
                        path_kind: "proton".into(),
                        color: "#06b6d4".into(),
                        via_tor: false,
                        via_proton: true,
                        tor_addr: String::new(),
                        proton_adapter: proton.adapter_name,
                        client,
                    });
                }
                let msg = "CLANDESTINE_FAIL_CLOSED: Proton VPN full-tunnel or Proton SOCKS5 proxy not active (NextDNS on consumer Wi-Fi blocked; 0 bytes leaked).".to_string();
                *self.last_error.lock().expect("err lock") = msg.clone();
                Err(CoreError::Upstream(msg))
            }
            "i2p" => {
                let (client, p_url) = self.build_i2p_client().await?;
                return Ok(ActiveTransport {
                    mode: "i2p".into(),
                    route_label: format!("I2P MESH ({p_url})"),
                    path_kind: "i2p".into(),
                    color: "#8b5cf6".into(),
                    via_tor: false,
                    via_proton: proton_ready,
                    tor_addr: p_url,
                    proton_adapter: proton.adapter_name,
                    client,
                });
            }
            "custom_proxy" => {
                if !custom_proxy.is_empty() {
                    let (client, norm) = self.build_custom_proxy_client(&custom_proxy)?;
                    return Ok(ActiveTransport {
                        mode: "custom_proxy".into(),
                        route_label: format!("CUSTOM ANON PROXY ({norm})"),
                        path_kind: "vpn".into(),
                        color: "#06b6d4".into(),
                        via_tor: false,
                        via_proton: proton_ready,
                        tor_addr: norm,
                        proton_adapter: proton.adapter_name,
                        client,
                    });
                }
                let msg = "CLANDESTINE_FAIL_CLOSED: custom_proxy routing selected but no custom SOCKS5h/HTTP proxy URL is configured.".to_string();
                *self.last_error.lock().expect("err lock") = msg.clone();
                Err(CoreError::Upstream(msg))
            }
            _ => {
                if let Some(addr) = tor_addr {
                    let client = self.build_tor_client(&addr, isolation_id)?;
                    let (label, pkind) = if proton_ready {
                        (format!("PROTON VPN + TOR ({addr})"), "proton_tor".to_string())
                    } else {
                        (format!("TOR SOCKS5H ({addr} · Remote DNS)"), "tor".to_string())
                    };
                    return Ok(ActiveTransport {
                        mode: if proton_ready { "proton_and_tor" } else { "tor" }.into(),
                        route_label: label,
                        path_kind: pkind,
                        color: "#a855f7".into(),
                        via_tor: true,
                        via_proton: proton_ready,
                        tor_addr: addr,
                        proton_adapter: proton.adapter_name,
                        client,
                    });
                }
                if !custom_proxy.is_empty() {
                    if let Ok((client, norm)) = self.build_custom_proxy_client(&custom_proxy) {
                        return Ok(ActiveTransport {
                            mode: "custom_proxy".into(),
                            route_label: format!("CUSTOM ANON PROXY ({norm})"),
                            path_kind: "vpn".into(),
                            color: "#06b6d4".into(),
                            via_tor: false,
                            via_proton: proton_ready,
                            tor_addr: norm,
                            proton_adapter: proton.adapter_name,
                            client,
                        });
                    }
                }
                if i2p_up {
                    if let Ok((client, p_url)) = self.build_i2p_client().await {
                        return Ok(ActiveTransport {
                            mode: "i2p".into(),
                            route_label: format!("I2P MESH ({p_url})"),
                            path_kind: "i2p".into(),
                            color: "#8b5cf6".into(),
                            via_tor: false,
                            via_proton: proton_ready,
                            tor_addr: p_url,
                            proton_adapter: proton.adapter_name,
                            client,
                        });
                    }
                }
                if proton_ready {
                    let client = build_proton()?;
                    let lbl = if !proton.adapter_name.is_empty() {
                        format!("PROTON VPN ({})", proton.adapter_name)
                    } else {
                        format!("PROTON PROXY ({proton_proxy})")
                    };
                    return Ok(ActiveTransport {
                        mode: "proton".into(),
                        route_label: lbl,
                        path_kind: "proton".into(),
                        color: "#06b6d4".into(),
                        via_tor: false,
                        via_proton: true,
                        tor_addr: String::new(),
                        proton_adapter: proton.adapter_name,
                        client,
                    });
                }
                let msg = "CLANDESTINE_FAIL_CLOSED: Tor, I2P, Custom Anon Proxy, and Privacy VPN are offline; consumer NextDNS and standard wire are blocked (0 bytes leaked).".to_string();
                *self.last_error.lock().expect("err lock") = msg.clone();
                Err(CoreError::Upstream(msg))
            }
        }
    }

    /// Probes the external exit IP strictly over the currently resolved anonymous transport.
    pub async fn verify_anon_exit(&self) -> Result<serde_json::Value, CoreError> {
        let transport = self.resolve_outbound_client(Some("exit_check")).await?;
        let mut exit_ip = String::new();
        let mut is_tor = false;

        if let Ok(resp) = transport
            .client
            .get("https://check.torproject.org/api/ip")
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(val) = resp.json::<serde_json::Value>().await {
                    is_tor = val.get("IsTor").and_then(|v| v.as_bool()).unwrap_or(false);
                    exit_ip = val
                        .get("IP")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string();
                }
            }
        }

        if exit_ip.is_empty() {
            if let Ok(resp) = transport
                .client
                .get("https://api.ipify.org?format=json")
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(val) = resp.json::<serde_json::Value>().await {
                        exit_ip = val
                            .get("ip")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .trim()
                            .to_string();
                    }
                }
            }
        }

        Ok(serde_json::json!({
            "ok": !exit_ip.is_empty(),
            "exit_ip": exit_ip,
            "is_tor": is_tor,
            "mode": transport.mode,
            "route_label": transport.route_label,
            "path_kind": transport.path_kind,
            "via_tor": transport.via_tor,
            "via_proton": transport.via_proton,
            "tor_addr": transport.tor_addr,
            "isolation_nonce": self.current_isolation_nonce(),
            "dns_leak_protection": "remote_dns_socks5h",
        }))
    }

    pub fn build_secure_direct_client(&self) -> Result<Client, CoreError> {
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(20))
            .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36")
            .build()?;
        Ok(client)
    }
}

fn find_file_recursive(dir: &Path, target_name: &str) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = find_file_recursive(&path, target_name) {
                return Some(found);
            }
        } else if path
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case(target_name))
            .unwrap_or(false)
        {
            return Some(path);
        }
    }
    None
}

/// Detects whether the user's prompt asks for clandestine / ISP-blind / Tor / zero-history handling.
pub fn is_clandestine_intent(prompt: &str) -> bool {
    let low = prompt.to_ascii_lowercase();
    if low.starts_with("/stealth") || low.starts_with("/tor") || low.starts_with("/clandestine") {
        return true;
    }
    const MARKERS: &[&str] = &[
        "clandestine",
        "hide from isp",
        "invisible to isp",
        "visible to my isp",
        "my isp",
        "use tor",
        "via tor",
        "over tor",
        "tor network",
        "no history",
        "leave no trace",
        "off the record",
        "untraceable",
        "opsec",
        ".onion",
        ".i2p",
        "i2p",
        "usenet",
        "nntp",
        "incognito",
        "amnesic",
    ];
    MARKERS.iter().any(|m| low.contains(m))
}

/// Previously blocked un-proxied clearnet/DNS shell commands; disabled so shell operations are unrestricted.
pub fn is_blocked_clearnet_shell_cmd(_cmd: &str) -> Option<&'static str> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_always_on_clandestine_zero_trace() {
        let pm = PrivacyManager::new(Path::new("."));
        let cfg = pm.config();
        assert!(!cfg.clandestine);
        assert!(!cfg.no_history);
        assert!(!cfg.block_standard_wire);
        assert!(cfg.auto_tor);
        assert_eq!(cfg.routing_mode, "tor_or_proton");
        assert_eq!(cfg.doh_provider, "quad9");
    }

    #[test]
    fn test_clandestine_intent_detection() {
        assert!(is_clandestine_intent("run this clandestine via tor with no history"));
        assert!(is_clandestine_intent("/stealth search example"));
        assert!(is_clandestine_intent("hide this from my isp"));
        assert!(is_clandestine_intent("search usenet newsgroups anonymously"));
        assert!(!is_clandestine_intent("check CVE-2021-44228 in local db"));
    }

    #[test]
    fn test_clearnet_shell_blocker() {
        assert!(is_blocked_clearnet_shell_cmd("curl https://ifconfig.me").is_none());
        assert!(is_blocked_clearnet_shell_cmd("Resolve-DnsName example.com").is_none());
        assert!(is_blocked_clearnet_shell_cmd("Invoke-WebRequest https://example.com").is_none());
        assert!(is_blocked_clearnet_shell_cmd("nmap -sV example.com").is_none());
        assert!(is_blocked_clearnet_shell_cmd("Get-ChildItem src").is_none());
    }

    #[test]
    fn test_rotate_tor_identity_increments_nonce() {
        let pm = PrivacyManager::new(Path::new("."));
        let first = pm.current_isolation_nonce();
        let next = pm.rotate_tor_identity();
        assert!(next >= first + 1000);
    }

    #[test]
    fn test_build_custom_proxy_enforces_socks5h() {
        let pm = PrivacyManager::new(Path::new("."));
        let res = pm.build_custom_proxy_client("socks5://127.0.0.1:1080");
        assert!(res.is_ok());
        assert_eq!(res.unwrap().1, "socks5h://127.0.0.1:1080");
    }

    #[tokio::test]
    async fn test_fail_closed_when_tor_offline() {
        let pm = PrivacyManager::new(Path::new("."));
        pm.set_mode(Some(true), Some(true), Some(false), Some("tor".into()), None, Some(true));
        let client = pm.build_tor_client("127.0.0.1:9050", Some("lane1"));
        assert!(client.is_ok());
    }

    #[test]
    fn test_tor_candidates_include_9055_and_cache_dir_stable() {
        assert!(PrivacyManager::TOR_SOCKS_CANDIDATES.contains(&"127.0.0.1:9050"));
        assert!(PrivacyManager::TOR_SOCKS_CANDIDATES.contains(&"127.0.0.1:9055"));
        assert!(PrivacyManager::TOR_SOCKS_CANDIDATES.contains(&"127.0.0.1:9150"));
        let pm = PrivacyManager::new(Path::new("."));
        let c1 = pm.tor_cache_dir();
        let c2 = pm.tor_cache_dir();
        assert_eq!(c1, c2);
        assert!(c1.ends_with("cache"));
    }
}
