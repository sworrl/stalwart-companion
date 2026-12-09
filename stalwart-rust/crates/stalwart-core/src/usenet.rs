use crate::error::CoreError;
use crate::privacy::PrivacyManager;
use crate::search::{decode_html_entities, percent_encode, strip_html_tags};
use regex::Regex;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

fn default_nntp_port() -> u16 {
    563
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UsenetConfig {
    pub host: String,
    #[serde(default = "default_nntp_port")]
    pub port: u16,
    #[serde(default = "default_true")]
    pub use_tls: bool,
    pub username: String,
    pub password: String,
    #[serde(default = "default_true")]
    pub route_via_anon: bool,
    pub indexer_url: String,
    pub indexer_api_key: String,
}

impl Default for UsenetConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: default_nntp_port(),
            use_tls: true,
            username: String::new(),
            password: String::new(),
            route_via_anon: true,
            indexer_url: String::new(),
            indexer_api_key: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UsenetConfigUpdate {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub use_tls: Option<bool>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub route_via_anon: Option<bool>,
    pub indexer_url: Option<String>,
    pub indexer_api_key: Option<String>,
    pub clear_password: Option<bool>,
    pub clear_indexer_key: Option<bool>,
}

/// Public masked representation safe to return to the UI, SSE, or LLM context.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsenetConfigPublic {
    pub configured: bool,
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    pub username: String,
    pub has_password: bool,
    pub route_via_anon: bool,
    pub indexer_url: String,
    pub has_indexer_key: bool,
    pub indexer_configured: bool,
}

impl UsenetConfig {
    pub fn to_public(&self) -> UsenetConfigPublic {
        let host = self.host.trim().to_string();
        let idx_url = self.indexer_url.trim().to_string();
        UsenetConfigPublic {
            configured: !host.is_empty(),
            host,
            port: if self.port == 0 { 563 } else { self.port },
            use_tls: self.use_tls,
            username: self.username.trim().to_string(),
            has_password: !self.password.is_empty(),
            route_via_anon: self.route_via_anon,
            indexer_configured: !idx_url.is_empty(),
            indexer_url: idx_url,
            has_indexer_key: !self.indexer_api_key.is_empty(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XoverEntry {
    pub number: u64,
    pub subject: String,
    pub from: String,
    pub date: String,
    pub message_id: String,
    pub bytes: u64,
    pub lines: u64,
}

trait NntpIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> NntpIo for T {}

pub struct UsenetManager {
    repo_dir: PathBuf,
    config: Mutex<UsenetConfig>,
}

impl UsenetManager {
    fn config_path(repo_dir: &Path) -> PathBuf {
        repo_dir.join("state").join("privacy").join("usenet.json")
    }

    pub fn new(repo_dir: &Path) -> Arc<Self> {
        let mut cfg = UsenetConfig::default();
        let path = Self::config_path(repo_dir);
        if path.is_file() {
            if let Ok(raw) = std::fs::read_to_string(&path) {
                if let Ok(parsed) = serde_json::from_str::<UsenetConfig>(&raw) {
                    cfg = parsed;
                }
            }
        }
        Arc::new(Self {
            repo_dir: repo_dir.to_path_buf(),
            config: Mutex::new(cfg),
        })
    }

    pub fn config(&self) -> UsenetConfig {
        self.config.lock().expect("usenet cfg lock").clone()
    }

    pub fn public_config(&self) -> UsenetConfigPublic {
        self.config().to_public()
    }

    fn persist(&self, cfg: &UsenetConfig) -> Result<(), CoreError> {
        if self.repo_dir == Path::new(".") {
            return Ok(());
        }
        let path = Self::config_path(&self.repo_dir);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = serde_json::to_string_pretty(cfg)?;
        std::fs::write(path, text)?;
        Ok(())
    }

    pub fn update_config(&self, upd: UsenetConfigUpdate) -> Result<UsenetConfigPublic, CoreError> {
        let mut cfg = self.config.lock().expect("usenet cfg lock");
        if let Some(h) = upd.host {
            cfg.host = h.trim().to_string();
        }
        if let Some(p) = upd.port {
            if p > 0 {
                cfg.port = p;
            }
        }
        if let Some(t) = upd.use_tls {
            cfg.use_tls = t;
        }
        if let Some(u) = upd.username {
            cfg.username = u.trim().to_string();
        }
        if upd.clear_password.unwrap_or(false) {
            cfg.password.clear();
        } else if let Some(pw) = upd.password {
            if !pw.is_empty() {
                cfg.password = pw;
            }
        }
        if let Some(rva) = upd.route_via_anon {
            cfg.route_via_anon = rva;
        }
        if let Some(url) = upd.indexer_url {
            cfg.indexer_url = url.trim().trim_end_matches('/').to_string();
        }
        if upd.clear_indexer_key.unwrap_or(false) {
            cfg.indexer_api_key.clear();
        } else if let Some(key) = upd.indexer_api_key {
            if !key.trim().is_empty() {
                cfg.indexer_api_key = key.trim().to_string();
            }
        }
        let cloned = cfg.clone();
        drop(cfg);
        self.persist(&cloned)?;
        Ok(cloned.to_public())
    }

    pub fn clear_config(&self) -> Result<UsenetConfigPublic, CoreError> {
        let mut cfg = self.config.lock().expect("usenet cfg lock");
        *cfg = UsenetConfig::default();
        let pub_cfg = cfg.to_public();
        drop(cfg);
        if self.repo_dir != Path::new(".") {
            let path = Self::config_path(&self.repo_dir);
            if path.is_file() {
                let _ = std::fs::remove_file(path);
            }
        }
        Ok(pub_cfg)
    }

    async fn open_nntp_session(
        &self,
        privacy: &PrivacyManager,
    ) -> Result<(BufReader<Box<dyn NntpIo>>, String, String), CoreError> {
        let cfg = self.config();
        let host = cfg.host.trim().to_string();
        if host.is_empty() {
            return Err(CoreError::NotFound(
                "Usenet NNTP account not configured. Open the Privacy & Anon Hub (Shield icon) to set your NNTP host and credentials.".into(),
            ));
        }
        let port = if cfg.port == 0 { 563 } else { cfg.port };
        let pcfg = privacy.config();

        // Fail-closed anonymous transport selection for NNTP TCP
        let (stream, route_label) = self.connect_tcp_anon(&host, port, cfg.route_via_anon, privacy, &pcfg).await?;

        let mut reader: BufReader<Box<dyn NntpIo>> = if cfg.use_tls {
            let mut root_store = RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let tls_cfg = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| CoreError::Upstream(format!("TLS config error: {e}")))?
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let sni = ServerName::try_from(host.clone())
                .map_err(|e| CoreError::Upstream(format!("Invalid NNTP hostname '{host}': {e}")))?;
            let tls_stream = timeout(Duration::from_secs(18), connector.connect(sni, stream))
                .await
                .map_err(|_| CoreError::Upstream(format!("NNTPS TLS handshake timeout to {host}:{port}")))?
                .map_err(|e| CoreError::Upstream(format!("NNTPS TLS handshake failed: {e}")))?;
            BufReader::new(Box::new(tls_stream))
        } else {
            BufReader::new(Box::new(stream))
        };

        let greeting = nntp_read_line(&mut reader).await?;
        if !greeting.starts_with("200") && !greeting.starts_with("201") {
            return Err(CoreError::Upstream(format!("Unexpected NNTP greeting: {greeting}")));
        }

        if !cfg.username.trim().is_empty() {
            nntp_send_cmd(&mut reader, &format!("AUTHINFO USER {}", cfg.username.trim())).await?;
            let uresp = nntp_read_line(&mut reader).await?;
            if uresp.starts_with("381") {
                if cfg.password.is_empty() {
                    return Err(CoreError::Upstream("NNTP server requested password (381), but none is configured".into()));
                }
                nntp_send_cmd(&mut reader, &format!("AUTHINFO PASS {}", cfg.password)).await?;
                let presp = nntp_read_line(&mut reader).await?;
                if !presp.starts_with("281") && !presp.starts_with("250") {
                    return Err(CoreError::Upstream(format!("NNTP authentication failed: {presp}")));
                }
            } else if !uresp.starts_with("281") {
                return Err(CoreError::Upstream(format!("NNTP USER rejected: {uresp}")));
            }
        }

        Ok((reader, greeting, route_label))
    }

    async fn connect_tcp_anon(
        &self,
        host: &str,
        port: u16,
        route_via_anon: bool,
        privacy: &PrivacyManager,
        pcfg: &crate::privacy::PrivacyConfig,
    ) -> Result<(TcpStream, String), CoreError> {
        let force_anon = route_via_anon || pcfg.clandestine || pcfg.block_standard_wire;

        // 1. Check custom SOCKS5h proxy if explicitly requested
        if pcfg.routing_mode == "custom_proxy" && !pcfg.custom_socks_proxy.trim().is_empty() {
            if let Some((p_addr, auth)) = parse_socks_proxy_hostport(&pcfg.custom_socks_proxy) {
                let s = socks5h_connect_tcp(&p_addr, host, port, auth.as_ref()).await?;
                return Ok((s, format!("CUSTOM SOCKS5H ({p_addr} -> {host}:{port})")));
            }
        }

        // 2. Tor SOCKS5h (preferred default for NNTP with remote DNS)
        let mut tor_addr = privacy.detect_tor_socks().await;
        if tor_addr.is_none()
            && pcfg.auto_tor
            && privacy.find_tor_binary().is_some()
            && !matches!(pcfg.routing_mode.as_str(), "proton" | "i2p" | "custom_proxy")
        {
            if let Ok(addr) = privacy.start_managed_tor().await {
                tor_addr = Some(addr);
            }
        }
        if pcfg.routing_mode != "proton" {
            if let Some(ref addr) = tor_addr {
                let nonce = privacy.current_isolation_nonce();
                let iso_user = format!("nntp_{nonce}");
                let iso_pass = format!("p{nonce}");
                let s = socks5h_connect_tcp(addr, host, port, Some(&(iso_user, iso_pass))).await?;
                return Ok((s, format!("TOR SOCKS5H ({addr} · Remote DNS)")));
            }
        }

        // 3. Fallback to Custom SOCKS5h if set
        if !pcfg.custom_socks_proxy.trim().is_empty() {
            if let Some((p_addr, auth)) = parse_socks_proxy_hostport(&pcfg.custom_socks_proxy) {
                let s = socks5h_connect_tcp(&p_addr, host, port, auth.as_ref()).await?;
                return Ok((s, format!("CUSTOM SOCKS5H ({p_addr})")));
            }
        }

        // 4. Fallback to Proton SOCKS5 proxy if configured
        if !pcfg.proton_proxy.trim().is_empty() {
            if let Some((p_addr, auth)) = parse_socks_proxy_hostport(&pcfg.proton_proxy) {
                let s = socks5h_connect_tcp(&p_addr, host, port, auth.as_ref()).await?;
                return Ok((s, format!("PROTON SOCKS5H ({p_addr})")));
            }
        }

        // 5. Fallback to full-tunnel Privacy VPN adapter without consumer NextDNS
        let proton = privacy.detect_proton_vpn().await;
        if proton.full_tunnel && !proton.nextdns_detected {
            if let Ok(bind_ip) = proton.ipv4.trim().parse::<IpAddr>() {
                let resolved = tokio::net::lookup_host((host, port))
                    .await?
                    .find(|sa| sa.is_ipv4() == bind_ip.is_ipv4())
                    .ok_or_else(|| CoreError::Upstream(format!("Could not resolve {host}:{port}")))?;
                let sock = match bind_ip {
                    IpAddr::V4(v4) => {
                        let s = TcpSocket::new_v4()?;
                        s.bind(SocketAddr::new(IpAddr::V4(v4), 0))?;
                        s
                    }
                    IpAddr::V6(v6) => {
                        let s = TcpSocket::new_v6()?;
                        s.bind(SocketAddr::new(IpAddr::V6(v6), 0))?;
                        s
                    }
                };
                let stream = timeout(Duration::from_secs(15), sock.connect(resolved))
                    .await
                    .map_err(|_| CoreError::Upstream(format!("VPN TCP timeout connecting to {host}:{port}")))??;
                return Ok((stream, format!("PRIVACY VPN TUNNEL ({})", proton.adapter_name)));
            }
        }

        if force_anon {
            return Err(CoreError::Upstream(
                "CLANDESTINE_FAIL_CLOSED: Tor SOCKS5h and Privacy VPN are offline; refusing unproxied NNTP connection to protect ISP privacy (0 bytes leaked).".into(),
            ));
        }

        let stream = timeout(Duration::from_secs(15), TcpStream::connect((host, port)))
            .await
            .map_err(|_| CoreError::Upstream(format!("NNTP TCP connect timeout to {host}:{port}")))??;
        Ok((stream, "DIRECT TCP".into()))
    }

    pub async fn test_connection(&self, privacy: &PrivacyManager) -> Result<Value, CoreError> {
        let started = Instant::now();
        let (mut reader, greeting, route_label) = self.open_nntp_session(privacy).await?;
        let mut caps = Vec::new();
        if nntp_send_cmd(&mut reader, "CAPABILITIES").await.is_ok() {
            if let Ok(resp) = nntp_read_line(&mut reader).await {
                if resp.starts_with("101") {
                    if let Ok(lines) = nntp_read_multiline(&mut reader, 40).await {
                        caps = lines;
                    }
                }
            }
        }
        let _ = nntp_send_cmd(&mut reader, "QUIT").await;
        let latency_ms = started.elapsed().as_millis() as u64;
        let pub_cfg = self.public_config();
        Ok(json!({
            "ok": true,
            "host": pub_cfg.host,
            "port": pub_cfg.port,
            "tls": pub_cfg.use_tls,
            "authenticated": !pub_cfg.username.is_empty(),
            "route_label": route_label,
            "greeting": greeting,
            "capabilities": caps,
            "latency_ms": latency_ms,
        }))
    }

    pub async fn list_groups(
        &self,
        privacy: &PrivacyManager,
        wildmat: &str,
        limit: usize,
    ) -> Result<Value, CoreError> {
        let (mut reader, _, route_label) = self.open_nntp_session(privacy).await?;
        let pat = wildmat.trim();
        let cmd = if pat.is_empty() {
            "LIST ACTIVE".to_string()
        } else {
            format!("LIST ACTIVE {pat}")
        };
        nntp_send_cmd(&mut reader, &cmd).await?;
        let status = nntp_read_line(&mut reader).await?;
        if !status.starts_with("215") {
            let _ = nntp_send_cmd(&mut reader, "QUIT").await;
            return Err(CoreError::Upstream(format!("NNTP LIST ACTIVE failed: {status}")));
        }
        let lines = nntp_read_multiline(&mut reader, limit.clamp(1, 200)).await?;
        let _ = nntp_send_cmd(&mut reader, "QUIT").await;

        let groups: Vec<Value> = lines
            .into_iter()
            .filter_map(|ln| {
                let parts: Vec<&str> = ln.split_whitespace().collect();
                if parts.is_empty() {
                    return None;
                }
                let high = parts.get(1).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                let low = parts.get(2).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                Some(json!({
                    "group": parts[0],
                    "high": high,
                    "low": low,
                    "flag": parts.get(3).copied().unwrap_or(""),
                }))
            })
            .collect();

        Ok(json!({
            "ok": true,
            "route_label": route_label,
            "count": groups.len(),
            "groups": groups,
        }))
    }

    pub async fn group_info(&self, privacy: &PrivacyManager, group: &str) -> Result<Value, CoreError> {
        let g = group.trim();
        if g.is_empty() {
            return Err(CoreError::Upstream("Newsgroup name is required".into()));
        }
        let (mut reader, _, route_label) = self.open_nntp_session(privacy).await?;
        nntp_send_cmd(&mut reader, &format!("GROUP {g}")).await?;
        let resp = nntp_read_line(&mut reader).await?;
        let _ = nntp_send_cmd(&mut reader, "QUIT").await;
        if !resp.starts_with("211") {
            return Err(CoreError::Upstream(format!("NNTP GROUP '{g}' failed: {resp}")));
        }
        let parts: Vec<&str> = resp.split_whitespace().collect();
        let count = parts.get(1).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        let low = parts.get(2).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        let high = parts.get(3).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        Ok(json!({
            "ok": true,
            "route_label": route_label,
            "group": g,
            "count": count,
            "low": low,
            "high": high,
        }))
    }

    pub async fn search_headers(
        &self,
        privacy: &PrivacyManager,
        group: &str,
        query: &str,
        scan_count: usize,
        limit: usize,
    ) -> Result<Value, CoreError> {
        let g = group.trim();
        if g.is_empty() {
            return Err(CoreError::Upstream("Newsgroup name is required for search_headers".into()));
        }
        let (mut reader, _, route_label) = self.open_nntp_session(privacy).await?;
        nntp_send_cmd(&mut reader, &format!("GROUP {g}")).await?;
        let gresp = nntp_read_line(&mut reader).await?;
        if !gresp.starts_with("211") {
            let _ = nntp_send_cmd(&mut reader, "QUIT").await;
            return Err(CoreError::Upstream(format!("NNTP GROUP '{g}' failed: {gresp}")));
        }
        let parts: Vec<&str> = gresp.split_whitespace().collect();
        let low = parts.get(2).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        let high = parts.get(3).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        if high == 0 || high < low {
            let _ = nntp_send_cmd(&mut reader, "QUIT").await;
            return Ok(json!({
                "ok": true,
                "route_label": route_label,
                "group": g,
                "matches": [],
                "scanned": 0,
            }));
        }

        let span = (scan_count.clamp(10, 1000) as u64).saturating_sub(1);
        let start = high.saturating_sub(span).max(low);
        nntp_send_cmd(&mut reader, &format!("XOVER {start}-{high}")).await?;
        let mut xresp = nntp_read_line(&mut reader).await?;
        if !xresp.starts_with("224") {
            nntp_send_cmd(&mut reader, &format!("OVER {start}-{high}")).await?;
            xresp = nntp_read_line(&mut reader).await?;
        }
        if !xresp.starts_with("224") {
            let _ = nntp_send_cmd(&mut reader, "QUIT").await;
            return Err(CoreError::Upstream(format!("NNTP XOVER/OVER failed: {xresp}")));
        }
        let raw_lines = nntp_read_multiline(&mut reader, 1050).await?;
        let _ = nntp_send_cmd(&mut reader, "QUIT").await;

        let parsed = parse_xover_lines(&raw_lines);
        let q_tokens: Vec<String> = query
            .to_ascii_lowercase()
            .split_whitespace()
            .filter(|w| !w.is_empty())
            .map(|w| w.to_string())
            .collect();

        let max_hits = limit.clamp(1, 100);
        let matches: Vec<XoverEntry> = parsed
            .iter()
            .rev()
            .filter(|e| {
                if q_tokens.is_empty() {
                    return true;
                }
                let blob = format!("{} {} {}", e.subject, e.from, e.message_id).to_ascii_lowercase();
                q_tokens.iter().all(|tok| blob.contains(tok))
            })
            .take(max_hits)
            .cloned()
            .collect();

        Ok(json!({
            "ok": true,
            "route_label": route_label,
            "group": g,
            "range": format!("{start}-{high}"),
            "scanned": parsed.len(),
            "match_count": matches.len(),
            "matches": matches,
        }))
    }

    pub async fn read_article(
        &self,
        privacy: &PrivacyManager,
        group: &str,
        article_id: &str,
        headers_only: bool,
    ) -> Result<Value, CoreError> {
        let art = article_id.trim();
        if art.is_empty() {
            return Err(CoreError::Upstream("article_id (number or <message-id>) is required".into()));
        }
        let (mut reader, _, route_label) = self.open_nntp_session(privacy).await?;
        if !group.trim().is_empty() {
            nntp_send_cmd(&mut reader, &format!("GROUP {}", group.trim())).await?;
            let gresp = nntp_read_line(&mut reader).await?;
            if !gresp.starts_with("211") {
                let _ = nntp_send_cmd(&mut reader, "QUIT").await;
                return Err(CoreError::Upstream(format!("NNTP GROUP failed: {gresp}")));
            }
        }
        let verb = if headers_only { "HEAD" } else { "ARTICLE" };
        nntp_send_cmd(&mut reader, &format!("{verb} {art}")).await?;
        let resp = nntp_read_line(&mut reader).await?;
        if !resp.starts_with("220") && !resp.starts_with("221") {
            let _ = nntp_send_cmd(&mut reader, "QUIT").await;
            return Err(CoreError::Upstream(format!("NNTP {verb} '{art}' failed: {resp}")));
        }
        let lines = nntp_read_multiline(&mut reader, 400).await?;
        let _ = nntp_send_cmd(&mut reader, "QUIT").await;
        let parsed = parse_article_payload(&lines);
        Ok(json!({
            "ok": true,
            "route_label": route_label,
            "article_id": art,
            "headers_only": headers_only,
            "headers": parsed.headers,
            "is_binary_post": parsed.is_binary_post,
            "encoding": parsed.encoding,
            "filename_hint": parsed.filename_hint,
            "content": parsed.preview,
        }))
    }

    /// Queries a configured Newznab-compatible Usenet indexer strictly over Tor/VPN.
    pub async fn indexer_search(
        &self,
        privacy: &PrivacyManager,
        query: &str,
        category: &str,
        limit: usize,
    ) -> Result<Value, CoreError> {
        let cfg = self.config();
        let base = cfg.indexer_url.trim().trim_end_matches('/');
        if base.is_empty() {
            return Err(CoreError::NotFound(
                "No Newznab indexer URL configured. Set it in Privacy & Anon Hub or use public_search / NNTP search_headers.".into(),
            ));
        }
        let transport = privacy.resolve_outbound_client(Some("usenet_idx")).await?;
        let enc_q = percent_encode(query.trim());
        let mut url = format!("{base}/api?t=search&q={enc_q}&o=json&limit={}", limit.clamp(1, 50));
        if !category.trim().is_empty() {
            url.push_str(&format!("&cat={}", percent_encode(category.trim())));
        }
        if !cfg.indexer_api_key.trim().is_empty() {
            url.push_str(&format!("&apikey={}", percent_encode(cfg.indexer_api_key.trim())));
        }

        let resp = transport.client.get(&url).send().await?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            return Err(CoreError::Upstream(format!("Indexer HTTP {status} from {base}")));
        }

        let mut results = Vec::new();
        if let Ok(val) = serde_json::from_str::<Value>(&body) {
            let items = val
                .pointer("/channel/item")
                .or_else(|| val.get("item"))
                .cloned()
                .unwrap_or(Value::Null);
            let arr = match items {
                Value::Array(a) => a,
                obj @ Value::Object(_) => vec![obj],
                _ => vec![],
            };
            for item in arr.into_iter().take(limit.clamp(1, 50)) {
                let title = item.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let category_val = item.get("category").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let pub_date = item.get("pubDate").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let size = item
                    .pointer("/enclosure/@attributes/length")
                    .or_else(|| item.get("size"))
                    .and_then(|v| v.as_str().map(|s| s.to_string()).or_else(|| v.as_u64().map(|n| n.to_string())))
                    .unwrap_or_default();
                if !title.is_empty() {
                    results.push(json!({
                        "title": title,
                        "category": category_val,
                        "pub_date": pub_date,
                        "size_bytes": size,
                        "source": base,
                    }));
                }
            }
        } else {
            let item_re = Regex::new(r"(?is)<item>(.*?)</item>").unwrap();
            let title_re = Regex::new(r"(?is)<title>(.*?)</title>").unwrap();
            let date_re = Regex::new(r"(?is)<pubDate>(.*?)</pubDate>").unwrap();
            for cap in item_re.captures_iter(&body).take(limit.clamp(1, 50)) {
                let blk = &cap[1];
                let title = title_re
                    .captures(blk)
                    .map(|c| strip_html_tags(&c[1]))
                    .unwrap_or_default();
                let pub_date = date_re
                    .captures(blk)
                    .map(|c| strip_html_tags(&c[1]))
                    .unwrap_or_default();
                if !title.is_empty() {
                    results.push(json!({
                        "title": title,
                        "pub_date": pub_date,
                        "source": base,
                    }));
                }
            }
        }

        Ok(json!({
            "ok": true,
            "route_label": transport.route_label,
            "indexer": base,
            "count": results.len(),
            "results": results,
        }))
    }

    /// Queries public Usenet header archives (Binsearch / NZBIndex) strictly via Tor/VPN.
    pub async fn public_search(
        &self,
        privacy: &PrivacyManager,
        query: &str,
        limit: usize,
    ) -> Result<Value, CoreError> {
        let q = query.trim();
        if q.is_empty() {
            return Err(CoreError::Upstream("query is required for public Usenet search".into()));
        }
        let transport = privacy.resolve_outbound_client(Some("usenet_pub")).await?;
        let enc = percent_encode(q);
        let cap_limit = limit.clamp(1, 40);
        let mut results = Vec::new();
        let mut warnings = Vec::new();

        // 1. NZBIndex JSON API
        let nzbindex_url = format!("https://nzbindex.com/api/search?q={enc}");
        match transport.client.get(&nzbindex_url).send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(val) = resp.json::<Value>().await {
                    let arr = val
                        .pointer("/results")
                        .or_else(|| val.pointer("/data"))
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    for item in arr.into_iter().take(cap_limit) {
                        let name = item
                            .get("name")
                            .or_else(|| item.get("title"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        if !name.is_empty() {
                            results.push(json!({
                                "source": "NZBIndex",
                                "title": name,
                                "groups": item.get("groups").cloned().unwrap_or(Value::Null),
                                "size": item.get("size").cloned().unwrap_or(Value::Null),
                                "posted": item.get("posted").cloned().unwrap_or(Value::Null),
                            }));
                        }
                    }
                }
            }
            Ok(resp) => warnings.push(format!("NZBIndex HTTP {}", resp.status())),
            Err(e) => warnings.push(format!("NZBIndex: {e}")),
        }

        // 2. Binsearch HTML archive fallback
        if results.len() < cap_limit {
            let bin_url = format!("https://binsearch.info/?q={enc}&max=25&adv_age=1100");
            match transport.client.get(&bin_url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(html) = resp.text().await {
                        let subj_re = Regex::new(r#"(?is)<span[^>]*class="s"[^>]*>(.*?)</span>"#).unwrap();
                        for cap in subj_re.captures_iter(&html).take(cap_limit.saturating_sub(results.len())) {
                            let title = decode_html_entities(&strip_html_tags(&cap[1]));
                            if !title.is_empty() {
                                results.push(json!({
                                    "source": "Binsearch",
                                    "title": title,
                                    "url": bin_url,
                                }));
                            }
                        }
                    }
                }
                Ok(resp) => warnings.push(format!("Binsearch HTTP {}", resp.status())),
                Err(e) => warnings.push(format!("Binsearch: {e}")),
            }
        }

        Ok(json!({
            "ok": true,
            "route_label": transport.route_label,
            "query": q,
            "count": results.len(),
            "results": results,
            "warnings": warnings,
        }))
    }
}

/// Encodes an RFC 1928 SOCKS5 CONNECT frame using ATYP = 0x03 (domain name) so DNS resolution happens on the proxy.
pub fn encode_socks5h_connect_request(host: &str, port: u16) -> Result<Vec<u8>, CoreError> {
    let h = host.trim();
    if h.is_empty() || h.len() > 255 {
        return Err(CoreError::Upstream(format!("Invalid SOCKS5h target host length: '{h}'")));
    }
    let mut buf = Vec::with_capacity(7 + h.len());
    buf.push(0x05); // VER = 5
    buf.push(0x01); // CMD = CONNECT
    buf.push(0x00); // RSV = 0
    buf.push(0x03); // ATYP = 3 (DOMAINNAME - remote DNS!)
    buf.push(h.len() as u8);
    buf.extend_from_slice(h.as_bytes());
    buf.extend_from_slice(&port.to_be_bytes());
    Ok(buf)
}

fn parse_socks_proxy_hostport(raw: &str) -> Option<(String, Option<(String, String)>)> {
    let mut s = raw.trim();
    for prefix in ["socks5h://", "socks5://", "http://", "https://"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
            break;
        }
    }
    let s = s.trim_end_matches('/');
    if s.is_empty() {
        return None;
    }
    if let Some((auth_part, addr_part)) = s.rsplit_once('@') {
        let auth = auth_part
            .split_once(':')
            .map(|(u, p)| (u.to_string(), p.to_string()));
        Some((addr_part.to_string(), auth))
    } else {
        Some((s.to_string(), None))
    }
}

async fn socks5h_connect_tcp(
    proxy_addr: &str,
    target_host: &str,
    target_port: u16,
    auth: Option<&(String, String)>,
) -> Result<TcpStream, CoreError> {
    let mut stream = timeout(Duration::from_secs(10), TcpStream::connect(proxy_addr))
        .await
        .map_err(|_| CoreError::Upstream(format!("SOCKS5h proxy {proxy_addr} connect timeout")))??;

    // 1. Greeting
    if auth.is_some() {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut method_sel = [0u8; 2];
    stream.read_exact(&mut method_sel).await?;
    if method_sel[0] != 0x05 || method_sel[1] == 0xFF {
        return Err(CoreError::Upstream(format!("SOCKS5h proxy {proxy_addr} rejected handshake")));
    }

    // 2. Username/Password auth (used by Tor for stream isolation)
    if method_sel[1] == 0x02 {
        let (u, p) = auth.ok_or_else(|| CoreError::Upstream("SOCKS5h requested auth".into()))?;
        let ub = u.as_bytes();
        let pb = p.as_bytes();
        let mut auth_req = Vec::with_capacity(3 + ub.len() + pb.len());
        auth_req.push(0x01);
        auth_req.push(ub.len().min(255) as u8);
        auth_req.extend_from_slice(&ub[..ub.len().min(255)]);
        auth_req.push(pb.len().min(255) as u8);
        auth_req.extend_from_slice(&pb[..pb.len().min(255)]);
        stream.write_all(&auth_req).await?;
        let mut auth_resp = [0u8; 2];
        stream.read_exact(&mut auth_resp).await?;
        if auth_resp[1] != 0x00 {
            return Err(CoreError::Upstream("SOCKS5h proxy rejected auth".into()));
        }
    }

    // 3. CONNECT with remote DNS (ATYP = 0x03)
    let req = encode_socks5h_connect_request(target_host, target_port)?;
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    timeout(Duration::from_secs(20), stream.read_exact(&mut hdr))
        .await
        .map_err(|_| CoreError::Upstream(format!("SOCKS5h CONNECT timeout for {target_host}:{target_port}")))??;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(CoreError::Upstream(format!(
            "SOCKS5h CONNECT to {target_host}:{target_port} failed with code 0x{:02x}",
            hdr[1]
        )));
    }
    match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut rest).await?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
        }
        _ => {}
    }

    Ok(stream)
}

async fn nntp_send_cmd(reader: &mut BufReader<Box<dyn NntpIo>>, cmd: &str) -> Result<(), CoreError> {
    let line = format!("{cmd}\r\n");
    timeout(Duration::from_secs(10), reader.get_mut().write_all(line.as_bytes()))
        .await
        .map_err(|_| CoreError::Upstream("NNTP write timeout".into()))??;
    reader.get_mut().flush().await?;
    Ok(())
}

async fn nntp_read_line(reader: &mut BufReader<Box<dyn NntpIo>>) -> Result<String, CoreError> {
    let mut line = String::new();
    let n = timeout(Duration::from_secs(15), reader.read_line(&mut line))
        .await
        .map_err(|_| CoreError::Upstream("NNTP read timeout".into()))??;
    if n == 0 {
        return Err(CoreError::Upstream("NNTP connection closed unexpectedly".into()));
    }
    Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string())
}

async fn nntp_read_multiline(
    reader: &mut BufReader<Box<dyn NntpIo>>,
    max_lines: usize,
) -> Result<Vec<String>, CoreError> {
    let mut out = Vec::new();
    loop {
        let raw = nntp_read_line(reader).await?;
        if raw == "." {
            break;
        }
        if out.len() < max_lines {
            let unstuffed = raw.strip_prefix("..").map(|s| format!(".{s}")).unwrap_or(raw);
            out.push(unstuffed);
        }
    }
    Ok(out)
}

pub fn parse_xover_lines(lines: &[String]) -> Vec<XoverEntry> {
    let mut out = Vec::with_capacity(lines.len());
    for ln in lines {
        let cols: Vec<&str> = ln.split('\t').collect();
        if cols.len() < 5 {
            continue;
        }
        let number = cols[0].trim().parse::<u64>().unwrap_or(0);
        if number == 0 {
            continue;
        }
        let bytes = cols.get(6).and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0);
        let lines_cnt = cols.get(7).and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0);
        out.push(XoverEntry {
            number,
            subject: cols[1].trim().to_string(),
            from: cols[2].trim().to_string(),
            date: cols[3].trim().to_string(),
            message_id: cols[4].trim().to_string(),
            bytes,
            lines: lines_cnt,
        });
    }
    out
}

pub struct ParsedArticlePayload {
    pub headers: serde_json::Map<String, Value>,
    pub is_binary_post: bool,
    pub encoding: String,
    pub filename_hint: String,
    pub preview: String,
}

pub fn parse_article_payload(lines: &[String]) -> ParsedArticlePayload {
    let mut headers = serde_json::Map::new();
    let mut split_idx = lines.len();
    for (idx, ln) in lines.iter().enumerate() {
        if ln.trim().is_empty() {
            split_idx = idx;
            break;
        }
        if let Some((k, v)) = ln.split_once(':') {
            let key = k.trim();
            if matches!(
                key.to_ascii_lowercase().as_str(),
                "from" | "subject" | "date" | "newsgroups" | "message-id" | "organization"
            ) {
                headers.insert(key.to_ascii_lowercase(), json!(v.trim()));
            }
        }
    }

    let body_lines = if split_idx + 1 < lines.len() {
        &lines[split_idx + 1..]
    } else {
        &lines[..]
    };

    let mut is_binary_post = false;
    let mut encoding = "text".to_string();
    let mut filename_hint = String::new();
    for ln in body_lines.iter().take(24) {
        let t = ln.trim();
        if t.starts_with("=ybegin ") {
            is_binary_post = true;
            encoding = "yenc".into();
            if let Some(pos) = t.find("name=") {
                filename_hint = t[pos + 5..].trim().to_string();
            }
            break;
        }
        if let Some(rest) = t.strip_prefix("begin ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 2 && parts[0].len() == 3 && parts[0].chars().all(|c| c.is_ascii_digit()) {
                is_binary_post = true;
                encoding = "uuencode".into();
                filename_hint = parts[1..].join(" ");
                break;
            }
        }
    }

    let preview: String = if is_binary_post {
        format!(
            "[Binary Usenet payload detected ({encoding}{}) · raw encoded stream omitted]",
            if filename_hint.is_empty() {
                String::new()
            } else {
                format!(" · file={filename_hint}")
            }
        )
    } else {
        lines.join("\n").chars().take(16384).collect()
    };

    ParsedArticlePayload {
        headers,
        is_binary_post,
        encoding,
        filename_hint,
        preview,
    }
}

pub fn usenet_provider_presets() -> Value {
    json!([
        { "id": "eweka", "label": "Eweka (TLS 563)", "host": "news.eweka.nl", "port": 563, "use_tls": true },
        { "id": "newshosting", "label": "Newshosting (TLS 563)", "host": "news.newshosting.com", "port": 563, "use_tls": true },
        { "id": "usenetserver", "label": "UsenetServer (TLS 563)", "host": "news.usenetserver.com", "port": 563, "use_tls": true },
        { "id": "frugal", "label": "Frugal Usenet US (TLS 563)", "host": "news.frugalusenet.com", "port": 563, "use_tls": true },
        { "id": "newsdemon", "label": "NewsDemon (TLS 563)", "host": "news.newsdemon.com", "port": 563, "use_tls": true },
        { "id": "easynews", "label": "Easynews (TLS 563)", "host": "news.easynews.com", "port": 563, "use_tls": true },
        { "id": "tweaknews", "label": "TweakNews (TLS 563)", "host": "news.tweaknews.eu", "port": 563, "use_tls": true },
        { "id": "giganews", "label": "Giganews (TLS 563)", "host": "news.giganews.com", "port": 563, "use_tls": true },
        { "id": "eternal_september", "label": "Eternal September Text (TLS 563)", "host": "news.eternal-september.org", "port": 563, "use_tls": true }
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_socks5h_connect_frame_uses_remote_dns_atyp_0x03() {
        let frame = encode_socks5h_connect_request("news.example.com", 563).unwrap();
        assert_eq!(frame[0], 0x05);
        assert_eq!(frame[1], 0x01);
        assert_eq!(frame[2], 0x00);
        assert_eq!(frame[3], 0x03); // ATYP DOMAINNAME (zero local DNS leak)
        assert_eq!(frame[4] as usize, "news.example.com".len());
        assert_eq!(&frame[5..5 + "news.example.com".len()], b"news.example.com");
        assert_eq!(&frame[frame.len() - 2..], &563u16.to_be_bytes());
    }

    #[test]
    fn test_parse_xover_lines() {
        let raw = vec![
            "1042\tRe: Rust TLS over Tor\tuser@anon.org\tMon, 1 Dec 2026\t<abc@nntp>\t\t2048\t42".into(),
            "bad-line".into(),
        ];
        let parsed = parse_xover_lines(&raw);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].number, 1042);
        assert_eq!(parsed[0].subject, "Re: Rust TLS over Tor");
        assert_eq!(parsed[0].bytes, 2048);
        assert_eq!(parsed[0].lines, 42);
    }

    #[test]
    fn test_public_config_never_exposes_secrets() {
        let um = UsenetManager::new(Path::new("."));
        let pub_cfg = um
            .update_config(UsenetConfigUpdate {
                host: Some("news.provider.tld".into()),
                port: Some(563),
                use_tls: Some(true),
                username: Some("myuser".into()),
                password: Some("super-secret-pass".into()),
                route_via_anon: Some(true),
                indexer_url: Some("https://indexer.example.org".into()),
                indexer_api_key: Some("secret-api-key".into()),
                ..Default::default()
            })
            .unwrap();
        let json_str = serde_json::to_string(&pub_cfg).unwrap();
        assert!(pub_cfg.configured);
        assert!(pub_cfg.has_password);
        assert!(pub_cfg.has_indexer_key);
        assert!(!json_str.contains("super-secret-pass"));
        assert!(!json_str.contains("secret-api-key"));
    }

    #[tokio::test]
    async fn test_usenet_unconfigured_returns_clear_error() {
        let um = UsenetManager::new(Path::new("."));
        let pm = PrivacyManager::new(Path::new("."));
        let res = um.test_connection(&pm).await;
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("not configured"));
    }

    #[test]
    fn test_parse_article_headers_and_yenc_detection() {
        let lines = vec![
            "From: poster@anon.org".into(),
            "Subject: Linux ISO checksums".into(),
            "".into(),
            "=ybegin line=128 size=4096 name=checksums.sha256".into(),
            "binary-payload-bytes".into(),
        ];
        let parsed = parse_article_payload(&lines);
        assert!(parsed.is_binary_post);
        assert_eq!(parsed.encoding, "yenc");
        assert_eq!(parsed.filename_hint, "checksums.sha256");
        assert_eq!(parsed.headers.get("subject").and_then(|v| v.as_str()), Some("Linux ISO checksums"));
        assert!(parsed.preview.contains("checksums.sha256"));
    }
}
