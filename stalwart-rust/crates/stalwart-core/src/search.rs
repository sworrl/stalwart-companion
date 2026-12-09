use crate::cve_db::{CveDatabase, CveRecord};
use crate::error::CoreError;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use regex::Regex;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub layer: String,
    pub source: String,
    pub title: String,
    pub url: String,
    pub snippet: String,
    #[serde(default)]
    pub extra: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchReport {
    pub query: String,
    pub scope: String,
    pub total_hits: usize,
    pub tor_proxy_detected: bool,
    pub tor_proxy_addr: String,
    #[serde(default)]
    pub clandestine: bool,
    #[serde(default)]
    pub routed_via_tor: bool,
    #[serde(default)]
    pub routed_via_proton: bool,
    #[serde(default)]
    pub route_label: String,
    pub layers_queried: Vec<String>,
    pub hits: Vec<SearchHit>,
    pub cves: Vec<CveRecord>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResearchIntent {
    None,
    Cve { query: String },
    Investigate { target: String },
    FetchUrl { url: String },
    MultiSearch { scope: String, query: String },
}

pub fn classify_research_intent(prompt: &str) -> ResearchIntent {
    let trimmed = prompt.trim();
    if trimmed.is_empty() {
        return ResearchIntent::None;
    }
    let low = trimmed.to_ascii_lowercase();

    if let Some(rest) = trimmed.strip_prefix("/investigate").or_else(|| trimmed.strip_prefix("/recon")) {
        let tgt = rest.trim();
        if !tgt.is_empty() {
            return ResearchIntent::Investigate { target: tgt.to_string() };
        }
    }

    // Action requests are execution jobs, not research queries. Do not let a
    // stray word such as "search" or "web" pre-route an implementation task
    // into a web lookup before the agent has tried its own tools.
    let action_task = [
        "create ", "write ", "build ", "implement ", "fix ", "install ", "run ", "execute ",
        "test ", "modify ", "update ", "add ", "repair ", "configure ", "setup ", "set up ",
        "generate ", "make ", "edit ", "patch ", "delete ", "remove ", "rename ", "move ",
        "copy ", "refactor ", "deploy ", "compile ", "debug ",
    ]
    .iter()
    .any(|k| low.contains(k));
    let research_framing = low.trim_end().ends_with('?')
        || low.starts_with("what ")
        || low.starts_with("who ")
        || low.starts_with("when ")
        || low.starts_with("where ")
        || low.starts_with("why ")
        || low.starts_with("how ")
        || low.starts_with("research ")
        || low.starts_with("find ")
        || low.starts_with("look up ");
    if action_task && !research_framing {
        return ResearchIntent::None;
    }
    if let Some(rest) = trimmed.strip_prefix("/cve") {
        return ResearchIntent::Cve {
            query: rest.trim().to_string(),
        };
    }
    if let Some(rest) = trimmed.strip_prefix("/dark") {
        return ResearchIntent::MultiSearch {
            scope: "dark".into(),
            query: rest.trim().to_string(),
        };
    }
    if let Some(rest) = trimmed.strip_prefix("/deep") {
        return ResearchIntent::MultiSearch {
            scope: "deep".into(),
            query: rest.trim().to_string(),
        };
    }
    if let Some(rest) = trimmed.strip_prefix("/search") {
        return ResearchIntent::MultiSearch {
            scope: "all".into(),
            query: rest.trim().to_string(),
        };
    }
    if let Some(rest) = trimmed.strip_prefix("/fetch") {
        let url = rest.trim();
        if url.starts_with("http://") || url.starts_with("https://") {
            return ResearchIntent::FetchUrl {
                url: url.to_string(),
            };
        }
    }

    // Autonomous investigative pivot request ("check out this site or company", "look into X", etc.)
    if ["check out ", "look into ", "investigate ", "dig into ", "recon ", "profile "]
        .iter()
        .any(|k| low.contains(k))
    {
        return ResearchIntent::Investigate { target: trimmed.to_string() };
    }

    // Explicit URL fetch request
    if let Ok(url_re) = Regex::new(r"https?://[^\s<>]+") {
        if let Some(m) = url_re.find(trimmed) {
            if low.contains("fetch")
                || low.contains("read ")
                || low.contains("open ")
                || low.contains("inspect")
                || low.contains("summarize")
                || low.contains("check ")
            {
                return ResearchIntent::FetchUrl {
                    url: m.as_str().trim_end_matches(|c| matches!(c, '.' | ',' | ')')).to_string(),
                };
            }
        }
    }

    // Explicit CVE lookup or vulnerability database question
    if let Ok(cve_re) = Regex::new(r"(?i)\bCVE-\d{4}-\d{4,7}\b") {
        if let Some(m) = cve_re.find(trimmed) {
            return ResearchIntent::Cve {
                query: m.as_str().to_ascii_uppercase(),
            };
        }
    }
    if ["cve", "kev", "cisa kev", "zero-day", "0day", "epss", "cvss", "vulnerabilit"]
        .iter()
        .any(|k| low.contains(k))
    {
        return ResearchIntent::Cve {
            query: trimmed.to_string(),
        };
    }

    // Dark / Deep web or multi-layer scour request
    let asks_dark = [
        "dark web", "darkweb", ".onion", "onion link", "tor hidden", "ahmia", "ransomware", "leak site",
    ]
    .iter()
    .any(|k| low.contains(k));
    let asks_deep = [
        "deep web", "deepweb", "crt.sh", "certificate transparency", "wayback", "shodan", "arxiv", "osv",
    ]
    .iter()
    .any(|k| low.contains(k));
    let asks_web = [
        "search the web",
        "search online",
        "web search",
        "look up",
        "lookup ",
        "scour ",
        "find online",
        "still alive",
        "latest news",
        "current news",
        "recent ",
        "today's",
        "what happened",
        "who owns",
        "companies",
        "businesses",
        "search for ",
    ]
    .iter()
    .any(|k| low.contains(k));

    if asks_dark || asks_deep || asks_web {
        let scope = if asks_dark && !asks_web && !asks_deep {
            "all"
        } else if asks_deep && !asks_web && !asks_dark {
            "deep"
        } else {
            "all"
        };
        return ResearchIntent::MultiSearch {
            scope: scope.into(),
            query: trimmed.to_string(),
        };
    }

    ResearchIntent::None
}

pub struct SearchEngine {
    http: Client,
}

impl Default for SearchEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl SearchEngine {
    pub fn new() -> Self {
        let http = Client::builder()
            .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) StalwartCorset/2.5")
            .connect_timeout(Duration::from_secs(4))
            .timeout(Duration::from_secs(9))
            .build()
            .unwrap_or_else(|_| Client::new());
        Self { http }
    }

    pub async fn detect_tor_socks(&self) -> Option<String> {
        for addr_str in crate::privacy::PrivacyManager::TOR_SOCKS_CANDIDATES {
            if let Ok(addr) = addr_str.parse::<SocketAddr>() {
                if let Ok(Ok(_)) = timeout(Duration::from_millis(160), TcpStream::connect(addr)).await
                {
                    return Some((*addr_str).to_string());
                }
            }
        }
        None
    }

    pub async fn fetch_url_text(&self, url: &str, max_chars: usize) -> Result<String, CoreError> {
        self.fetch_url_text_with_client(&self.http, url, max_chars).await
    }

    pub async fn fetch_url_text_with_privacy(
        &self,
        url: &str,
        max_chars: usize,
        clandestine: bool,
        privacy: &crate::privacy::PrivacyManager,
    ) -> Result<(String, bool), CoreError> {
        let pcfg = privacy.config();
        if clandestine || pcfg.clandestine || pcfg.block_standard_wire || url.to_ascii_lowercase().contains(".onion") {
            let transport = privacy.resolve_outbound_client(Some("fetch")).await?;
            let txt = self.fetch_url_text_with_client(&transport.client, url, max_chars).await?;
            return Ok((txt, transport.via_tor || transport.via_proton));
        }
        let txt = self.fetch_url_text_with_client(&self.http, url, max_chars).await?;
        Ok((txt, false))
    }

    pub async fn fetch_url_text_with_client(
        &self,
        client: &Client,
        url: &str,
        max_chars: usize,
    ) -> Result<String, CoreError> {
        let resp = client
            .get(url)
            .header("Accept-Encoding", "identity")
            .send()
            .await?;
        let status = resp.status();
        let cf_mitigated = resp
            .headers()
            .get("cf-mitigated")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.eq_ignore_ascii_case("challenge"));
        let body = resp.text().await?;
        if is_antibot_interstitial(status.as_u16(), cf_mitigated, &body) {
            return Err(CoreError::Upstream(format!(
                "BLOCKED_BY_ANTIBOT: {url} returned an anti-bot/Cloudflare challenge (HTTP {}). Do not scrape or bypass this gate; pivot to official APIs, RSS/Atom feeds, or Wayback/archive sources, or ask the operator to open it directly.",
                status.as_u16()
            )));
        }
        if !status.is_success() {
            return Err(CoreError::Upstream(format!("HTTP {status} from {url}")));
        }
        let title_re = Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap();
        let title = title_re
            .captures(&body)
            .map(|c| strip_html_tags(&c[1]))
            .unwrap_or_default();
        let link_re = Regex::new(r#"(?is)<a[^>]*href=["'](https?://[^"'\s<>]+)["'][^>]*>(.*?)</a>"#).unwrap();
        let mut seen_links = HashSet::new();
        let mut links = Vec::new();
        for cap in link_re.captures_iter(&body) {
            if links.len() >= 30 {
                break;
            }
            let href = decode_html_entities(&cap[1]);
            let norm = href.trim_end_matches('/').to_ascii_lowercase();
            if seen_links.insert(norm) {
                let lbl: String = strip_html_tags(&cap[2]).chars().take(72).collect();
                if lbl.is_empty() {
                    links.push(format!("- {href}"));
                } else {
                    links.push(format!("- [{lbl}]({href})"));
                }
            }
        }
        let cleaned = strip_html_tags(&body);
        let mut out = String::new();
        if !title.is_empty() {
            out.push_str(&format!("Title: {title}\n\n"));
        }
        let budget = max_chars.saturating_sub(out.len()).max(400);
        let text_take = if links.is_empty() { budget } else { (budget * 3) / 4 };
        out.push_str(&cleaned.chars().take(text_take).collect::<String>());
        if !links.is_empty() {
            out.push_str("\n\n--- Extracted Links ---\n");
            for l in links {
                if out.len() + l.len() + 1 > max_chars.max(2000) {
                    break;
                }
                out.push_str(&l);
                out.push('\n');
            }
        }
        Ok(out)
    }

    /// Probes HTTP status, server banners, and security headers for hypothesis verification.
    pub async fn probe_url_security(&self, url: &str) -> Result<String, CoreError> {
        self.probe_url_security_with_client(&self.http, url).await
    }

    pub async fn probe_url_security_with_privacy(
        &self,
        url: &str,
        clandestine: bool,
        privacy: &crate::privacy::PrivacyManager,
    ) -> Result<String, CoreError> {
        let pcfg = privacy.config();
        if clandestine || pcfg.clandestine || pcfg.block_standard_wire || url.to_ascii_lowercase().contains(".onion") {
            let transport = privacy.resolve_outbound_client(Some("probe")).await?;
            return self.probe_url_security_with_client(&transport.client, url).await;
        }
        self.probe_url_security_with_client(&self.http, url).await
    }

    pub async fn probe_url_security_with_client(
        &self,
        client: &Client,
        url: &str,
    ) -> Result<String, CoreError> {
        let resp = client.get(url).send().await?;
        let status = resp.status();
        let hdrs = resp.headers().clone();
        let get_hdr = |k: &str| {
            hdrs.get(k)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("(missing)")
                .to_string()
        };
        let summary = format!(
            "HTTP {status} | Server={} | X-Powered-By={} | HSTS={} | CSP={} | X-Frame-Options={} | X-Content-Type-Options={}",
            get_hdr("server"),
            get_hdr("x-powered-by"),
            get_hdr("strict-transport-security"),
            get_hdr("content-security-policy"),
            get_hdr("x-frame-options"),
            get_hdr("x-content-type-options"),
        );
        let body = resp.text().await.unwrap_or_default();
        let snippet: String = strip_html_tags(&body).chars().take(600).collect();
        Ok(format!("{summary}\nBody excerpt: {snippet}"))
    }

    pub async fn scour(
        &self,
        query: &str,
        scope: &str,
        limit: usize,
        cve_db: &CveDatabase,
    ) -> SearchReport {
        self.scour_with_client(query, scope, limit, cve_db, false, None, None).await
    }

    pub async fn scour_with_privacy(
        &self,
        query: &str,
        scope: &str,
        limit: usize,
        cve_db: &CveDatabase,
        clandestine: bool,
        privacy: &crate::privacy::PrivacyManager,
    ) -> SearchReport {
        let pcfg = privacy.config();
        if clandestine || pcfg.clandestine || pcfg.block_standard_wire {
            match privacy.resolve_outbound_client(Some("search")).await {
                Ok(transport) => {
                    let addr_opt = if transport.tor_addr.is_empty() {
                        if transport.via_proton {
                            Some("proton-vpn")
                        } else {
                            None
                        }
                    } else {
                        Some(transport.tor_addr.as_str())
                    };
                    let mut rep = self
                        .scour_with_client_keys(
                            query,
                            scope,
                            limit,
                            cve_db,
                            true,
                            Some(&transport.client),
                            addr_opt,
                            &pcfg.searxng_url,
                            &pcfg.brave_api_key,
                            &pcfg.tavily_api_key,
                            &pcfg.serper_api_key,
                        )
                        .await;
                    if rep.hits.is_empty() && transport.via_tor {
                        if let Ok(fresh_t) = privacy.resolve_outbound_client(Some("search-retry")).await {
                            let retry_rep = self
                                .scour_with_client_keys(
                                    query,
                                    scope,
                                    limit,
                                    cve_db,
                                    true,
                                    Some(&fresh_t.client),
                                    addr_opt,
                                    &pcfg.searxng_url,
                                    &pcfg.brave_api_key,
                                    &pcfg.tavily_api_key,
                                    &pcfg.serper_api_key,
                                )
                                .await;
                            if !retry_rep.hits.is_empty() {
                                rep = retry_rep;
                            }
                        }
                    }
                    rep.routed_via_tor = transport.via_tor;
                    rep.routed_via_proton = transport.via_proton;
                    rep.route_label = transport.route_label;
                    return rep;
                }
                Err(e) => {
                    return SearchReport {
                        query: query.trim().to_string(),
                        scope: scope.trim().to_string(),
                        total_hits: 0,
                        tor_proxy_detected: false,
                        tor_proxy_addr: String::new(),
                        clandestine: true,
                        routed_via_tor: false,
                        routed_via_proton: false,
                        route_label: "FAIL-CLOSED (Tor & Privacy VPN offline; NextDNS/wire blocked)".into(),
                        layers_queried: vec![],
                        hits: vec![],
                        cves: vec![],
                        warnings: vec![e.to_string()],
                    };
                }
            }
        }
        self.scour_with_client_keys(
            query,
            scope,
            limit,
            cve_db,
            false,
            None,
            None,
            &pcfg.searxng_url,
            &pcfg.brave_api_key,
            &pcfg.tavily_api_key,
            &pcfg.serper_api_key,
        )
        .await
    }

    pub async fn scour_with_client(
        &self,
        query: &str,
        scope: &str,
        limit: usize,
        cve_db: &CveDatabase,
        clandestine: bool,
        override_client: Option<&Client>,
        override_proxy_addr: Option<&str>,
    ) -> SearchReport {
        self.scour_with_client_ext(
            query,
            scope,
            limit,
            cve_db,
            clandestine,
            override_client,
            override_proxy_addr,
            "",
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn scour_with_client_ext(
        &self,
        query: &str,
        scope: &str,
        limit: usize,
        cve_db: &CveDatabase,
        clandestine: bool,
        override_client: Option<&Client>,
        override_proxy_addr: Option<&str>,
        searxng_url: &str,
    ) -> SearchReport {
        self.scour_with_client_keys(
            query,
            scope,
            limit,
            cve_db,
            clandestine,
            override_client,
            override_proxy_addr,
            searxng_url,
            "",
            "",
            "",
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn scour_with_client_keys(
        &self,
        query: &str,
        scope: &str,
        limit: usize,
        cve_db: &CveDatabase,
        clandestine: bool,
        override_client: Option<&Client>,
        override_proxy_addr: Option<&str>,
        searxng_url: &str,
        brave_api_key: &str,
        tavily_api_key: &str,
        serper_api_key: &str,
    ) -> SearchReport {
        let clean_q = query.trim().to_string();
        let norm_scope = match scope.trim().to_ascii_lowercase().as_str() {
            "web" | "clearnet" => "web",
            "deep" | "deepweb" => "deep",
            "dark" | "darkweb" | "onion" => "dark",
            "cve" => "cve",
            _ => "all",
        };
        if clandestine && override_client.is_none() {
            return SearchReport {
                query: clean_q,
                scope: norm_scope.into(),
                total_hits: 0,
                tor_proxy_detected: false,
                tor_proxy_addr: String::new(),
                clandestine: true,
                routed_via_tor: false,
                routed_via_proton: false,
                route_label: "FAIL-CLOSED (0 bytes leaked)".into(),
                layers_queried: vec![],
                hits: vec![],
                cves: vec![],
                warnings: vec!["CLANDESTINE_FAIL_CLOSED: Tor or Privacy VPN client required; refusing NextDNS/clearnet fallback.".into()],
            };
        }

        let tor_addr = if let Some(addr) = override_proxy_addr {
            Some(addr.to_string())
        } else {
            self.detect_tor_socks().await
        };
        let tor_ok = tor_addr.is_some();
        let client = override_client.unwrap_or(&self.http);
        let routed_via_tor = override_client.is_some() && tor_addr.as_deref().map(|a| a.contains("9050") || a.contains("9150") || a.contains("socks5")).unwrap_or(false);

        let mut layers_queried = Vec::new();
        let mut hits = Vec::new();
        let mut cves = Vec::new();
        let mut warnings = Vec::new();
        let per_layer = limit.clamp(3, 15);

        if norm_scope == "all" || norm_scope == "cve" {
            layers_queried.push("cve_local".into());
            cves = cve_db.search(&clean_q, per_layer);
        }

        let run_web = norm_scope == "all" || norm_scope == "web";
        let run_deep = norm_scope == "all" || norm_scope == "deep";
        let run_dark = norm_scope == "all" || norm_scope == "dark";
        let sx_base = searxng_url.trim();
        let brave_key = brave_api_key.trim();
        let tavily_key = tavily_api_key.trim();
        let serper_key = serper_api_key.trim();

        let (
            brave_api_res,
            tavily_api_res,
            serper_api_res,
            sx_res,
            bing_rss_res,
            gnews_rss_res,
            reddit_rss_res,
            ddg_res,
            ddg_lite_res,
            ddg_api_res,
            bing_res,
            brave_res,
            reddit_res,
            mojeek_res,
            marg_res,
            wiki_res,
            hn_res,
            gh_res,
            arxiv_res,
            crt_res,
            wb_res,
            ia_res,
            ip_res,
            osv_res,
            ahmia_res,
            rw_res,
        ) = tokio::join!(
            async {
                if run_web && !brave_key.is_empty() {
                    self.search_brave_api(client, brave_key, &clean_q, per_layer).await
                } else {
                    Ok(vec![])
                }
            },
            async {
                if run_web && !tavily_key.is_empty() {
                    self.search_tavily_api(client, tavily_key, &clean_q, per_layer).await
                } else {
                    Ok(vec![])
                }
            },
            async {
                if run_web && !serper_key.is_empty() {
                    self.search_serper_api(client, serper_key, &clean_q, per_layer).await
                } else {
                    Ok(vec![])
                }
            },
            async {
                if run_web && !sx_base.is_empty() {
                    self.search_searxng(client, sx_base, &clean_q, 6).await
                } else {
                    Ok(vec![])
                }
            },
            async {
                if run_web { self.search_bing_rss(client, &clean_q, per_layer).await } else { Ok(vec![]) }
            },
            async {
                if run_web { self.search_google_news_rss(client, &clean_q, per_layer.min(6)).await } else { Ok(vec![]) }
            },
            async {
                if run_web { self.search_reddit_rss(client, &clean_q, 6).await } else { Ok(vec![]) }
            },
            async {
                if run_web { self.search_duckduckgo(client, &clean_q, per_layer).await } else { Ok(vec![]) }
            },
            async {
                if run_web { self.search_ddg_lite(client, &clean_q, per_layer).await } else { Ok(vec![]) }
            },
            async {
                if run_web { self.search_ddg_instant_api(client, &clean_q, 4).await } else { Ok(vec![]) }
            },
            async {
                if run_web { self.search_bing_html(client, &clean_q, per_layer).await } else { Ok(vec![]) }
            },
            async {
                if run_web { self.search_brave_html(client, &clean_q, per_layer).await } else { Ok(vec![]) }
            },
            async {
                if run_web { self.search_reddit_json(client, &clean_q, 6).await } else { Ok(vec![]) }
            },
            async {
                if run_web { self.search_mojeek(client, &clean_q, 5).await } else { Ok(vec![]) }
            },
            async {
                if run_web { self.search_marginalia(client, &clean_q, 5).await } else { Ok(vec![]) }
            },
            async {
                if run_web { self.search_wikipedia(client, &clean_q, 4).await } else { Ok(vec![]) }
            },
            async {
                if run_web { self.search_hackernews(client, &clean_q, 4).await } else { Ok(vec![]) }
            },
            async {
                if run_web || run_deep { self.search_github(client, &clean_q, 4).await } else { Ok(vec![]) }
            },
            async {
                if run_deep { self.search_arxiv(client, &clean_q, 4).await } else { Ok(vec![]) }
            },
            async {
                if run_deep { self.search_crtsh(client, &clean_q, 5).await } else { Ok(vec![]) }
            },
            async {
                if run_deep { self.search_wayback(client, &clean_q, 5).await } else { Ok(vec![]) }
            },
            async {
                if run_deep { self.search_internet_archive(client, &clean_q, 4).await } else { Ok(vec![]) }
            },
            async {
                if run_deep { self.search_shodan_internetdb(client, &clean_q).await } else { Ok(vec![]) }
            },
            async {
                if run_deep { self.search_osv(client, &clean_q, 4).await } else { Ok(vec![]) }
            },
            async {
                if run_dark { self.search_ahmia(client, &clean_q, per_layer).await } else { Ok(vec![]) }
            },
            async {
                if run_dark { self.search_ransomware_live(client, &clean_q, 5).await } else { Ok(vec![]) }
            },
        );

        if run_web {
            layers_queried.push(if routed_via_tor { "tor_clearnet_web".into() } else { "clearnet_web".into() });
        }
        if run_deep {
            layers_queried.push("deep_web_indexes".into());
        }
        if run_dark {
            layers_queried.push("dark_web_indexers".into());
            if !tor_ok {
                warnings.push(
                    "Local Tor SOCKS5 proxy (127.0.0.1:9050/9055/9150) is not running; dark-web layer queried public .onion indexers (Ahmia + Ransomware.live) rather than direct Tor circuits.".into(),
                );
            }
        }

        for (label, res) in [
            ("BraveAPI", brave_api_res),
            ("TavilyAPI", tavily_api_res),
            ("SerperAPI", serper_api_res),
            ("SearXNG", sx_res),
            ("BingRSS", bing_rss_res),
            ("GoogleNewsRSS", gnews_rss_res),
            ("RedditRSS", reddit_rss_res),
            ("Bing", bing_res),
            ("Brave", brave_res),
            ("DuckDuckGoLite", ddg_lite_res),
            ("DuckDuckGo", ddg_res),
            ("DuckDuckGoInstant", ddg_api_res),
            ("Reddit", reddit_res),
            ("Mojeek", mojeek_res),
            ("Marginalia", marg_res),
            ("Wikipedia", wiki_res),
            ("HackerNews", hn_res),
            ("GitHub", gh_res),
            ("arXiv", arxiv_res),
            ("crt.sh", crt_res),
            ("Wayback", wb_res),
            ("InternetArchive", ia_res),
            ("ShodanInternetDB", ip_res),
            ("OSV", osv_res),
            ("Ahmia", ahmia_res),
            ("Ransomware.live", rw_res),
        ] {
            match res {
                Ok(mut v) => hits.append(&mut v),
                Err(e) => warnings.push(format!("{label}: {e}")),
            }
        }

        // Deduplicate normalized URLs across engines so multi-engine hits stay compact and unique.
        let mut seen_urls = HashSet::new();
        hits.retain(|h| {
            let norm = h.url.trim().trim_end_matches('/').to_ascii_lowercase();
            if norm.is_empty() {
                true
            } else {
                seen_urls.insert(norm)
            }
        });

        let routed_via_proton = override_client.is_some()
            && tor_addr.as_deref().map(|a| a.contains("proton")).unwrap_or(false);
        SearchReport {
            query: clean_q,
            scope: norm_scope.into(),
            total_hits: hits.len() + cves.len(),
            tor_proxy_detected: tor_ok,
            tor_proxy_addr: tor_addr.unwrap_or_default(),
            clandestine,
            routed_via_tor,
            routed_via_proton,
            route_label: if routed_via_tor {
                "TOR SOCKS5H (Remote DNS)".into()
            } else if routed_via_proton {
                "PROTON VPN TUNNEL".into()
            } else {
                "STANDARD WIRE".into()
            },
            layers_queried,
            hits,
            cves,
            warnings,
        }
    }

    async fn search_duckduckgo(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let enc = percent_encode(query);
        let url = format!("https://html.duckduckgo.com/html/?q={enc}");
        let html = client.get(&url).send().await?.text().await?;
        if is_ddg_bot_challenge(&html) {
            return Err(CoreError::Upstream(
                "DuckDuckGo blocked this Tor exit with a bot challenge (0 results returned)".into(),
            ));
        }

        let link_re = Regex::new(
            r#"(?is)<a[^>]*class="[^"]*result__a[^"]*"[^>]*href="([^"]+)"[^>]*>(.*?)</a>"#,
        )
        .unwrap();
        let snip_re =
            Regex::new(r#"(?is)<(?:a|div)[^>]*class="[^"]*result__snippet[^"]*"[^>]*>(.*?)</(?:a|div)>"#)
                .unwrap();

        let snips: Vec<String> = snip_re
            .captures_iter(&html)
            .map(|c| strip_html_tags(&c[1]))
            .collect();

        let mut out = Vec::new();
        for (idx, cap) in link_re.captures_iter(&html).enumerate() {
            if out.len() >= limit {
                break;
            }
            let raw_href = decode_html_entities(&cap[1]);
            let clean_url = extract_ddg_target(&raw_href);
            let title = strip_html_tags(&cap[2]);
            let snippet = snips.get(idx).cloned().unwrap_or_default();
            if !title.is_empty() && !clean_url.is_empty() {
                out.push(SearchHit {
                    layer: "web".into(),
                    source: "DuckDuckGo".into(),
                    title,
                    url: clean_url,
                    snippet,
                    extra: String::new(),
                });
            }
        }
        Ok(out)
    }

    async fn search_ddg_instant_api(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let enc = percent_encode(query);
        let url = format!("https://api.duckduckgo.com/?q={enc}&format=json&no_html=1&skip_disambig=1");
        let resp = client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Ok(vec![]);
        }
        let val: Value = resp.json().await.unwrap_or_default();
        let mut out = Vec::new();
        let heading = val.get("Heading").and_then(|x| x.as_str()).unwrap_or("").trim();
        let abs_text = val.get("AbstractText").and_then(|x| x.as_str()).unwrap_or("").trim();
        let abs_url = val.get("AbstractURL").and_then(|x| x.as_str()).unwrap_or("").trim();
        if !abs_text.is_empty() && !abs_url.is_empty() {
            out.push(SearchHit {
                layer: "web".into(),
                source: "DuckDuckGo Instant".into(),
                title: if heading.is_empty() { query.to_string() } else { heading.to_string() },
                url: abs_url.to_string(),
                snippet: abs_text.chars().take(280).collect(),
                extra: String::new(),
            });
        }
        if let Some(topics) = val.get("RelatedTopics").and_then(|x| x.as_array()) {
            for t in topics {
                if out.len() >= limit {
                    break;
                }
                let txt = t.get("Text").and_then(|x| x.as_str()).unwrap_or("").trim();
                let first_url = t.get("FirstURL").and_then(|x| x.as_str()).unwrap_or("").trim();
                if !txt.is_empty() && !first_url.is_empty() {
                    out.push(SearchHit {
                        layer: "web".into(),
                        source: "DuckDuckGo Instant".into(),
                        title: txt.chars().take(80).collect(),
                        url: first_url.to_string(),
                        snippet: txt.chars().take(240).collect(),
                        extra: String::new(),
                    });
                }
            }
        }
        Ok(out)
    }

    async fn search_wikipedia(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let enc = percent_encode(query);
        let url = format!(
            "https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch={enc}&format=json&srlimit={limit}"
        );
        let resp = client
            .get(&url)
            .header("Accept-Encoding", "identity")
            .send()
            .await?;
        let val: Value = resp.json().await?;
        let items = val
            .pointer("/query/search")
            .and_then(|x| x.as_array())
            .cloned()
            .unwrap_or_default();

        let mut out = Vec::new();
        for item in items {
            let title = item
                .get("title")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let snippet = strip_html_tags(
                item.get("snippet").and_then(|x| x.as_str()).unwrap_or(""),
            );
            if !title.is_empty() {
                let slug = percent_encode(&title.replace(' ', "_"));
                out.push(SearchHit {
                    layer: "web".into(),
                    source: "Wikipedia".into(),
                    title,
                    url: format!("https://en.wikipedia.org/wiki/{slug}"),
                    snippet,
                    extra: String::new(),
                });
            }
        }
        Ok(out)
    }

    async fn search_hackernews(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let enc = percent_encode(query);
        let url = format!("https://hn.algolia.com/api/v1/search?query={enc}&hitsPerPage={limit}");
        let val: Value = client.get(&url).send().await?.json().await?;
        let items = val
            .get("hits")
            .and_then(|x| x.as_array())
            .cloned()
            .unwrap_or_default();
        let mut out = Vec::new();
        for item in items {
            let title = item
                .get("title")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let obj_id = item.get("objectID").and_then(|x| x.as_str()).unwrap_or("");
            let url = item
                .get("url")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("https://news.ycombinator.com/item?id={obj_id}"));
            let pts = item.get("points").and_then(|x| x.as_u64()).unwrap_or(0);
            if !title.is_empty() {
                out.push(SearchHit {
                    layer: "web".into(),
                    source: "HackerNews".into(),
                    title,
                    url,
                    snippet: format!("HN discussion ({pts} pts)"),
                    extra: String::new(),
                });
            }
        }
        Ok(out)
    }

    async fn search_github(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let enc = percent_encode(query);
        let url = format!("https://api.github.com/search/repositories?q={enc}&per_page={limit}");
        let resp = client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Ok(vec![]);
        }
        let val: Value = resp.json().await?;
        let items = val
            .get("items")
            .and_then(|x| x.as_array())
            .cloned()
            .unwrap_or_default();
        let mut out = Vec::new();
        for item in items {
            let name = item
                .get("full_name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let url = item
                .get("html_url")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let desc = item
                .get("description")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let stars = item.get("stargazers_count").and_then(|x| x.as_u64()).unwrap_or(0);
            if !name.is_empty() {
                out.push(SearchHit {
                    layer: "deep".into(),
                    source: "GitHub".into(),
                    title: format!("{name} ({stars} stars)"),
                    url,
                    snippet: desc,
                    extra: String::new(),
                });
            }
        }
        Ok(out)
    }

    async fn search_arxiv(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let enc = percent_encode(query);
        let url = format!(
            "https://export.arxiv.org/api/query?search_query=all:{enc}&start=0&max_results={limit}"
        );
        let xml = client.get(&url).send().await?.text().await?;
        let entry_re = Regex::new(r"(?is)<entry>(.*?)</entry>").unwrap();
        let title_re = Regex::new(r"(?is)<title>(.*?)</title>").unwrap();
        let id_re = Regex::new(r"(?is)<id>(.*?)</id>").unwrap();
        let sum_re = Regex::new(r"(?is)<summary>(.*?)</summary>").unwrap();

        let mut out = Vec::new();
        for cap in entry_re.captures_iter(&xml).take(limit) {
            let block = &cap[1];
            let title = title_re
                .captures(block)
                .map(|c| strip_html_tags(&c[1]))
                .unwrap_or_default();
            let url = id_re
                .captures(block)
                .map(|c| c[1].trim().to_string())
                .unwrap_or_default();
            let snippet = sum_re
                .captures(block)
                .map(|c| strip_html_tags(&c[1]).chars().take(240).collect::<String>())
                .unwrap_or_default();
            if !title.is_empty() && !url.is_empty() {
                out.push(SearchHit {
                    layer: "deep".into(),
                    source: "arXiv".into(),
                    title,
                    url,
                    snippet,
                    extra: "Research paper".into(),
                });
            }
        }
        Ok(out)
    }

    async fn search_crtsh(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let domain_re = Regex::new(r"(?i)\b([a-z0-9-]+\.[a-z]{2,24})\b").unwrap();
        let Some(m) = domain_re.find(query) else {
            return Ok(vec![]);
        };
        let domain = m.as_str();
        let url = format!("https://crt.sh/?q=%25.{domain}&output=json");
        let resp = client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Ok(vec![]);
        }
        let rows: Vec<Value> = resp.json().await.unwrap_or_default();
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for r in rows {
            if out.len() >= limit {
                break;
            }
            let name = r
                .get("name_value")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            if name.is_empty() || !seen.insert(name.clone()) {
                continue;
            }
            let issuer = r
                .get("issuer_name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            out.push(SearchHit {
                layer: "deep".into(),
                source: "crt.sh".into(),
                title: format!("CT Subdomain: {name}"),
                url: format!("https://crt.sh/?q={}", percent_encode(&name)),
                snippet: format!("Issuer: {}", issuer.chars().take(120).collect::<String>()),
                extra: domain.into(),
            });
        }
        Ok(out)
    }

    async fn search_wayback(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let domain_re = Regex::new(r"(?i)\b([a-z0-9-]+\.[a-z]{2,24})\b").unwrap();
        let Some(m) = domain_re.find(query) else {
            return Ok(vec![]);
        };
        let domain = m.as_str();
        let url = format!(
            "https://web.archive.org/cdx/search/cdx?url={domain}/*&output=json&limit={limit}&filter=statuscode:200&collapse=urlkey"
        );
        let resp = client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Ok(vec![]);
        }
        let rows: Vec<Vec<String>> = resp.json().await.unwrap_or_default();
        let mut out = Vec::new();
        for r in rows.into_iter().skip(1).take(limit) {
            if r.len() < 3 {
                continue;
            }
            let ts = &r[1];
            let orig = &r[2];
            out.push(SearchHit {
                layer: "deep".into(),
                source: "Wayback CDX".into(),
                title: format!("Archived: {orig}"),
                url: format!("https://web.archive.org/web/{ts}/{orig}"),
                snippet: format!("Snapshot timestamp {ts}"),
                extra: String::new(),
            });
        }
        Ok(out)
    }

    async fn search_shodan_internetdb(&self, client: &Client, query: &str) -> Result<Vec<SearchHit>, CoreError> {
        let ip_re = Regex::new(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b").unwrap();
        let Some(m) = ip_re.find(query) else {
            return Ok(vec![]);
        };
        let ip = m.as_str();
        let url = format!("https://internetdb.shodan.io/{ip}");
        let resp = client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Ok(vec![]);
        }
        let val: Value = resp.json().await?;
        let ports = val
            .get("ports")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_u64()).map(|n| n.to_string()).collect::<Vec<_>>().join(", "))
            .unwrap_or_default();
        let vulns = val
            .get("vulns")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", "))
            .unwrap_or_default();
        Ok(vec![SearchHit {
            layer: "deep".into(),
            source: "Shodan InternetDB".into(),
            title: format!("Host Intel: {ip}"),
            url: format!("https://www.shodan.io/host/{ip}"),
            snippet: format!("Open ports: [{ports}] | Vulns: [{vulns}]"),
            extra: ip.into(),
        }])
    }

    async fn search_ahmia(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let enc = percent_encode(query);
        let url = format!("https://ahmia.fi/search/?q={enc}");
        let resp = client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Err(CoreError::Upstream(format!("Ahmia HTTP {}", resp.status())));
        }
        let html = resp.text().await?;
        let item_re = Regex::new(
            r#"(?is)<li[^>]*class="[^"]*result[^"]*"[^>]*>(.*?)</li>"#,
        )
        .unwrap();
        let link_re = Regex::new(r#"(?is)<a[^>]*href="([^"]+)"[^>]*>(.*?)</a>"#).unwrap();
        let p_re = Regex::new(r"(?is)<p[^>]*>(.*?)</p>").unwrap();
        let cite_re = Regex::new(r"(?is)<cite[^>]*>(.*?)</cite>").unwrap();

        let mut out = Vec::new();
        for cap in item_re.captures_iter(&html).take(limit) {
            let block = &cap[1];
            let (raw_url, title) = link_re
                .captures(block)
                .map(|c| (decode_html_entities(&c[1]), strip_html_tags(&c[2])))
                .unwrap_or_default();
            let onion = cite_re
                .captures(block)
                .map(|c| strip_html_tags(&c[1]))
                .unwrap_or(raw_url);
            let snippet = p_re
                .captures(block)
                .map(|c| strip_html_tags(&c[1]))
                .unwrap_or_default();
            if !title.is_empty() {
                out.push(SearchHit {
                    layer: "dark".into(),
                    source: "Ahmia .onion Index".into(),
                    title,
                    url: onion,
                    snippet,
                    extra: "Hidden service index".into(),
                });
            }
        }
        Ok(out)
    }

    async fn search_ransomware_live(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let q_low = query.to_ascii_lowercase();
        let resp = client
            .get("https://api.ransomware.live/v2/recentvictims")
            .send()
            .await?;
        if !resp.status().is_success() {
            return Ok(vec![]);
        }
        let items: Vec<Value> = resp.json().await.unwrap_or_default();
        let tokens: Vec<&str> = q_low
            .split_whitespace()
            .filter(|w| w.len() >= 3 && !matches!(*w, "dark" | "web" | "deep" | "search" | "scour" | "the" | "for"))
            .collect();

        let mut out = Vec::new();
        for item in items {
            if out.len() >= limit {
                break;
            }
            let victim = item
                .get("victim")
                .or_else(|| item.get("post_title"))
                .and_then(|x| x.as_str())
                .unwrap_or("");
            let group = item.get("group").and_then(|x| x.as_str()).unwrap_or("");
            let country = item.get("country").and_then(|x| x.as_str()).unwrap_or("");
            let discovered = item.get("discovered").and_then(|x| x.as_str()).unwrap_or("");
            let blob = format!("{victim} {group} {country}").to_ascii_lowercase();
            let matches_query = tokens.is_empty()
                || q_low.contains("ransomware")
                || q_low.contains("leak")
                || q_low.contains("dark")
                || tokens.iter().any(|t| blob.contains(t));
            if !matches_query || victim.is_empty() {
                continue;
            }
            out.push(SearchHit {
                layer: "dark".into(),
                source: "Ransomware.live Threat Intel".into(),
                title: format!("[{group}] {victim}"),
                url: format!("https://www.ransomware.live/group/{}", percent_encode(group)),
                snippet: format!("Country: {country} | Discovered: {discovered}"),
                extra: "Leak telemetry".into(),
            });
        }
        Ok(out)
    }

    async fn search_mojeek(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let enc = percent_encode(query);
        let url = format!("https://www.mojeek.com/search?q={enc}");
        let resp = client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Ok(vec![]);
        }
        let html = resp.text().await?;
        let item_re = Regex::new(r#"(?is)<a[^>]*class="[^"]*\btitle\b[^"]*"[^>]*href="([^"]+)"[^>]*>(.*?)</a>"#).unwrap();
        let snip_re = Regex::new(r#"(?is)<p[^>]*class="[^"]*\bs\b[^"]*"[^>]*>(.*?)</p>"#).unwrap();
        let snips: Vec<String> = snip_re.captures_iter(&html).map(|c| strip_html_tags(&c[1])).collect();

        let mut out = Vec::new();
        for (idx, cap) in item_re.captures_iter(&html).enumerate() {
            if out.len() >= limit {
                break;
            }
            let target = decode_html_entities(&cap[1]);
            let title = strip_html_tags(&cap[2]);
            let snippet = snips.get(idx).cloned().unwrap_or_default();
            if !title.is_empty() && (target.starts_with("http://") || target.starts_with("https://")) {
                out.push(SearchHit {
                    layer: "web".into(),
                    source: "Mojeek".into(),
                    title,
                    url: target,
                    snippet,
                    extra: "Privacy web index".into(),
                });
            }
        }
        Ok(out)
    }

    async fn search_marginalia(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let enc = percent_encode(query);
        let url = format!("https://search.marginalia.nu/search?query={enc}");
        let resp = client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Ok(vec![]);
        }
        let html = resp.text().await?;
        let link_re = Regex::new(r#"(?is)<h2[^>]*>\s*<a[^>]*href="([^"]+)"[^>]*>(.*?)</a>"#).unwrap();
        let mut out = Vec::new();
        for cap in link_re.captures_iter(&html) {
            if out.len() >= limit {
                break;
            }
            let target = decode_html_entities(&cap[1]);
            let title = strip_html_tags(&cap[2]);
            if !title.is_empty() && (target.starts_with("http://") || target.starts_with("https://")) {
                out.push(SearchHit {
                    layer: "web".into(),
                    source: "Marginalia".into(),
                    title,
                    url: target,
                    snippet: "Independent small-web index".into(),
                    extra: String::new(),
                });
            }
        }
        Ok(out)
    }

    async fn search_searxng(
        &self,
        client: &Client,
        base_url: &str,
        query: &str,
        limit: usize,
    ) -> Result<Vec<SearchHit>, CoreError> {
        let base = base_url.trim().trim_end_matches('/');
        if base.is_empty() {
            return Ok(vec![]);
        }
        let enc = percent_encode(query);
        let url = format!("{base}/search?q={enc}&format=json");
        let resp = client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Err(CoreError::Upstream(format!("SearXNG HTTP {}", resp.status())));
        }
        let val: Value = resp.json().await.unwrap_or_default();
        let items = val
            .get("results")
            .and_then(|x| x.as_array())
            .cloned()
            .unwrap_or_default();
        let mut out = Vec::new();
        for item in items.into_iter().take(limit) {
            let title = item.get("title").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let target = item.get("url").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let content = item.get("content").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let eng = item.get("engine").and_then(|v| v.as_str()).unwrap_or("SearXNG");
            if !title.is_empty() && !target.is_empty() {
                out.push(SearchHit {
                    layer: "web".into(),
                    source: format!("SearXNG/{eng}"),
                    title,
                    url: target,
                    snippet: content.chars().take(240).collect(),
                    extra: String::new(),
                });
            }
        }
        Ok(out)
    }

    async fn search_internet_archive(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let enc = percent_encode(query);
        let url = format!(
            "https://archive.org/advancedsearch.php?q={enc}&fl[]=identifier&fl[]=title&fl[]=description&rows={limit}&output=json"
        );
        let resp = client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Ok(vec![]);
        }
        let val: Value = resp.json().await.unwrap_or_default();
        let docs = val
            .pointer("/response/docs")
            .and_then(|x| x.as_array())
            .cloned()
            .unwrap_or_default();
        let mut out = Vec::new();
        for doc in docs.into_iter().take(limit) {
            let id = doc.get("identifier").and_then(|v| v.as_str()).unwrap_or("").trim();
            if id.is_empty() {
                continue;
            }
            let title = doc
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or(id)
                .to_string();
            let desc = doc
                .get("description")
                .and_then(|v| v.as_str().or_else(|| v.as_array().and_then(|a| a.first().and_then(|x| x.as_str()))))
                .unwrap_or("")
                .chars()
                .take(220)
                .collect::<String>();
            out.push(SearchHit {
                layer: "deep".into(),
                source: "Internet Archive".into(),
                title,
                url: format!("https://archive.org/details/{}", percent_encode(id)),
                snippet: strip_html_tags(&desc),
                extra: "Archive item".into(),
            });
        }
        Ok(out)
    }

    async fn search_osv(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let q_trim = query.trim();
        let pkg = q_trim
            .split_whitespace()
            .find(|w| w.len() >= 2 && w.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '@')))
            .unwrap_or(q_trim);
        if pkg.is_empty() {
            return Ok(vec![]);
        }
        let resp = client
            .post("https://api.osv.dev/v1/query")
            .json(&serde_json::json!({ "package": { "name": pkg } }))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Ok(vec![]);
        }
        let val: Value = resp.json().await.unwrap_or_default();
        let vulns = val
            .get("vulns")
            .and_then(|x| x.as_array())
            .cloned()
            .unwrap_or_default();
        let mut out = Vec::new();
        for v in vulns.into_iter().take(limit) {
            let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let summary = v
                .get("summary")
                .or_else(|| v.get("details"))
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .chars()
                .take(220)
                .collect::<String>();
            if !id.is_empty() {
                out.push(SearchHit {
                    layer: "deep".into(),
                    source: "OSV.dev".into(),
                    title: format!("{id} ({pkg})"),
                    url: format!("https://osv.dev/vulnerability/{}", percent_encode(&id)),
                    snippet: summary,
                    extra: "Open Source Vuln DB".into(),
                });
            }
        }
        Ok(out)
    }

    async fn search_bing_html(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let enc = percent_encode(query);
        let url = format!("https://www.bing.com/search?q={enc}&count=20");
        let resp = client
            .get(&url)
            .header("Accept-Language", "en-US,en;q=0.9")
            .send()
            .await?;
        if !resp.status().is_success() {
            return Ok(vec![]);
        }
        let html = resp.text().await?;
        let algo_re = Regex::new(r#"(?is)<li[^>]*class="[^"]*\bb_algo\b[^"]*"[^>]*>(.*?)</li>"#).unwrap();
        let link_re = Regex::new(r#"(?is)<h2[^>]*>\s*<a[^>]*href="([^"]+)"[^>]*>(.*?)</a>"#).unwrap();
        let snip_re = Regex::new(r#"(?is)<p[^>]*>(.*?)</p>"#).unwrap();

        let mut out = Vec::new();
        for cap in algo_re.captures_iter(&html) {
            if out.len() >= limit {
                break;
            }
            let block = &cap[1];
            let Some(lcap) = link_re.captures(block) else {
                continue;
            };
            let target = unwrap_bing_redirect_url(&decode_html_entities(&lcap[1]));
            let title = strip_html_tags(&lcap[2]);
            let snippet = snip_re
                .captures(block)
                .map(|c| strip_html_tags(&c[1]))
                .unwrap_or_default();
            if !title.is_empty() && (target.starts_with("http://") || target.starts_with("https://")) {
                out.push(SearchHit {
                    layer: "web".into(),
                    source: "Bing".into(),
                    title,
                    url: target,
                    snippet,
                    extra: String::new(),
                });
            }
        }
        Ok(out)
    }

    async fn search_brave_html(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let enc = percent_encode(query);
        let url = format!("https://search.brave.com/search?q={enc}&source=web");
        let resp = client
            .get(&url)
            .header("Accept-Language", "en-US,en;q=0.9")
            .send()
            .await?;
        if !resp.status().is_success() {
            return Ok(vec![]);
        }
        let html = resp.text().await?;
        let item_re = Regex::new(r#"(?is)<a[^>]*href="(https?://[^"]+)"[^>]*class="[^"]*(?:heading-serpresult|result-header)[^"]*"[^>]*>(.*?)</a>"#).unwrap();
        let alt_re = Regex::new(r#"(?is)<div[^>]*data-type="web"[^>]*>.*?<a[^>]*href="(https?://[^"]+)"[^>]*>(.*?)</a>"#).unwrap();

        let mut out = Vec::new();
        let caps: Vec<(String, String)> = {
            let v: Vec<(String, String)> = item_re
                .captures_iter(&html)
                .map(|c| (decode_html_entities(&c[1]), strip_html_tags(&c[2])))
                .collect();
            if v.is_empty() {
                alt_re
                    .captures_iter(&html)
                    .map(|c| (decode_html_entities(&c[1]), strip_html_tags(&c[2])))
                    .collect()
            } else {
                v
            }
        };
        for (target, title) in caps {
            if out.len() >= limit {
                break;
            }
            if title.is_empty() || target.contains("search.brave.com") {
                continue;
            }
            out.push(SearchHit {
                layer: "web".into(),
                source: "Brave Search".into(),
                title,
                url: target,
                snippet: String::new(),
                extra: String::new(),
            });
        }
        Ok(out)
    }

    async fn search_ddg_lite(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let enc = percent_encode(query);
        let url = format!("https://lite.duckduckgo.com/lite/?q={enc}");
        let html = client.get(&url).send().await?.text().await?;
        if is_ddg_bot_challenge(&html) {
            return Ok(vec![]);
        }
        let link_re = Regex::new(r#"(?is)<a[^>]*class="[^"]*result-link[^"]*"[^>]*href="([^"]+)"[^>]*>(.*?)</a>"#).unwrap();
        let snip_re = Regex::new(r#"(?is)<td[^>]*class="[^"]*result-snippet[^"]*"[^>]*>(.*?)</td>"#).unwrap();
        let snips: Vec<String> = snip_re.captures_iter(&html).map(|c| strip_html_tags(&c[1])).collect();

        let mut out = Vec::new();
        for (idx, cap) in link_re.captures_iter(&html).enumerate() {
            if out.len() >= limit {
                break;
            }
            let target = extract_ddg_target(&decode_html_entities(&cap[1]));
            let title = strip_html_tags(&cap[2]);
            let snippet = snips.get(idx).cloned().unwrap_or_default();
            if !title.is_empty() && (target.starts_with("http://") || target.starts_with("https://")) {
                out.push(SearchHit {
                    layer: "web".into(),
                    source: "DuckDuckGo Lite".into(),
                    title,
                    url: target,
                    snippet,
                    extra: String::new(),
                });
            }
        }
        Ok(out)
    }

    async fn search_reddit_json(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let enc = percent_encode(query);
        let url = format!("https://www.reddit.com/search.json?q={enc}&limit={limit}&sort=relevance&raw_json=1");
        let resp = client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Ok(vec![]);
        }
        let val: Value = resp.json().await.unwrap_or_default();
        let children = val
            .pointer("/data/children")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut out = Vec::new();
        for ch in children.into_iter().take(limit) {
            let Some(d) = ch.get("data") else { continue; };
            let title = d.get("title").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let sub = d.get("subreddit_name_prefixed").and_then(|v| v.as_str()).unwrap_or("reddit");
            let permalink = d.get("permalink").and_then(|v| v.as_str()).unwrap_or("");
            let score = d.get("score").and_then(|v| v.as_i64()).unwrap_or(0);
            let selftext: String = d.get("selftext").and_then(|v| v.as_str()).unwrap_or("").chars().take(180).collect();
            let link = if permalink.starts_with('/') {
                format!("https://www.reddit.com{permalink}")
            } else {
                d.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string()
            };
            if !title.is_empty() && !link.is_empty() {
                out.push(SearchHit {
                    layer: "web".into(),
                    source: "Reddit".into(),
                    title: format!("[{sub}] {title}"),
                    url: link,
                    snippet: if selftext.is_empty() { format!("{sub} discussion (score {score})") } else { selftext },
                    extra: String::new(),
                });
            }
        }
        Ok(out)
    }

    async fn search_bing_rss(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let enc = percent_encode(query);
        let url = format!("https://www.bing.com/search?q={enc}&format=rss");
        let resp = client
            .get(&url)
            .header("Accept-Encoding", "identity")
            .send()
            .await?;
        let xml = resp.text().await?;
        Ok(parse_rss_or_atom_items(&xml, "Bing RSS", limit))
    }

    async fn search_google_news_rss(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let enc = percent_encode(query);
        let url = format!("https://news.google.com/rss/search?q={enc}&hl=en-US&gl=US&ceid=US:en");
        let resp = client
            .get(&url)
            .header("Accept-Encoding", "identity")
            .send()
            .await?;
        let xml = resp.text().await?;
        Ok(parse_rss_or_atom_items(&xml, "Google News RSS", limit))
    }

    async fn search_reddit_rss(&self, client: &Client, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let enc = percent_encode(query);
        let url = format!("https://www.reddit.com/search.rss?q={enc}&include_over_18=on");
        let resp = client
            .get(&url)
            .header("Accept-Encoding", "identity")
            .header("User-Agent", "Mozilla/5.0 (compatible; StalwartCorset/2.5)")
            .send()
            .await?;
        if !resp.status().is_success() {
            return Ok(vec![]);
        }
        let xml = resp.text().await?;
        Ok(parse_rss_or_atom_items(&xml, "Reddit Atom", limit))
    }

    async fn search_brave_api(&self, client: &Client, api_key: &str, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let enc = percent_encode(query);
        let url = format!("https://api.search.brave.com/res/v1/web/search?q={enc}&count={limit}");
        let resp = client
            .get(&url)
            .header("Accept-Encoding", "identity")
            .header("X-Subscription-Token", api_key)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(CoreError::Upstream(format!("Brave API HTTP {}", resp.status())));
        }
        let val: Value = resp.json().await.unwrap_or_default();
        let mut out = Vec::new();
        if let Some(arr) = val.pointer("/web/results").and_then(|x| x.as_array()) {
            for item in arr.iter().take(limit) {
                let title = item.get("title").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                let u = item.get("url").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                let snip = item.get("description").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                if !title.is_empty() && !u.is_empty() {
                    out.push(SearchHit {
                        layer: "web".into(),
                        source: "Brave API".into(),
                        title,
                        url: u,
                        snippet: strip_html_tags(&snip).chars().take(240).collect(),
                        extra: String::new(),
                    });
                }
            }
        }
        Ok(out)
    }

    async fn search_tavily_api(&self, client: &Client, api_key: &str, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let resp = client
            .post("https://api.tavily.com/search")
            .header("Accept-Encoding", "identity")
            .json(&serde_json::json!({
                "api_key": api_key,
                "query": query,
                "max_results": limit,
            }))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(CoreError::Upstream(format!("Tavily API HTTP {}", resp.status())));
        }
        let val: Value = resp.json().await.unwrap_or_default();
        let mut out = Vec::new();
        if let Some(arr) = val.get("results").and_then(|x| x.as_array()) {
            for item in arr.iter().take(limit) {
                let title = item.get("title").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                let u = item.get("url").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                let snip = item.get("content").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                if !title.is_empty() && !u.is_empty() {
                    out.push(SearchHit {
                        layer: "web".into(),
                        source: "Tavily API".into(),
                        title,
                        url: u,
                        snippet: snip.chars().take(240).collect(),
                        extra: String::new(),
                    });
                }
            }
        }
        Ok(out)
    }

    async fn search_serper_api(&self, client: &Client, api_key: &str, query: &str, limit: usize) -> Result<Vec<SearchHit>, CoreError> {
        let resp = client
            .post("https://google.serper.dev/search")
            .header("Accept-Encoding", "identity")
            .header("X-API-KEY", api_key)
            .json(&serde_json::json!({ "q": query, "num": limit }))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(CoreError::Upstream(format!("Serper API HTTP {}", resp.status())));
        }
        let val: Value = resp.json().await.unwrap_or_default();
        let mut out = Vec::new();
        if let Some(arr) = val.get("organic").and_then(|x| x.as_array()) {
            for item in arr.iter().take(limit) {
                let title = item.get("title").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                let u = item.get("link").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                let snip = item.get("snippet").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                if !title.is_empty() && !u.is_empty() {
                    out.push(SearchHit {
                        layer: "web".into(),
                        source: "Serper Google API".into(),
                        title,
                        url: u,
                        snippet: snip.chars().take(240).collect(),
                        extra: String::new(),
                    });
                }
            }
        }
        Ok(out)
    }
}

/// Returns `true` if a response is a Cloudflare or generic anti-bot JS interstitial challenge.
pub fn is_antibot_interstitial(status: u16, cf_mitigated: bool, body: &str) -> bool {
    if cf_mitigated {
        return true;
    }
    let low = body.to_ascii_lowercase();
    let challenge_marker = low.contains("just a moment...")
        || low.contains("attention required! | cloudflare")
        || low.contains("cf-browser-verification")
        || low.contains("checking your browser before accessing")
        || low.contains("enable javascript and cookies to continue")
        || low.contains("/cdn-cgi/challenge-platform/");
    if challenge_marker && (status == 403 || status == 429 || status == 503 || status == 200) {
        return true;
    }
    false
}

/// Parses RSS `<item>` and Atom `<entry>` XML feeds into normalized `SearchHit` results.
pub fn parse_rss_or_atom_items(xml: &str, source_label: &str, limit: usize) -> Vec<SearchHit> {
    let unwrap_xml_text = |s: &str| -> String {
        let trimmed = s.trim();
        let no_cdata = trimmed
            .strip_prefix("<![CDATA[")
            .and_then(|x| x.strip_suffix("]]>"))
            .unwrap_or(trimmed);
        strip_html_tags(&decode_html_entities(no_cdata))
    };
    let tag_re = |tag: &str| -> Regex {
        Regex::new(&format!(r"(?is)<{tag}\b[^>]*>(.*?)</{tag}>")).unwrap()
    };
    let title_re = tag_re("title");
    let link_text_re = tag_re("link");
    let link_attr_re = Regex::new(r#"(?is)<link\b[^>]*href=["']([^"']+)["']"#).unwrap();
    let desc_re = tag_re("description");
    let sum_re = tag_re("summary");
    let content_re = tag_re("content");

    let mut out = Vec::new();
    let item_re = Regex::new(r"(?is)<item\b[^>]*>(.*?)</item>").unwrap();
    for cap in item_re.captures_iter(xml) {
        if out.len() >= limit {
            break;
        }
        let block = &cap[1];
        let title = title_re.captures(block).map(|c| unwrap_xml_text(&c[1])).unwrap_or_default();
        let raw_url = link_text_re
            .captures(block)
            .map(|c| unwrap_xml_text(&c[1]))
            .or_else(|| link_attr_re.captures(block).map(|c| decode_html_entities(&c[1])))
            .unwrap_or_default();
        let url = unwrap_bing_redirect_url(&raw_url);
        let snippet: String = desc_re
            .captures(block)
            .or_else(|| sum_re.captures(block))
            .map(|c| unwrap_xml_text(&c[1]))
            .unwrap_or_default()
            .chars()
            .take(240)
            .collect();
        if !title.is_empty() && url.starts_with("http") {
            out.push(SearchHit {
                layer: "web".into(),
                source: source_label.to_string(),
                title,
                url,
                snippet,
                extra: String::new(),
            });
        }
    }

    if out.len() < limit {
        let entry_re = Regex::new(r"(?is)<entry\b[^>]*>(.*?)</entry>").unwrap();
        for cap in entry_re.captures_iter(xml) {
            if out.len() >= limit {
                break;
            }
            let block = &cap[1];
            let title = title_re.captures(block).map(|c| unwrap_xml_text(&c[1])).unwrap_or_default();
            let raw_url = link_attr_re
                .captures(block)
                .map(|c| decode_html_entities(&c[1]))
                .or_else(|| link_text_re.captures(block).map(|c| unwrap_xml_text(&c[1])))
                .unwrap_or_default();
            let url = unwrap_bing_redirect_url(&raw_url);
            let snippet: String = sum_re
                .captures(block)
                .or_else(|| content_re.captures(block))
                .map(|c| unwrap_xml_text(&c[1]))
                .unwrap_or_default()
                .chars()
                .take(240)
                .collect();
            if !title.is_empty() && url.starts_with("http") {
                out.push(SearchHit {
                    layer: "web".into(),
                    source: source_label.to_string(),
                    title,
                    url,
                    snippet,
                    extra: String::new(),
                });
            }
        }
    }
    out
}

/// Unwraps Bing click-tracking redirect URLs (`bing.com/ck/a?...&u=a1<base64>`).
pub fn unwrap_bing_redirect_url(raw_href: &str) -> String {
    let trimmed = raw_href.trim();
    if let Some(pos) = trimmed.find("&u=").or_else(|| trimmed.find("?u=")) {
        let tail = &trimmed[pos + 3..];
        let enc_val = tail.split('&').next().unwrap_or("");
        if let Some(b64) = enc_val.strip_prefix("a1") {
            for engine in [URL_SAFE_NO_PAD, URL_SAFE, STANDARD_NO_PAD, STANDARD] {
                if let Ok(bytes) = engine.decode(b64) {
                    if let Ok(decoded) = String::from_utf8(bytes) {
                        if decoded.starts_with("http://") || decoded.starts_with("https://") {
                            return decoded;
                        }
                    }
                }
            }
        }
    }
    trimmed.to_string()
}

pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn extract_ddg_target(href: &str) -> String {
    if let Some(idx) = href.find("uddg=") {
        let tail = &href[idx + 5..];
        let enc = tail.split('&').next().unwrap_or(tail);
        return percent_decode(enc);
    }
    if href.starts_with("//") {
        return format!("https:{href}");
    }
    href.to_string()
}

pub fn is_ddg_bot_challenge(html: &str) -> bool {
    let low = html.to_ascii_lowercase();
    low.contains("anomaly-modal")
        || low.contains("cc=botnet")
        || low.contains("unfortunately, bots use duckduckgo too")
        || (low.contains("challenge-form") && low.contains("duckduckgo"))
}

pub fn decode_html_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&nbsp;", " ")
}

pub fn strip_html_tags(raw: &str) -> String {
    let no_script = Regex::new(r"(?is)<(?:script|style|noscript|svg)\b[^>]*>.*?</(?:script|style|noscript|svg)>").unwrap();
    let stripped_blocks = no_script.replace_all(raw, " ");
    let mut out = String::with_capacity(stripped_blocks.len());
    let mut in_tag = false;
    for ch in stripped_blocks.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    decode_html_entities(&out)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_html_and_ddg_decode() {
        let cleaned = strip_html_tags("<b>Hello</b> &amp; <i>world</i>!");
        assert_eq!(cleaned, "Hello & world !");

        let decoded = extract_ddg_target("//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fdocs%3Fa%3D1&rut=123");
        assert_eq!(decoded, "https://example.com/docs?a=1");
    }

    #[test]
    fn test_classify_research_intent() {
        assert_eq!(
            classify_research_intent("/cve CVE-2021-44228"),
            ResearchIntent::Cve { query: "CVE-2021-44228".into() }
        );
        assert_eq!(
            classify_research_intent("Check CVE-2024-3094 in our db"),
            ResearchIntent::Cve { query: "CVE-2024-3094".into() }
        );
        assert_eq!(
            classify_research_intent("Scour the dark web and deep web for Log4j leaks"),
            ResearchIntent::MultiSearch {
                scope: "all".into(),
                query: "Scour the dark web and deep web for Log4j leaks".into()
            }
        );
        assert_eq!(
            classify_research_intent("Write a binary search in Rust"),
            ResearchIntent::None
        );
        assert_eq!(
            classify_research_intent("Do this locally without searching the web: create a file and verify it"),
            ResearchIntent::None
        );
        assert_eq!(
            classify_research_intent("Build a local tool that searches online for new CVEs"),
            ResearchIntent::None
        );
        assert_eq!(
            classify_research_intent("Look into this company and map its infrastructure"),
            ResearchIntent::Investigate {
                target: "Look into this company and map its infrastructure".into()
            }
        );
    }

    #[test]
    fn test_detect_ddg_bot_challenge() {
        let blocked = r#"<form id="challenge-form" class="anomaly-modal">Unfortunately, bots use DuckDuckGo too.</form>"#;
        assert!(is_ddg_bot_challenge(blocked));
        assert!(!is_ddg_bot_challenge(r#"<div class="results"><a class="result__a" href="https://example.com">Example</a></div>"#));
    }

    #[test]
    fn test_strip_html_removes_script_and_style_blocks() {
        let html = "<html><head><style>body{color:red}</style><script>window.__DATA__={a:1};</script></head><body><h1>Real Title</h1><p>Clean body text.</p></body></html>";
        let cleaned = strip_html_tags(html);
        assert_eq!(cleaned, "Real Title Clean body text.");
        assert!(!cleaned.contains("__DATA__"));
        assert!(!cleaned.contains("color:red"));
    }

    #[test]
    fn test_unwrap_bing_redirect_url() {
        let b64 = URL_SAFE_NO_PAD.encode("https://example.com/profile?id=42");
        let bing = format!("https://www.bing.com/ck/a?!&&p=123&u=a1{b64}&ntb=1");
        assert_eq!(unwrap_bing_redirect_url(&bing), "https://example.com/profile?id=42");
        assert_eq!(unwrap_bing_redirect_url("https://direct.example.org"), "https://direct.example.org");
    }

    #[test]
    fn test_parse_rss_or_atom_and_antibot_detection() {
        let rss = r#"
        <rss><channel>
          <item>
            <title><![CDATA[Tokio 1.41 Released]]></title>
            <link>https://tokio.rs/blog/2024</link>
            <description><![CDATA[<p>Async runtime update</p>]]></description>
          </item>
        </channel></rss>"#;
        let rss_hits = parse_rss_or_atom_items(rss, "Bing RSS", 5);
        assert_eq!(rss_hits.len(), 1);
        assert_eq!(rss_hits[0].title, "Tokio 1.41 Released");
        assert_eq!(rss_hits[0].url, "https://tokio.rs/blog/2024");
        assert_eq!(rss_hits[0].snippet, "Async runtime update");

        let atom = r#"
        <feed>
          <entry>
            <title>Reddit Rust Thread</title>
            <link href="https://www.reddit.com/r/rust/comments/abc123/test/"/>
            <summary>Discussion on zero-trace HTTP clients</summary>
          </entry>
        </feed>"#;
        let atom_hits = parse_rss_or_atom_items(atom, "Reddit Atom", 5);
        assert_eq!(atom_hits.len(), 1);
        assert_eq!(atom_hits[0].url, "https://www.reddit.com/r/rust/comments/abc123/test/");

        assert!(is_antibot_interstitial(403, true, ""));
        assert!(is_antibot_interstitial(403, false, "<html><title>Just a moment...</title></html>"));
        assert!(!is_antibot_interstitial(200, false, "<html><body><h1>Example Domain</h1></body></html>"));
    }
}
