use crate::process::configure_hidden_std;
use chrono::{DateTime, Local, Utc};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const STALWART_VERSION: &str = "2.5.8";
pub const DEFAULT_UPDATE_FEED_URL: &str =
    "https://github.com/sworrl/stalwart-companion/releases/latest/download/releases.json";
pub const GITHUB_LATEST_API_URL: &str =
    "https://api.github.com/repos/sworrl/stalwart-companion/releases/latest";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseAssetInfo {
    pub name: String,
    pub size: u64,
    pub url: String,
    pub sha256: String,
    #[serde(default)]
    pub thumbprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseManifestInfo {
    pub version: String,
    pub tag: String,
    pub channel: String,
    pub published_at: String,
    pub notes: String,
    #[serde(default)]
    pub assets: Vec<ReleaseAssetInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdaterSettings {
    pub current_version: String,
    pub channel: String,
    pub feed_url: String,
    #[serde(default = "default_true")]
    pub auto_check: bool,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub pinned_thumbprint: Option<String>,
    #[serde(default)]
    pub last_checked: Option<DateTime<Utc>>,
}

fn default_true() -> bool {
    true
}

impl Default for UpdaterSettings {
    fn default() -> Self {
        Self {
            current_version: STALWART_VERSION.to_string(),
            channel: "stable".to_string(),
            feed_url: DEFAULT_UPDATE_FEED_URL.to_string(),
            auto_check: true,
            etag: None,
            pinned_thumbprint: None,
            last_checked: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdaterStatus {
    pub current_version: String,
    pub stage: String,
    pub status_message: String,
    pub update_available: bool,
    #[serde(default)]
    pub latest_release: Option<ReleaseManifestInfo>,
    #[serde(default)]
    pub last_error: String,
    pub settings: UpdaterSettings,
    #[serde(default)]
    pub staged_path: String,
}

impl UpdaterStatus {
    fn from_settings(settings: UpdaterSettings) -> Self {
        Self {
            current_version: STALWART_VERSION.to_string(),
            stage: "idle".to_string(),
            status_message: format!("Installed v{STALWART_VERSION} ({})", settings.channel),
            update_available: false,
            latest_release: None,
            last_error: String::new(),
            settings,
            staged_path: String::new(),
        }
    }
}

/// Compares dotted version strings like `"2.5.2"` vs `"2.5.1"` numerically.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let parse_parts = |s: &str| -> Vec<u64> {
        s.trim()
            .trim_start_matches(['v', 'V'])
            .split(['.', '-', '+'])
            .filter_map(|p| p.parse::<u64>().ok())
            .collect()
    };
    let pa = parse_parts(a);
    let pb = parse_parts(b);
    let len = pa.len().max(pb.len());
    for i in 0..len {
        let va = pa.get(i).copied().unwrap_or(0);
        let vb = pb.get(i).copied().unwrap_or(0);
        match va.cmp(&vb) {
            Ordering::Equal => continue,
            non_eq => return non_eq,
        }
    }
    Ordering::Equal
}

/// Parses either FOSSBooks-style `releases.json` manifests or GitHub Releases API responses.
pub fn parse_manifest(raw: &str) -> Result<ReleaseManifestInfo, String> {
    let clean = raw.trim_start_matches('\u{feff}');
    let v: serde_json::Value = serde_json::from_str(clean).map_err(|e| format!("JSON: {e}"))?;
    if v.get("version").is_some() {
        return serde_json::from_value::<ReleaseManifestInfo>(v)
            .map_err(|e| format!("Manifest shape: {e}"));
    }
    if let Some(tag) = v.get("tag_name").and_then(|x| x.as_str()) {
        let version = tag.trim_start_matches(['v', 'V']).to_string();
        let mut assets = Vec::new();
        if let Some(arr) = v.get("assets").and_then(|x| x.as_array()) {
            for a in arr {
                assets.push(ReleaseAssetInfo {
                    name: a.get("name").and_then(|x| x.as_str()).unwrap_or("").into(),
                    size: a.get("size").and_then(|x| x.as_u64()).unwrap_or(0),
                    url: a
                        .get("browser_download_url")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .into(),
                    sha256: a
                        .get("digest")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .trim_start_matches("sha256:")
                        .into(),
                    thumbprint: String::new(),
                });
            }
        }
        return Ok(ReleaseManifestInfo {
            version,
            tag: tag.to_string(),
            channel: if v
                .get("prerelease")
                .and_then(|x| x.as_bool())
                .unwrap_or(false)
            {
                "nightly".into()
            } else {
                "stable".into()
            },
            published_at: v
                .get("published_at")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .into(),
            notes: v.get("body").and_then(|x| x.as_str()).unwrap_or("").into(),
            assets,
        });
    }
    Err("Unrecognized release feed schema".into())
}

pub fn parse_sha256sums_for_asset(sums_text: &str, asset_name: &str) -> Option<String> {
    let target = asset_name.trim().to_ascii_lowercase();
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else { continue };
        let Some(file) = parts.next() else { continue };
        let clean_file = file.trim_start_matches('*').trim().to_ascii_lowercase();
        if (clean_file == target || clean_file.ends_with(&format!("/{target}")))
            && hash.len() == 64
            && hash.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn verify_staged_asset(
    path: &Path,
    expected_sha256: &str,
    pinned_thumbprint: Option<&str>,
) -> Result<(), String> {
    let actual = sha256_file(path)?;
    if !expected_sha256.trim().is_empty()
        && !actual.eq_ignore_ascii_case(expected_sha256.trim())
    {
        return Err(format!(
            "SHA-256 mismatch for {}: expected {}, got {}",
            path.display(),
            expected_sha256,
            actual
        ));
    }

    #[cfg(windows)]
    {
        if let Some(expected_tp) = pinned_thumbprint
            .map(|t| t.trim().to_ascii_uppercase())
            .filter(|t| !t.is_empty())
        {
            let p_esc = path.to_string_lossy().replace('\'', "''");
            let script = format!(
                "$s = Get-AuthenticodeSignature -FilePath '{p_esc}'; \"$($s.Status)|$($s.SignerCertificate.Thumbprint)\""
            );
            let out = run_hidden_powershell(&script)?;
            let (status, thumb) = out.split_once('|').unwrap_or((out.as_str(), ""));
            if status.trim() != "Valid" {
                return Err(format!("Authenticode verification failed: {status}"));
            }
            if !thumb.trim().eq_ignore_ascii_case(&expected_tp) {
                return Err(format!(
                    "Signer thumbprint mismatch: expected {expected_tp}, got {thumb}"
                ));
            }
        }
    }
    #[cfg(not(windows))]
    let _ = pinned_thumbprint;

    Ok(())
}

pub fn pick_preferred_asset(rel: &ReleaseManifestInfo) -> Option<&ReleaseAssetInfo> {
    rel.assets
        .iter()
        .find(|a| a.name.starts_with("Stalwart-Corset-") && a.name.ends_with(".zip"))
        .or_else(|| rel.assets.iter().find(|a| a.name.ends_with(".zip")))
        .or_else(|| rel.assets.first())
}

pub struct UpdaterManager {
    updater_dir: PathBuf,
    status: Arc<Mutex<UpdaterStatus>>,
    busy: Arc<AtomicBool>,
}

impl UpdaterManager {
    pub fn new(repo_dir: &Path) -> Self {
        let updater_dir = repo_dir.join("state").join("updater");
        let _ = fs::create_dir_all(&updater_dir);
        let settings = load_settings(&updater_dir);
        Self {
            updater_dir,
            status: Arc::new(Mutex::new(UpdaterStatus::from_settings(settings))),
            busy: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn status_snapshot(&self) -> UpdaterStatus {
        self.status.lock().expect("updater status mutex").clone()
    }

    pub fn update_settings(
        &self,
        feed_url: Option<String>,
        channel: Option<String>,
        auto_check: Option<bool>,
    ) -> Result<UpdaterStatus, String> {
        let mut st = self.status.lock().expect("updater status mutex");
        if let Some(url) = feed_url {
            let trimmed = url.trim();
            if !trimmed.is_empty() {
                st.settings.feed_url = trimmed.to_string();
            }
        }
        if let Some(ch) = channel {
            let trimmed = ch.trim();
            if !trimmed.is_empty() {
                st.settings.channel = trimmed.to_string();
            }
        }
        if let Some(auto) = auto_check {
            st.settings.auto_check = auto;
        }
        st.settings.current_version = STALWART_VERSION.to_string();
        save_settings(&self.updater_dir, &st.settings)?;
        Ok(st.clone())
    }

    pub async fn check_now(&self) -> Result<UpdaterStatus, String> {
        let mut cfg = {
            let mut st = self.status.lock().expect("updater status mutex");
            st.stage = "checking".to_string();
            st.last_error.clear();
            st.status_message = "Checking release feed...".to_string();
            st.settings.clone()
        };

        cfg.last_checked = Some(Utc::now());
        let _ = save_settings(&self.updater_dir, &cfg);

        let res = fetch_and_parse_feed(&self.updater_dir, &cfg).await;
        let mut st = self.status.lock().expect("updater status mutex");
        st.settings = cfg;
        match res {
            Ok((maybe_rel, msg)) => {
                st.stage = "idle".to_string();
                st.update_available = maybe_rel.is_some();
                st.latest_release = maybe_rel;
                st.status_message = msg;
                st.last_error.clear();
                Ok(st.clone())
            }
            Err(e) => {
                st.stage = "error".to_string();
                st.status_message = format!("Update check notice: {e}");
                st.last_error = e.clone();
                Ok(st.clone())
            }
        }
    }

    pub async fn download_and_launch_helper(
        &self,
        port: u16,
        ui_dir: &Path,
        workspace: &Path,
    ) -> Result<UpdaterStatus, String> {
        if self.busy.swap(true, AtomicOrdering::SeqCst) {
            return Err("An update is already in progress".to_string());
        }
        struct ResetBusy(Arc<AtomicBool>);
        impl Drop for ResetBusy {
            fn drop(&mut self) {
                self.0.store(false, AtomicOrdering::SeqCst);
            }
        }
        let _reset = ResetBusy(Arc::clone(&self.busy));

        let cached_rel = {
            let st = self.status.lock().expect("updater status mutex");
            st.latest_release.clone()
        };
        let rel = match cached_rel {
            Some(r) => r,
            None => {
                let checked = self.check_now().await?;
                checked
                    .latest_release
                    .ok_or_else(|| "No newer release is currently available".to_string())?
            }
        };

        let asset = pick_preferred_asset(&rel)
            .ok_or_else(|| "No downloadable release archive found in manifest".to_string())?
            .clone();

        let dl_dir = self.updater_dir.join("downloads");
        fs::create_dir_all(&dl_dir).map_err(|e| format!("create downloads dir: {e}"))?;
        let staged = dl_dir.join(&asset.name);

        {
            let mut st = self.status.lock().expect("updater status mutex");
            st.stage = "downloading".to_string();
            st.last_error.clear();
            st.status_message = format!("Downloading {}...", asset.name);
        }

        let is_http = asset.url.starts_with("http://") || asset.url.starts_with("https://");
        if is_http {
            let client = build_updater_http_client()?;
            let resp = client
                .get(&asset.url)
                .send()
                .await
                .map_err(|e| format!("Download failed: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("Download failed: HTTP {}", resp.status()));
            }
            let bytes = resp.bytes().await.map_err(|e| format!("Read archive failed: {e}"))?;
            fs::write(&staged, &bytes).map_err(|e| format!("Save archive failed: {e}"))?;
        } else {
            fs::copy(&asset.url, &staged)
                .map_err(|e| format!("Copy from {} failed: {e}", asset.url))?;
        }

        let mut expected_sha = asset.sha256.trim().to_string();
        if expected_sha.is_empty() {
            if let Some(sums_asset) = rel.assets.iter().find(|a| a.name == "SHA256SUMS.txt") {
                if let Ok(sums_raw) = fetch_text_any(&sums_asset.url).await {
                    if let Some(parsed) = parse_sha256sums_for_asset(&sums_raw, &asset.name) {
                        expected_sha = parsed;
                    }
                }
            }
        }
        if is_http && expected_sha.is_empty() {
            let _ = fs::remove_file(&staged);
            return Err("Release asset is missing SHA-256 verification digest".to_string());
        }

        let pinned_tp = {
            let mut st = self.status.lock().expect("updater status mutex");
            st.stage = "verifying".to_string();
            st.status_message = format!("Verifying SHA-256 for {}...", asset.name);
            st.settings.pinned_thumbprint.clone()
        };

        if let Err(e) = verify_staged_asset(&staged, &expected_sha, pinned_tp.as_deref()) {
            let _ = fs::remove_file(&staged);
            let mut st = self.status.lock().expect("updater status mutex");
            st.stage = "error".to_string();
            st.last_error = e.clone();
            st.status_message = e.clone();
            return Err(e);
        }

        let install_dir = infer_install_dir(workspace);
        stage_update_helper(
            &self.updater_dir,
            &staged,
            &rel.version,
            &install_dir,
            port,
            ui_dir,
            workspace,
        )?;

        let mut st = self.status.lock().expect("updater status mutex");
        st.stage = "restarting".to_string();
        st.staged_path = staged.to_string_lossy().into_owned();
        st.status_message = format!(
            "Verified {} (SHA-256 OK). Update helper launched; restarting server...",
            asset.name
        );
        Ok(st.clone())
    }
}

fn infer_install_dir(workspace: &Path) -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if dir.join("corset-ui").is_dir() || dir.join("stalwart-window.exe").is_file() {
                return dir.to_path_buf();
            }
        }
    }
    workspace.to_path_buf()
}

fn build_updater_http_client() -> Result<Client, String> {
    Client::builder()
        .user_agent("StalwartCorset-Updater/2.5")
        .timeout(Duration::from_secs(180))
        .build()
        .map_err(|e| format!("HTTP client: {e}"))
}

async fn fetch_text_any(target: &str) -> Result<String, String> {
    if target.starts_with("http://") || target.starts_with("https://") {
        let client = Client::builder()
            .user_agent("StalwartCorset-Updater/2.5")
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| format!("HTTP client: {e}"))?;
        let resp = client
            .get(target)
            .send()
            .await
            .map_err(|e| format!("Fetch failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status()));
        }
        resp.text().await.map_err(|e| format!("Read response: {e}"))
    } else {
        let p = Path::new(target);
        if !p.exists() {
            return Err(format!("Feed not reachable: {}", p.display()));
        }
        fs::read_to_string(p).map_err(|e| format!("Read feed {}: {e}", p.display()))
    }
}

/// Resolves a feed body; for GitHub's default latest URL, resolves the latest release tag via API
/// first so `/releases/latest/download/releases.json` CDN caching never serves a stale manifest.
async fn resolve_feed_body(feed: &str) -> Result<(String, String), String> {
    if feed != DEFAULT_UPDATE_FEED_URL {
        let body = fetch_text_any(feed).await?;
        return Ok((feed.to_string(), body));
    }

    if let Ok(api_body) = fetch_text_any(GITHUB_LATEST_API_URL).await {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&api_body) {
            if let Some(tag) = v
                .get("tag_name")
                .and_then(|x| x.as_str())
                .map(str::trim)
                .filter(|t| !t.is_empty())
            {
                let versioned_feed = format!(
                    "https://github.com/sworrl/stalwart-companion/releases/download/{tag}/releases.json"
                );
                if let Ok(ver_body) = fetch_text_any(&versioned_feed).await {
                    if parse_manifest(&ver_body).is_ok() {
                        return Ok((versioned_feed, ver_body));
                    }
                }
            }
        }
        return Ok((GITHUB_LATEST_API_URL.to_string(), api_body));
    }

    let body = fetch_text_any(feed).await?;
    Ok((feed.to_string(), body))
}

/// Fetches and parses a release manifest directly (bypassing stale `/releases/latest` CDN redirects).
pub async fn fetch_latest_manifest(feed_url: &str) -> Result<ReleaseManifestInfo, String> {
    let feed = if feed_url.trim().is_empty() {
        DEFAULT_UPDATE_FEED_URL
    } else {
        feed_url.trim()
    };
    let (resolved_feed, raw) = resolve_feed_body(feed).await?;

    let mut manifest = parse_manifest(&raw)?;
    let base_dir = resolved_feed
        .rsplit_once(['/', '\\'])
        .map(|(d, _)| d)
        .unwrap_or("");
    let sep = if resolved_feed.starts_with("http://") || resolved_feed.starts_with("https://") {
        "/"
    } else {
        "\\"
    };
    for a in &mut manifest.assets {
        if !a.url.contains("://") && !a.url.starts_with("\\\\") && !Path::new(&a.url).is_absolute()
        {
            if !base_dir.is_empty() {
                a.url = format!("{base_dir}{sep}{}", a.url);
            }
        }
    }
    Ok(manifest)
}

fn extract_ui_semver(html: &str) -> Option<String> {
    for line in html.lines() {
        if !line.contains("boot-sub") && !line.contains("Native Rust") && !line.contains("appUpdateChip") {
            continue;
        }
        let bytes = line.as_bytes();
        for i in 0..bytes.len() {
            if (bytes[i] == b'v' || bytes[i] == b'>') && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
                    end += 1;
                }
                let candidate = &line[start..end];
                let parts: Vec<&str> = candidate.split('.').collect();
                if parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())) {
                    return Some(candidate.to_string());
                }
            }
        }
    }
    None
}

/// Inspects an install root for an installed `stalwart-rust-server.exe` and its recorded version.
pub fn detect_installed_version(install_dir: &Path) -> Option<String> {
    let server_exe = install_dir.join("stalwart-rust-server.exe");
    if !server_exe.is_file() {
        return None;
    }
    let state_path = install_dir
        .join("state")
        .join("updater")
        .join("installed.json");
    if let Ok(raw) = fs::read_to_string(&state_path) {
        if let Ok(cfg) = serde_json::from_str::<UpdaterSettings>(&raw) {
            let v = cfg.current_version.trim();
            if !v.is_empty() && v != "installed" {
                return Some(v.to_string());
            }
        }
    }
    let ui_index = install_dir.join("corset-ui").join("index.html");
    if let Ok(html) = fs::read_to_string(&ui_index) {
        if let Some(ver) = extract_ui_semver(&html) {
            return Some(ver);
        }
    }
    Some("installed".to_string())
}

/// Launches the standalone `Stalwart-Corset-Updater.exe` GUI (installed next to the app or in repo `dist/`).
pub fn launch_standalone_updater(repo_dir: &Path) -> Result<String, String> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("Stalwart-Corset-Updater.exe"));
            candidates.push(dir.join("stalwart-updater.exe"));
        }
    }
    candidates.push(repo_dir.join("Stalwart-Corset-Updater.exe"));
    candidates.push(repo_dir.join("dist").join("Stalwart-Corset-Updater.exe"));
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        candidates.push(
            PathBuf::from(&local)
                .join("Programs")
                .join("FalconTechnix")
                .join("Stalwart")
                .join("Stalwart-Corset-Updater.exe"),
        );
        candidates.push(
            PathBuf::from(&local)
                .join("stalwart-rust-target")
                .join("release")
                .join("stalwart-updater.exe"),
        );
    }
    let bin = candidates
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| "Stalwart-Corset-Updater.exe not found in install directory".to_string())?;
    let mut cmd = Command::new(&bin);
    configure_hidden_std(&mut cmd);
    cmd.spawn()
        .map_err(|e| format!("Failed to launch {}: {e}", bin.display()))?;
    Ok(format!("Launched standalone updater ({})", bin.display()))
}

async fn fetch_and_parse_feed(
    updater_dir: &Path,
    cfg: &UpdaterSettings,
) -> Result<(Option<ReleaseManifestInfo>, String), String> {
    let feed = cfg.feed_url.trim();
    if feed.is_empty() {
        return Err("Feed URL/path is empty".into());
    }
    let (resolved_feed, raw) = resolve_feed_body(feed).await?;

    let _ = fs::create_dir_all(updater_dir);
    let _ = fs::write(updater_dir.join("releases.json"), &raw);

    let mut manifest = parse_manifest(&raw)?;
    let base_dir = resolved_feed
        .rsplit_once(['/', '\\'])
        .map(|(d, _)| d)
        .unwrap_or("");
    let sep = if resolved_feed.starts_with("http://") || resolved_feed.starts_with("https://") {
        "/"
    } else {
        "\\"
    };
    for a in &mut manifest.assets {
        if !a.url.contains("://") && !a.url.starts_with("\\\\") && !Path::new(&a.url).is_absolute()
        {
            if !base_dir.is_empty() {
                a.url = format!("{base_dir}{sep}{}", a.url);
            }
        }
    }

    if compare_versions(&manifest.version, &cfg.current_version) == Ordering::Greater {
        Ok((
            Some(manifest.clone()),
            format!(
                "Update available: v{} (current: v{})",
                manifest.version, cfg.current_version
            ),
        ))
    } else {
        Ok((
            None,
            format!(
                "Up to date (v{} on {} channel)",
                cfg.current_version, cfg.channel
            ),
        ))
    }
}

fn load_settings(updater_dir: &Path) -> UpdaterSettings {
    let mut cfg = UpdaterSettings::default();
    let p = updater_dir.join("installed.json");
    if let Ok(raw) = fs::read_to_string(p) {
        if let Ok(mut loaded) = serde_json::from_str::<UpdaterSettings>(&raw) {
            loaded.current_version = STALWART_VERSION.to_string();
            if loaded.feed_url.trim().is_empty() {
                loaded.feed_url = DEFAULT_UPDATE_FEED_URL.to_string();
            }
            cfg = loaded;
        }
    }
    cfg
}

fn save_settings(updater_dir: &Path, cfg: &UpdaterSettings) -> Result<(), String> {
    fs::create_dir_all(updater_dir).map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    fs::write(updater_dir.join("installed.json"), json).map_err(|e| e.to_string())
}

/// ArtCraft/FOSSBooks self-update helper: stages a copy of the current binary into
/// `update-helper/` so locked `.exe` handles on Windows never block replacing the live binary.
fn stage_update_helper(
    updater_dir: &Path,
    staged_archive: &Path,
    target_version: &str,
    install_dir: &Path,
    port: u16,
    ui_dir: &Path,
    workspace: &Path,
) -> Result<(), String> {
    let helper_dir = updater_dir.join("update-helper");
    fs::create_dir_all(&helper_dir).map_err(|e| e.to_string())?;
    let cur_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let standalone_updater = cur_exe
        .parent()
        .map(|d| d.join("Stalwart-Corset-Updater.exe"))
        .filter(|p| p.is_file());
    let helper_src = standalone_updater.as_deref().unwrap_or(&cur_exe);
    let helper_exe = helper_dir.join("stalwart-updater.exe");
    fs::copy(helper_src, &helper_exe).map_err(|e| format!("copy helper exe: {e}"))?;
    fs::write(
        updater_dir.join("self-update.txt"),
        format!("{target_version}\n"),
    )
    .map_err(|e| e.to_string())?;

    let pid = std::process::id().to_string();
    let port_str = port.to_string();
    let mut cmd = Command::new(&helper_exe);
    cmd.args([
        "--apply-update",
        "--parent-pid",
        &pid,
        "--archive",
        &staged_archive.to_string_lossy(),
        "--install-dir",
        &install_dir.to_string_lossy(),
        "--port",
        &port_str,
        "--ui-dir",
        &ui_dir.to_string_lossy(),
        "--workspace",
        &workspace.to_string_lossy(),
        "--relaunch",
        &cur_exe.to_string_lossy(),
    ]);
    configure_hidden_std(&mut cmd);
    cmd.spawn()
        .map_err(|e| format!("Spawn updater helper: {e}"))?;
    Ok(())
}

/// Called synchronously at startup in `main()` when invoked with `--apply-update`.
pub fn maybe_run_apply_update(args: &[String]) -> Option<i32> {
    if !args.iter().any(|a| a == "--apply-update") {
        return None;
    }

    let mut parent_pid: u32 = 0;
    let mut archive: Option<PathBuf> = None;
    let mut install_dir: Option<PathBuf> = None;
    let mut ui_dir: Option<PathBuf> = None;
    let mut workspace: Option<PathBuf> = None;
    let mut relaunch: Option<PathBuf> = None;
    let mut port: u16 = 4173;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--parent-pid" if i + 1 < args.len() => {
                parent_pid = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--archive" if i + 1 < args.len() => {
                archive = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--install-dir" if i + 1 < args.len() => {
                install_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--ui-dir" if i + 1 < args.len() => {
                ui_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--workspace" if i + 1 < args.len() => {
                workspace = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--relaunch" if i + 1 < args.len() => {
                relaunch = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--port" if i + 1 < args.len() => {
                port = args[i + 1].parse().unwrap_or(4173);
                i += 2;
            }
            _ => i += 1,
        }
    }

    if parent_pid > 0 {
        for _ in 0..80 {
            if !is_pid_running(parent_pid) {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    let Some(archive_path) = archive else {
        return Some(1);
    };
    let target_root = install_dir
        .or_else(|| relaunch.as_ref().and_then(|p| p.parent().map(|d| d.to_path_buf())))
        .unwrap_or_else(|| PathBuf::from("."));
    let updater_dir = target_root.join("state").join("updater");
    let _ = fs::create_dir_all(&updater_dir);

    let stamp = Local::now().format("%Y%m%d-%H%M%S").to_string();
    let backup_dir = target_root.join("backups").join(format!("pre-update-{stamp}"));
    let _ = fs::create_dir_all(&backup_dir);

    let target_exe = relaunch.unwrap_or_else(|| target_root.join("stalwart-rust-server.exe"));
    let target_ui = ui_dir.unwrap_or_else(|| target_root.join("corset-ui"));
    let target_ws = workspace.unwrap_or_else(|| target_root.clone());

    if target_exe.is_file() {
        let _ = fs::copy(&target_exe, backup_dir.join("stalwart-rust-server.exe"));
    }
    if target_ui.is_dir() {
        let _ = copy_dir_recursive(&target_ui, &backup_dir.join("corset-ui"));
    }

    let stage_dir = updater_dir.join("staging");
    let _ = fs::remove_dir_all(&stage_dir);
    let _ = fs::create_dir_all(&stage_dir);

    if extract_zip_archive(&archive_path, &stage_dir).is_err()
        || !stage_dir.join("stalwart-rust-server.exe").is_file()
        || !stage_dir.join("corset-ui").join("index.html").is_file()
    {
        let _ = fs::write(updater_dir.join("self-update-done.txt"), "extract_failed\n");
        let _ = relaunch_server(&target_exe, port, &target_ui, &target_ws);
        return Some(1);
    }

    let new_exe = stage_dir.join("stalwart-rust-server.exe");
    let mut swapped_ok = false;
    if new_exe.is_file() {
        for _ in 0..10 {
            if fs::copy(&new_exe, &target_exe).is_ok() {
                swapped_ok = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    if !swapped_ok {
        let bak_exe = backup_dir.join("stalwart-rust-server.exe");
        if bak_exe.is_file() {
            let _ = fs::copy(&bak_exe, &target_exe);
        }
        let _ = fs::write(updater_dir.join("self-update-done.txt"), "swap_failed\n");
        let _ = relaunch_server(&target_exe, port, &target_ui, &target_ws);
        return Some(1);
    }

    // Never overwrite state/ and never kill an open stalwart-window.exe
    for sub in ["corset-ui", "skills", "config"] {
        let src_sub = stage_dir.join(sub);
        if src_sub.is_dir() {
            let dst_sub = if sub == "corset-ui" {
                target_ui.clone()
            } else {
                target_root.join(sub)
            };
            let _ = copy_dir_recursive(&src_sub, &dst_sub);
        }
    }
    for extra in [
        "Stalwart-Corset-Updater.exe",
        "stalwart-window.exe",
        "WebView2Loader.dll",
        "Microsoft.Web.WebView2.Core.dll",
        "Microsoft.Web.WebView2.WinForms.dll",
        "corset-v2.ico",
        "stalwart-v2.ico",
        "stalwart-corset.ico",
        "corset.ico",
        "stalwart.ico",
    ] {
        let src_extra = stage_dir.join(extra);
        if src_extra.is_file() {
            let _ = fs::copy(&src_extra, target_root.join(extra));
        }
    }

    let child_pid = relaunch_server(&target_exe, port, &target_ui, &target_ws);
    let healthy = wait_for_health(port, 30);
    if healthy {
        let _ = trigger_ui_reload(port);
        let _ = fs::write(updater_dir.join("self-update-done.txt"), "ok\n");
        Some(0)
    } else {
        if let Some(pid) = child_pid {
            let _ = run_hidden_powershell(&format!(
                "Stop-Process -Id {pid} -Force -ErrorAction SilentlyContinue"
            ));
            std::thread::sleep(Duration::from_millis(400));
        }
        let bak_exe = backup_dir.join("stalwart-rust-server.exe");
        if bak_exe.is_file() {
            let _ = fs::copy(&bak_exe, &target_exe);
        }
        let bak_ui = backup_dir.join("corset-ui");
        if bak_ui.is_dir() {
            let _ = copy_dir_recursive(&bak_ui, &target_ui);
        }
        let _ = relaunch_server(&target_exe, port, &target_ui, &target_ws);
        let _ = fs::write(updater_dir.join("self-update-done.txt"), "rolled_back\n");
        Some(1)
    }
}

pub fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    let entries = fs::read_dir(src).map_err(|e| e.to_string())?;
    for entry in entries.flatten() {
        let p = entry.path();
        let out = dst.join(entry.file_name());
        if p.is_dir() {
            copy_dir_recursive(&p, &out)?;
        } else {
            fs::copy(&p, &out).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn relaunch_server(exe: &Path, port: u16, ui_dir: &Path, workspace: &Path) -> Option<u32> {
    let mut cmd = Command::new(exe);
    cmd.args([
        "--corset",
        "--headless",
        "--port",
        &port.to_string(),
        "--ui-dir",
        &ui_dir.to_string_lossy(),
        "--workspace",
        &workspace.to_string_lossy(),
    ]);
    configure_hidden_std(&mut cmd);
    cmd.spawn().ok().map(|c| c.id())
}

fn wait_for_health(port: u16, attempts: usize) -> bool {
    let script = format!(
        "$r = Invoke-WebRequest -Uri 'http://127.0.0.1:{port}/api/status' -UseBasicParsing -TimeoutSec 2; if ($r.StatusCode -eq 200) {{ 'OK' }}"
    );
    for _ in 0..attempts {
        if let Ok(out) = run_hidden_powershell(&script) {
            if out.contains("OK") {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    false
}

fn trigger_ui_reload(port: u16) -> Result<(), String> {
    let script = format!(
        "Invoke-WebRequest -Uri 'http://127.0.0.1:{port}/api/corset/ui/reload' -Method Post -UseBasicParsing -TimeoutSec 3 | Out-Null"
    );
    run_hidden_powershell(&script).map(|_| ())
}

fn is_pid_running(pid: u32) -> bool {
    #[cfg(windows)]
    {
        run_hidden_powershell(&format!(
            "if (Get-Process -Id {pid} -ErrorAction SilentlyContinue) {{ 'UP' }}"
        ))
        .map(|s| s.contains("UP"))
        .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        false
    }
}

/// Extracts a ZIP archive into `dest` reliably on Windows regardless of `PSModulePath`
/// (prefers native `tar.exe`, falls back to .NET `ZipFile::ExtractToDirectory`, and verifies
/// at least one extracted entry exists).
pub fn extract_zip_archive(archive: &Path, dest: &Path) -> Result<(), String> {
    if !archive.is_file() {
        return Err(format!("Archive does not exist: {}", archive.display()));
    }
    let _ = fs::remove_dir_all(dest);
    fs::create_dir_all(dest).map_err(|e| format!("Create {}: {e}", dest.display()))?;

    #[cfg(windows)]
    {
        let sys_tar = std::env::var_os("SystemRoot")
            .map(|r| PathBuf::from(r).join("System32").join("tar.exe"))
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from("tar.exe"));
        let mut cmd = Command::new(&sys_tar);
        cmd.arg("-xf").arg(archive).arg("-C").arg(dest);
        configure_hidden_std(&mut cmd);
        if let Ok(out) = cmd.output() {
            if out.status.success()
                && fs::read_dir(dest)
                    .map(|mut it| it.next().is_some())
                    .unwrap_or(false)
            {
                return Ok(());
            }
        }

        let arch_esc = archive.to_string_lossy().replace('\'', "''");
        let dest_esc = dest.to_string_lossy().replace('\'', "''");
        run_hidden_powershell(&format!(
            "Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::ExtractToDirectory('{arch_esc}', '{dest_esc}')"
        ))?;
    }

    #[cfg(not(windows))]
    {
        let mut cmd = Command::new("unzip");
        cmd.arg("-o").arg(archive).arg("-d").arg(dest);
        let out = cmd.output().map_err(|e| format!("unzip: {e}"))?;
        if !out.status.success() {
            return Err(format!("unzip failed: {}", String::from_utf8_lossy(&out.stderr)));
        }
    }

    if fs::read_dir(dest)
        .map(|mut it| it.next().is_none())
        .unwrap_or(true)
    {
        return Err(format!(
            "Archive {} extracted zero files into {}",
            archive.display(),
            dest.display()
        ));
    }
    Ok(())
}

fn run_hidden_powershell(script: &str) -> Result<String, String> {
    let mut cmd = Command::new("powershell");
    let wrapped = format!("$ErrorActionPreference = 'Stop'; {script}");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", &wrapped]);
    // Strip PowerShell 7 PSModulePath so Windows PowerShell 5.1 modules load cleanly.
    cmd.env_remove("PSModulePath");
    configure_hidden_std(&mut cmd);
    let out = cmd.output().map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        return Err(if stderr.is_empty() {
            format!("Exit {}", out.status)
        } else {
            stderr
        });
    }
    Ok(stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_comparison_orders_segments() {
        assert_eq!(compare_versions("2.5.2", "2.5.1"), Ordering::Greater);
        assert_eq!(compare_versions("v2.5.2", "2.5.2"), Ordering::Equal);
        assert_eq!(compare_versions("2.5.1", "2.6.0"), Ordering::Less);
    }

    #[test]
    fn parse_manifest_both_schemas() {
        let foss_json = r#"{
            "version": "2.6.0",
            "tag": "v2.6.0",
            "channel": "stable",
            "published_at": "2026-12-10T00:00:00Z",
            "notes": "Updater release",
            "assets": [{
                "name": "Stalwart-Corset-v2.6.0-win64.zip",
                "size": 14000000,
                "url": "Stalwart-Corset-v2.6.0-win64.zip",
                "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }]
        }"#;
        let m1 = parse_manifest(foss_json).unwrap();
        assert_eq!(m1.version, "2.6.0");
        assert_eq!(m1.assets.len(), 1);

        let gh_json = r#"{
            "tag_name": "v2.5.2",
            "prerelease": false,
            "published_at": "2026-12-09T20:00:00Z",
            "body": "Release notes",
            "assets": [{
                "name": "Stalwart-Corset-v2.5.2-win64.zip",
                "size": 14286892,
                "browser_download_url": "https://example.test/Stalwart-Corset-v2.5.2-win64.zip",
                "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            }]
        }"#;
        let m2 = parse_manifest(gh_json).unwrap();
        assert_eq!(m2.version, "2.5.2");
        assert_eq!(m2.channel, "stable");
        assert_eq!(
            m2.assets[0].sha256,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        );
    }

    #[test]
    fn parse_sha256sums_and_verify_tamper_rejection() {
        let dir = std::env::temp_dir().join(format!("st_upd_sha_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pkg = dir.join("Stalwart-Corset-v2.6.0-win64.zip");
        fs::write(&pkg, b"clean-release-zip-bytes").unwrap();
        let digest = sha256_file(&pkg).unwrap();

        let sums_txt = format!("{digest}  Stalwart-Corset-v2.6.0-win64.zip\n");
        let parsed = parse_sha256sums_for_asset(&sums_txt, "Stalwart-Corset-v2.6.0-win64.zip");
        assert_eq!(parsed.as_deref(), Some(digest.as_str()));

        assert!(verify_staged_asset(&pkg, &digest, None).is_ok());
        let bad = "0000000000000000000000000000000000000000000000000000000000000000";
        assert!(verify_staged_asset(&pkg, bad, None).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn check_feed_local_file_detects_newer_version() {
        let dir = std::env::temp_dir().join(format!("st_upd_feed_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let zip_path = dir.join("Stalwart-Corset-v9.9.9-win64.zip");
        fs::write(&zip_path, b"synthetic-update-archive").unwrap();
        let digest = sha256_file(&zip_path).unwrap();

        let manifest = serde_json::json!({
            "version": "9.9.9",
            "tag": "v9.9.9",
            "channel": "stable",
            "published_at": "2026-12-10T00:00:00Z",
            "notes": "Synthetic newer version",
            "assets": [{
                "name": "Stalwart-Corset-v9.9.9-win64.zip",
                "size": 24,
                "url": zip_path.to_string_lossy(),
                "sha256": digest
            }]
        });
        let feed_path = dir.join("releases.json");
        fs::write(&feed_path, serde_json::to_string(&manifest).unwrap()).unwrap();

        let mgr = UpdaterManager::new(&dir);
        mgr.update_settings(Some(feed_path.to_string_lossy().into_owned()), None, Some(true))
            .unwrap();
        let st = mgr.check_now().await.unwrap();
        assert!(st.update_available);
        assert_eq!(st.latest_release.unwrap().version, "9.9.9");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detect_installed_version_falls_back_to_ui_index_html() {
        let dir = std::env::temp_dir().join(format!("st_upd_ver_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("corset-ui")).unwrap();
        assert_eq!(detect_installed_version(&dir), None);

        fs::write(dir.join("stalwart-rust-server.exe"), b"stub").unwrap();
        fs::write(
            dir.join("corset-ui").join("index.html"),
            "<div class=\"boot-sub\">v2.5.0 · Native Rust &amp; Local</div>\n",
        )
        .unwrap();
        assert_eq!(detect_installed_version(&dir).as_deref(), Some("2.5.0"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_zip_archive_extracts_and_rejects_corrupt_archives() {
        let dir = std::env::temp_dir().join(format!("st_zip_ext_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let src = dir.join("src");
        let dst = dir.join("dst");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("hello.txt"), b"corset-zip-ok").unwrap();

        let valid_zip = dir.join("valid.zip");
        let src_esc = src.to_string_lossy().replace('\'', "''");
        let zip_esc = valid_zip.to_string_lossy().replace('\'', "''");
        run_hidden_powershell(&format!(
            "Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::CreateFromDirectory('{src_esc}', '{zip_esc}')"
        ))
        .unwrap();

        extract_zip_archive(&valid_zip, &dst).unwrap();
        assert_eq!(fs::read(dst.join("hello.txt")).unwrap(), b"corset-zip-ok");

        let bad_zip = dir.join("corrupt.zip");
        fs::write(&bad_zip, b"not-a-zip").unwrap();
        assert!(extract_zip_archive(&bad_zip, &dir.join("dst_bad")).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
