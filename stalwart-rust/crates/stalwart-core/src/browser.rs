use crate::error::CoreError;
use crate::process::configure_hidden_std;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use chrono::Local;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use tokio_tungstenite::tungstenite::Message;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BrowserElement {
    pub id: usize,
    pub tag: String,
    pub label: String,
    #[serde(default)]
    pub href: String,
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgentCursor {
    pub active: bool,
    pub x: f64,
    pub y: f64,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserState {
    pub ready: bool,
    pub url: String,
    pub title: String,
    pub viewport_w: u32,
    pub viewport_h: u32,
    pub screenshot_seq: u64,
    pub updated_at: String,
    pub text_excerpt: String,
    pub elements: Vec<BrowserElement>,
    pub agent_cursor: AgentCursor,
    #[serde(default)]
    pub ephemeral_tor: bool,
    #[serde(default)]
    pub tor_proxy: String,
    #[serde(default)]
    pub error: String,
}

impl Default for BrowserState {
    fn default() -> Self {
        Self {
            ready: false,
            url: String::new(),
            title: String::new(),
            viewport_w: 1440,
            viewport_h: 900,
            screenshot_seq: 0,
            updated_at: String::new(),
            text_excerpt: String::new(),
            elements: Vec::new(),
            agent_cursor: AgentCursor::default(),
            ephemeral_tor: false,
            tor_proxy: String::new(),
            error: String::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct BrowserActionReq {
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub x: Option<f64>,
    #[serde(default)]
    pub y: Option<f64>,
    #[serde(default)]
    pub el_id: Option<usize>,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub submit: bool,
    #[serde(default)]
    pub delta_y: Option<f64>,
    #[serde(default)]
    pub script: String,
    #[serde(default)]
    pub selector: String,
    #[serde(default)]
    pub clandestine: bool,
}

struct CdpSession {
    child: Child,
    ws_url: String,
    port: u16,
    ephemeral_dir: Option<PathBuf>,
}

impl Drop for CdpSession {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(dir) = &self.ephemeral_dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

pub struct BrowserController {
    lane_id: String,
    profile_dir: PathBuf,
    ephemeral: bool,
    proxy_url: String,
    strict_dns_leak: bool,
    clandestine: bool,
    state: Mutex<BrowserState>,
    screenshot_png: Mutex<Vec<u8>>,
    cdp_lock: AsyncMutex<Option<CdpSession>>,
    cmd_id: AtomicU64,
    http: reqwest::Client,
}

impl BrowserController {
    pub fn new(_repo_dir: &Path) -> Arc<Self> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Arc::new(Self {
            lane_id: "primary".into(),
            profile_dir: std::env::temp_dir().join("corset-cdp-ephem-primary"),
            ephemeral: true,
            proxy_url: String::new(),
            strict_dns_leak: true,
            clandestine: true,
            state: Mutex::new(BrowserState {
                ephemeral_tor: true,
                ..BrowserState::default()
            }),
            screenshot_png: Mutex::new(Vec::new()),
            cdp_lock: AsyncMutex::new(None),
            cmd_id: AtomicU64::new(1),
            http,
        })
    }

    pub fn new_lane(
        repo_dir: &Path,
        lane_id: &str,
        ephemeral: bool,
        proxy_url: &str,
        strict_dns_leak: bool,
        clandestine: bool,
    ) -> Arc<Self> {
        let safe_id: String = lane_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        let profile_dir = if ephemeral {
            std::env::temp_dir().join(format!("corset-cdp-ephem-{safe_id}"))
        } else {
            repo_dir.join("state").join(format!("chromium-cdp-{safe_id}"))
        };
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let mut init_state = BrowserState::default();
        init_state.ephemeral_tor = ephemeral && !proxy_url.is_empty();
        init_state.tor_proxy = proxy_url.to_string();

        Arc::new(Self {
            lane_id: lane_id.to_string(),
            profile_dir,
            ephemeral,
            proxy_url: proxy_url.to_string(),
            strict_dns_leak,
            clandestine,
            state: Mutex::new(init_state),
            screenshot_png: Mutex::new(Vec::new()),
            cdp_lock: AsyncMutex::new(None),
            cmd_id: AtomicU64::new(1),
            http,
        })
    }

    pub fn current_state(&self) -> BrowserState {
        self.state.lock().expect("browser state lock").clone()
    }

    pub fn current_screenshot_png(&self) -> Vec<u8> {
        self.screenshot_png
            .lock()
            .expect("browser png lock")
            .clone()
    }

    pub fn current_screenshot_base64(&self) -> Option<String> {
        let bytes = self.current_screenshot_png();
        if bytes.is_empty() {
            None
        } else {
            Some(BASE64_STD.encode(bytes))
        }
    }

    pub async fn shutdown(&self) {
        let mut guard = self.cdp_lock.lock().await;
        *guard = None;
        let mut st = self.state.lock().expect("browser state lock");
        st.ready = false;
    }

    pub async fn wipe_ephemeral(&self) {
        self.shutdown().await;
        {
            let mut png = self.screenshot_png.lock().expect("browser png lock");
            for b in png.iter_mut() {
                *b = 0;
            }
            png.clear();
        }
        {
            let mut st = self.state.lock().expect("browser state lock");
            let tor_p = st.tor_proxy.clone();
            let ephem = st.ephemeral_tor;
            *st = BrowserState::default();
            st.ephemeral_tor = ephem;
            st.tor_proxy = tor_p;
        }
        if self.ephemeral {
            let _ = std::fs::remove_dir_all(&self.profile_dir);
        }
    }

    fn find_chromium_exe() -> Option<PathBuf> {
        let mut candidates = Vec::new();
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            candidates.push(
                PathBuf::from(&local)
                    .join("Google")
                    .join("Chrome")
                    .join("Application")
                    .join("chrome.exe"),
            );
            candidates.push(
                PathBuf::from(&local)
                    .join("Microsoft")
                    .join("Edge")
                    .join("Application")
                    .join("msedge.exe"),
            );
        }
        candidates.extend([
            PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            PathBuf::from(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
            PathBuf::from(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
            PathBuf::from(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
        ]);
        candidates.into_iter().find(|p| p.is_file())
    }

    fn alloc_free_port() -> Result<u16, CoreError> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        Ok(listener.local_addr()?.port())
    }

    async fn ensure_ws_url(&self) -> Result<String, CoreError> {
        let mut guard = self.cdp_lock.lock().await;
        if let Some(sess) = guard.as_mut() {
            if let Ok(None) = sess.child.try_wait() {
                if let Ok(r) = self
                    .http
                    .get(format!("http://127.0.0.1:{}/json/version", sess.port))
                    .send()
                    .await
                {
                    if r.status().is_success() {
                        return Ok(sess.ws_url.clone());
                    }
                }
            }
            *guard = None;
        }

        let bin = Self::find_chromium_exe().ok_or_else(|| {
            CoreError::NotFound("Chrome or Edge executable not found on this Windows host".into())
        })?;
        let port = Self::alloc_free_port()?;
        let effective_profile = if self.ephemeral {
            std::env::temp_dir().join(format!("corset-ephem-{}-{port}", self.lane_id))
        } else {
            self.profile_dir.clone()
        };
        std::fs::create_dir_all(&effective_profile)?;

        let mut args: Vec<String> = vec![
            "--headless=new".into(),
            format!("--remote-debugging-port={port}"),
            "--window-size=1440,900".into(),
            format!("--user-data-dir={}", effective_profile.to_string_lossy()),
            "--no-first-run".into(),
            "--no-default-browser-check".into(),
            "--disable-background-networking".into(),
            "--disable-sync".into(),
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
            "--hide-scrollbars".into(),
        ];
        if self.ephemeral || self.clandestine {
            args.push("--incognito".into());
        }
        if !self.proxy_url.is_empty() {
            args.push(format!("--proxy-server={}", self.proxy_url));
        }
        if self.strict_dns_leak || self.clandestine {
            args.push("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".into());
        }
        args.push("about:blank".into());

        let mut cmd = Command::new(&bin);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        configure_hidden_std(&mut cmd);

        let child = cmd.spawn()?;

        let list_url = format!("http://127.0.0.1:{port}/json");
        let mut ws_url = String::new();
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if let Ok(resp) = self.http.get(&list_url).send().await {
                if let Ok(tabs) = resp.json::<Vec<Value>>().await {
                    if let Some(page) = tabs.iter().find(|t| {
                        t.get("type").and_then(|v| v.as_str()) == Some("page")
                            && t.get("webSocketDebuggerUrl")
                                .and_then(|v| v.as_str())
                                .is_some()
                    }) {
                        ws_url = page["webSocketDebuggerUrl"]
                            .as_str()
                            .unwrap_or("")
                            .to_string();
                        break;
                    }
                }
            }
        }

        if ws_url.is_empty() {
            return Err(CoreError::Upstream(
                "Timed out waiting for headless Chromium CDP debugging endpoint".into(),
            ));
        }

        *guard = Some(CdpSession {
            child,
            ws_url: ws_url.clone(),
            port,
            ephemeral_dir: if self.ephemeral { Some(effective_profile) } else { None },
        });
        Ok(ws_url)
    }

    async fn cdp_batch(&self, calls: Vec<(&str, Value)>) -> Result<Vec<Value>, CoreError> {
        let ws_url = self.ensure_ws_url().await?;
        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .map_err(|e| CoreError::Upstream(format!("CDP WebSocket connect error: {e}")))?;

        let mut results = Vec::with_capacity(calls.len());
        for (method, params) in calls {
            let id = self.cmd_id.fetch_add(1, Ordering::Relaxed);
            let msg = json!({
                "id": id,
                "method": method,
                "params": params,
            });
            ws.send(Message::Text(msg.to_string()))
                .await
                .map_err(|e| CoreError::Upstream(format!("CDP send error: {e}")))?;

            let mut reply = Value::Null;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(14);
            while tokio::time::Instant::now() < deadline {
                let next_msg = tokio::time::timeout(Duration::from_secs(12), ws.next()).await;
                match next_msg {
                    Ok(Some(Ok(Message::Text(txt)))) => {
                        if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                            if val.get("id").and_then(|v| v.as_u64()) == Some(id) {
                                if let Some(err) = val.get("error") {
                                    return Err(CoreError::Upstream(format!("CDP {method}: {err}")));
                                }
                                reply = val.get("result").cloned().unwrap_or(Value::Null);
                                break;
                            }
                        }
                    }
                    Ok(Some(Ok(Message::Close(_)))) | Ok(None) => break,
                    Ok(Some(Ok(_))) => continue,
                    Ok(Some(Err(e))) => {
                        return Err(CoreError::Upstream(format!("CDP recv error: {e}")));
                    }
                    Err(_) => {
                        return Err(CoreError::Upstream(format!("CDP {method} timeout")));
                    }
                }
            }
            results.push(reply);
        }
        let _ = ws.close(None).await;
        Ok(results)
    }

    async fn capture_snapshot(&self, cursor: Option<AgentCursor>) -> Result<BrowserState, CoreError> {
        let dom_js = r#"(() => {
  const vw = window.innerWidth || 1440;
  const vh = window.innerHeight || 900;
  const nodes = Array.from(document.querySelectorAll('a,button,input,textarea,select,[role="button"],[onclick]'));
  const els = [];
  const seenHref = new Set();
  let idx = 1;
  for (const el of nodes) {
    const r = el.getBoundingClientRect();
    if (r.width < 6 || r.height < 6) continue;
    if (r.bottom < 0 || r.top > vh || r.right < 0 || r.left > vw) continue;
    const style = getComputedStyle(el);
    if (style.visibility === 'hidden' || style.display === 'none') continue;
    const txt = (el.innerText || el.value || el.getAttribute('aria-label') || el.getAttribute('placeholder') || el.getAttribute('title') || '').replace(/\s+/g, ' ').trim();
    const href = el.href || '';
    if (href) seenHref.add(href);
    els.push({
      id: idx++,
      tag: el.tagName.toLowerCase(),
      label: txt.slice(0, 84),
      href,
      x: Math.round(r.left + r.width / 2),
      y: Math.round(r.top + r.height / 2),
      w: Math.round(r.width),
      h: Math.round(r.height)
    });
    if (els.length >= 65) break;
  }
  if (els.length < 65) {
    for (const a of Array.from(document.querySelectorAll('a[href^="http"]'))) {
      if (els.length >= 65) break;
      const href = a.href || '';
      if (!href || seenHref.has(href)) continue;
      const txt = (a.innerText || a.getAttribute('title') || '').replace(/\s+/g, ' ').trim();
      if (!txt) continue;
      seenHref.add(href);
      els.push({
        id: idx++,
        tag: 'a',
        label: txt.slice(0, 84),
        href,
        x: 0,
        y: 0,
        w: 0,
        h: 0
      });
    }
  }
  const text = (document.body ? document.body.innerText : '').replace(/\s+\n/g, '\n').trim().slice(0, 6500);
  return JSON.stringify({
    url: location.href,
    title: document.title || location.href,
    text_excerpt: text,
    elements: els
  });
})()"#;

        let res = self
            .cdp_batch(vec![
                (
                    "Emulation.setDeviceMetricsOverride",
                    json!({ "width": 1440, "height": 900, "deviceScaleFactor": 1, "mobile": false }),
                ),
                (
                    "Runtime.evaluate",
                    json!({ "expression": dom_js, "returnByValue": true }),
                ),
                (
                    "Page.captureScreenshot",
                    json!({ "format": "png", "fromSurface": true }),
                ),
            ])
            .await?;

        let dom_raw = res[1]
            .pointer("/result/value")
            .and_then(|v| v.as_str())
            .unwrap_or("{}");
        let dom_json: Value = serde_json::from_str(dom_raw).unwrap_or(Value::Null);

        let b64_png = res[2].get("data").and_then(|v| v.as_str()).unwrap_or("");
        if !b64_png.is_empty() {
            if let Ok(decoded) = BASE64_STD.decode(b64_png) {
                *self.screenshot_png.lock().expect("browser png lock") = decoded;
            }
        }

        let elements: Vec<BrowserElement> = dom_json
            .get("elements")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        let mut st = self.state.lock().expect("browser state lock");
        st.ready = true;
        st.url = dom_json
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or(&st.url)
            .to_string();
        st.title = dom_json
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or(&st.title)
            .to_string();
        st.viewport_w = 1440;
        st.viewport_h = 900;
        st.screenshot_seq = st.screenshot_seq.saturating_add(1);
        st.updated_at = Local::now().format("%H:%M:%S").to_string();
        st.text_excerpt = dom_json
            .get("text_excerpt")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        st.elements = elements;
        if let Some(c) = cursor {
            st.agent_cursor = c;
        }
        st.error.clear();
        Ok(st.clone())
    }

    pub async fn execute_action(
        &self,
        req: BrowserActionReq,
    ) -> Result<(BrowserState, Option<String>), CoreError> {
        if (req.clandestine || self.clandestine) && self.proxy_url.is_empty() {
            return Err(CoreError::Upstream(
                "CLANDESTINE_FAIL_CLOSED: Browser action refused on non-proxied clearnet controller; use a Tor/VPN muxer lane.".into(),
            ));
        }
        let act = req.action.trim().to_ascii_lowercase();
        let mut cursor = None;
        let mut eval_out: Option<String> = None;

        match act.as_str() {
            "navigate" | "goto" => {
                let mut url = req.url.trim().to_string();
                if url.is_empty() {
                    url = "https://example.com".into();
                }
                if !url.starts_with("http://") && !url.starts_with("https://") && !url.starts_with("about:") {
                    url = format!("https://{url}");
                }
                self.cdp_batch(vec![
                    ("Page.enable", json!({})),
                    ("Page.navigate", json!({ "url": url })),
                ])
                .await?;
                tokio::time::sleep(Duration::from_millis(800)).await;
                for step_i in 0..10 {
                    if let Ok(res) = self
                        .cdp_batch(vec![(
                            "Runtime.evaluate",
                            json!({
                                "expression": "JSON.stringify({ready: document.readyState, len: (document.body && document.body.innerText ? document.body.innerText.trim().length : 0)})",
                                "returnByValue": true
                            }),
                        )])
                        .await
                    {
                        if let Some(raw) = res.first().and_then(|v| v.pointer("/result/value")).and_then(|v| v.as_str()) {
                            if let Ok(st_v) = serde_json::from_str::<Value>(raw) {
                                let ready = st_v.get("ready").and_then(|v| v.as_str()).unwrap_or("");
                                let len = st_v.get("len").and_then(|v| v.as_u64()).unwrap_or(0);
                                if (ready == "complete" && len > 40) || (step_i >= 5 && ready != "loading") {
                                    break;
                                }
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(450)).await;
                }
                cursor = Some(AgentCursor {
                    active: true,
                    x: 720.0,
                    y: 450.0,
                    action: "navigate".into(),
                    label: url,
                });
            }
            "reload" => {
                self.cdp_batch(vec![("Page.reload", json!({}))]).await?;
                tokio::time::sleep(Duration::from_millis(1000)).await;
            }
            "back" => {
                self.cdp_batch(vec![(
                    "Runtime.evaluate",
                    json!({ "expression": "history.back()" }),
                )])
                .await?;
                tokio::time::sleep(Duration::from_millis(900)).await;
            }
            "forward" => {
                self.cdp_batch(vec![(
                    "Runtime.evaluate",
                    json!({ "expression": "history.forward()" }),
                )])
                .await?;
                tokio::time::sleep(Duration::from_millis(900)).await;
            }
            "click" | "click_el" => {
                let sel = req.selector.trim();
                if !sel.is_empty() {
                    let sel_json = serde_json::to_string(sel).unwrap_or_else(|_| "\"\"".into());
                    let expr = format!(
                        "(() => {{ const el = document.querySelector({sel_json}); if (!el) return 'NOT_FOUND'; el.scrollIntoView({{block:'center'}}); el.click(); return 'CLICKED'; }})()"
                    );
                    self.cdp_batch(vec![(
                        "Runtime.evaluate",
                        json!({ "expression": expr, "returnByValue": true }),
                    )])
                    .await?;
                    tokio::time::sleep(Duration::from_millis(750)).await;
                    cursor = Some(AgentCursor {
                        active: true,
                        x: 720.0,
                        y: 450.0,
                        action: "click".into(),
                        label: sel.chars().take(48).collect(),
                    });
                } else {
                    let (cx, cy, lbl) = if let Some(eid) = req.el_id {
                        let st = self.current_state();
                        if let Some(el) = st.elements.iter().find(|e| e.id == eid) {
                            (el.x, el.y, el.label.clone())
                        } else {
                            return Err(CoreError::NotFound(format!("Element #{eid} not found in DOM snapshot")));
                        }
                    } else {
                        (
                            req.x.unwrap_or(720.0),
                            req.y.unwrap_or(450.0),
                            format!("({:.0},{:.0})", req.x.unwrap_or(720.0), req.y.unwrap_or(450.0)),
                        )
                    };

                    self.cdp_batch(vec![
                        (
                            "Input.dispatchMouseEvent",
                            json!({ "type": "mouseMoved", "x": cx, "y": cy }),
                        ),
                        (
                            "Input.dispatchMouseEvent",
                            json!({ "type": "mousePressed", "x": cx, "y": cy, "button": "left", "clickCount": 1 }),
                        ),
                        (
                            "Input.dispatchMouseEvent",
                            json!({ "type": "mouseReleased", "x": cx, "y": cy, "button": "left", "clickCount": 1 }),
                        ),
                    ])
                    .await?;
                    tokio::time::sleep(Duration::from_millis(750)).await;
                    cursor = Some(AgentCursor {
                        active: true,
                        x: cx,
                        y: cy,
                        action: "click".into(),
                        label: lbl,
                    });
                }
            }
            "type" => {
                let sel = req.selector.trim();
                if !sel.is_empty() {
                    let sel_json = serde_json::to_string(sel).unwrap_or_else(|_| "\"\"".into());
                    let expr = format!(
                        "(() => {{ const el = document.querySelector({sel_json}); if (el) {{ el.focus(); el.click(); }} }})()"
                    );
                    let _ = self
                        .cdp_batch(vec![("Runtime.evaluate", json!({ "expression": expr }))])
                        .await;
                } else if let Some(eid) = req.el_id {
                    let st = self.current_state();
                    if let Some(el) = st.elements.iter().find(|e| e.id == eid) {
                        let _ = self
                            .cdp_batch(vec![
                                ("Input.dispatchMouseEvent", json!({ "type": "mousePressed", "x": el.x, "y": el.y, "button": "left", "clickCount": 1 })),
                                ("Input.dispatchMouseEvent", json!({ "type": "mouseReleased", "x": el.x, "y": el.y, "button": "left", "clickCount": 1 })),
                            ])
                            .await;
                    }
                }
                let mut calls = vec![("Input.insertText", json!({ "text": req.text }))];
                if req.submit {
                    calls.push((
                        "Input.dispatchKeyEvent",
                        json!({ "type": "keyDown", "key": "Enter", "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13 }),
                    ));
                    calls.push((
                        "Input.dispatchKeyEvent",
                        json!({ "type": "keyUp", "key": "Enter", "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13 }),
                    ));
                }
                self.cdp_batch(calls).await?;
                tokio::time::sleep(Duration::from_millis(if req.submit { 1100 } else { 350 })).await;
                cursor = Some(AgentCursor {
                    active: true,
                    x: 720.0,
                    y: 450.0,
                    action: "type".into(),
                    label: req.text.chars().take(28).collect(),
                });
            }
            "scroll" => {
                let dy = req.delta_y.unwrap_or(520.0);
                self.cdp_batch(vec![(
                    "Input.dispatchMouseEvent",
                    json!({ "type": "mouseWheel", "x": 720, "y": 450, "deltaX": 0, "deltaY": dy }),
                )])
                .await?;
                tokio::time::sleep(Duration::from_millis(450)).await;
            }
            "eval" => {
                let res = self
                    .cdp_batch(vec![(
                        "Runtime.evaluate",
                        json!({ "expression": req.script, "returnByValue": true, "awaitPromise": true }),
                    )])
                    .await?;
                let first = &res[0];
                let val_str = if let Some(exc) = first.get("exceptionDetails") {
                    format!("JS Exception: {exc}")
                } else if let Some(val) = first.pointer("/result/value") {
                    match val {
                        Value::String(s) => s.clone(),
                        other => serde_json::to_string_pretty(other).unwrap_or_else(|_| other.to_string()),
                    }
                } else if let Some(desc) = first.pointer("/result/description").and_then(|v| v.as_str()) {
                    desc.to_string()
                } else {
                    "undefined".into()
                };
                eval_out = Some(val_str.chars().take(12000).collect());
            }
            _ => {}
        }

        let st = self.capture_snapshot(cursor).await?;
        Ok((st, eval_out))
    }
}
