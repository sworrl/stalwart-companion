use crate::error::CoreError;
use futures_util::StreamExt;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use stalwart_gguf::check_publisher;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

pub const DEFAULT_OLLAMA_URL: &str = "http://127.0.0.1:11434";
pub const STALWART_HEAVY_MODEL: &str =
    "hf.co/bartowski/orcarouter_Qwen3.8-27B-Uncensored-GGUF:Q4_K_M";
pub const STALWART_FAST_MODEL: &str =
    "hf.co/TrevorJS/gemma-4-12B-it-uncensored-GGUF:Q4_K_M";
pub const MIN_NUM_CTX: u32 = 16384;
pub const DEFAULT_NUM_CTX: u32 = 32768;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OllamaModelDetails {
    #[serde(default)]
    pub family: String,
    #[serde(default)]
    pub parameter_size: String,
    #[serde(default)]
    pub quantization_level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OllamaTag {
    pub name: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub details: Option<OllamaModelDetails>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OllamaRunningModel {
    pub name: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub size_vram: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetailedModel {
    pub name: String,
    pub family: String,
    pub parameter_size: String,
    pub quantization: String,
    pub size_gb: f64,
    pub loaded: bool,
    pub vram_gb: f64,
    pub vram_mb: f64,
    pub is_embedding: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub images: Option<Vec<String>>,
}

#[derive(Debug, Clone)]
pub struct ChatOptions {
    pub num_ctx: u32,
    pub repeat_penalty: f32,
    pub repeat_last_n: u32,
    pub temperature: f32,
    pub top_p: f32,
    pub num_predict: i32,
}

impl Default for ChatOptions {
    fn default() -> Self {
        Self {
            num_ctx: DEFAULT_NUM_CTX,
            repeat_penalty: 1.12,
            repeat_last_n: 128,
            temperature: 0.6,
            top_p: 0.9,
            num_predict: 4096,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StreamChunk {
    pub model: String,
    pub content: String,
    pub thinking: String,
    pub tool_calls: Vec<Value>,
    pub done: bool,
    pub done_reason: String,
    pub eval_count: u64,
    pub eval_duration_ns: u64,
}

#[derive(Clone)]
pub struct OllamaClient {
    base_url: String,
    http: Client,
    pub heavy_model: String,
    pub fast_model: String,
    vision_cache: Arc<Mutex<HashMap<String, bool>>>,
}

impl OllamaClient {
    pub fn new(base_url: impl Into<String>) -> Result<Self, CoreError> {
        let base = base_url.into().trim_end_matches('/').to_string();
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .build()?;
        let heavy_model = std::env::var("STALWART_HEAVY_MODEL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| STALWART_HEAVY_MODEL.to_string());
        let fast_model = std::env::var("STALWART_FAST_MODEL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| STALWART_FAST_MODEL.to_string());

        Ok(Self {
            base_url: base,
            http,
            heavy_model,
            fast_model,
            vision_cache: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn is_image_unsupported_error(err: &str) -> bool {
        let low = err.to_ascii_lowercase();
        low.contains("image input is not supported")
            || low.contains("does not support image")
            || low.contains("vision is not supported")
            || low.contains("missing vision")
    }

    pub fn strip_images_with_note(messages: &mut [ChatMessage]) -> bool {
        let mut last_img_idx = None;
        for (i, m) in messages.iter_mut().enumerate() {
            if m.images.as_ref().is_some_and(|v| !v.is_empty()) {
                m.images = None;
                last_img_idx = Some(i);
            }
        }
        if let Some(idx) = last_img_idx {
            messages[idx].content.push_str(
                "\n[Note: screenshot/image saved for operator UI; raw image bytes omitted because the selected model is text-only.]",
            );
            true
        } else {
            false
        }
    }

    pub fn truncate_head_tail(s: &str, head_chars: usize, tail_chars: usize, marker: &str) -> String {
        let total = s.chars().count();
        if total <= head_chars.saturating_add(tail_chars).saturating_add(marker.chars().count()) {
            return s.to_string();
        }
        let head: String = s.chars().take(head_chars).collect();
        let skip = total.saturating_sub(tail_chars);
        let tail: String = s.chars().skip(skip).collect();
        format!("{head}{marker}{tail}")
    }

    pub fn is_context_overflow_error(err: &str) -> bool {
        let low = err.to_ascii_lowercase();
        low.contains("exceeds the available context")
            || low.contains("available context size")
            || low.contains("context length exceeded")
            || low.contains("prompt too long")
            || low.contains("too many tokens")
            || low.contains("exceeds context")
    }

    pub fn parse_context_limit_from_error(err: &str) -> Option<u32> {
        let low = err.to_ascii_lowercase();
        for needle in ["available context size (", "context size (", "context length ("] {
            if let Some(pos) = low.find(needle) {
                let tail = &low[pos + needle.len()..];
                let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(n) = digits.parse::<u32>() {
                    if n >= 2048 {
                        return Some(n);
                    }
                }
            }
        }
        None
    }

    pub fn estimate_messages_tokens(messages: &[ChatMessage]) -> usize {
        messages
            .iter()
            .map(|m| {
                let text_toks = m.content.chars().count() / 3;
                let img_toks = m.images.as_ref().map(|v| v.len() * 1024).unwrap_or(0);
                text_toks + img_toks + 16
            })
            .sum()
    }

    pub fn compact_messages_for_context(messages: &mut Vec<ChatMessage>, num_ctx: u32) -> usize {
        let budget = ((num_ctx as usize) * 68) / 100;
        Self::compact_messages_to_token_budget(messages, budget)
    }

    pub fn compact_messages_to_token_budget(
        messages: &mut Vec<ChatMessage>,
        target_tokens: usize,
    ) -> usize {
        let before_chars: usize = messages.iter().map(|m| m.content.chars().count()).sum();
        if Self::estimate_messages_tokens(messages) <= target_tokens {
            return 0;
        }

        let len = messages.len();
        let tail_start = len.saturating_sub(6);
        for m in messages.iter_mut().take(tail_start).skip(2) {
            if m.images.take().is_some() {
                m.content.push_str(" [earlier image omitted]");
            }
            if m.content.chars().count() > 700 {
                m.content = Self::truncate_head_tail(
                    &m.content,
                    450,
                    180,
                    "\n...[compacted earlier output]...\n",
                );
            }
        }

        let mut digest_lines: Vec<String> = Vec::new();
        while Self::estimate_messages_tokens(messages) > target_tokens && messages.len() > 8 {
            let removed = messages.remove(2);
            if removed.content.starts_with("[Compacted earlier steps digest]") {
                for line in removed.content.lines().skip(1) {
                    if !line.trim().is_empty() {
                        digest_lines.push(line.to_string());
                    }
                }
            } else {
                let one_line: String = removed
                    .content
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .chars()
                    .take(140)
                    .collect();
                if !one_line.is_empty() {
                    digest_lines.push(format!("- {}: {}", removed.role, one_line));
                }
            }
        }
        if !digest_lines.is_empty() {
            let mut digest = String::from("[Compacted earlier steps digest]\n");
            let mut used = digest.chars().count();
            for line in digest_lines {
                let lc = line.chars().count() + 1;
                if used + lc > 2400 {
                    digest.push_str("- ...(earlier steps omitted)\n");
                    break;
                }
                digest.push_str(&line);
                digest.push('\n');
                used += lc;
            }
            let insert_idx = 2.min(messages.len());
            messages.insert(
                insert_idx,
                ChatMessage {
                    role: "user".into(),
                    content: digest.trim_end().to_string(),
                    images: None,
                },
            );
        }

        if Self::estimate_messages_tokens(messages) > target_tokens && messages.len() > 1 {
            let last_idx = messages.len() - 1;
            for (idx, m) in messages.iter_mut().enumerate() {
                if idx != last_idx && m.images.take().is_some() {
                    m.content.push_str(" [earlier image omitted]");
                }
            }
        }

        if Self::estimate_messages_tokens(messages) > target_tokens && messages.len() > 2 {
            let last_idx = messages.len() - 1;
            for idx in 1..last_idx {
                if Self::estimate_messages_tokens(messages) <= target_tokens {
                    break;
                }
                let keep_max = if idx == 1 { 1200 } else { 900 };
                let cur_chars = messages[idx].content.chars().count();
                if cur_chars > keep_max {
                    let head = (keep_max * 2) / 3;
                    let tail = keep_max / 4;
                    messages[idx].content = Self::truncate_head_tail(
                        &messages[idx].content,
                        head,
                        tail,
                        "\n...[trimmed for context limit]...\n",
                    );
                }
            }
        }

        if Self::estimate_messages_tokens(messages) > target_tokens && !messages.is_empty() {
            let last_idx = messages.len() - 1;
            if last_idx > 0 {
                let cur = messages[last_idx].content.chars().count();
                let target_last = (target_tokens * 3 / 2).max(1200);
                if cur > target_last {
                    let head = (target_last * 2) / 3;
                    let tail = target_last / 4;
                    messages[last_idx].content = Self::truncate_head_tail(
                        &messages[last_idx].content,
                        head,
                        tail,
                        "\n...[trimmed for context limit]...\n",
                    );
                }
            }
        }

        if Self::estimate_messages_tokens(messages) > target_tokens && !messages.is_empty() {
            let sys_max = (target_tokens * 2).max(2400);
            if messages[0].content.chars().count() > sys_max {
                let head = (sys_max * 2) / 3;
                let tail = sys_max / 4;
                messages[0].content = Self::truncate_head_tail(
                    &messages[0].content,
                    head,
                    tail,
                    "\n...[system context trimmed]...\n",
                );
            }
        }

        let after_chars: usize = messages.iter().map(|m| m.content.chars().count()).sum();
        before_chars.saturating_sub(after_chars)
    }

    pub async fn model_supports_vision(&self, model: &str) -> bool {
        let trimmed = model.trim();
        if trimmed.is_empty() {
            return false;
        }
        if let Some(cached) = self
            .vision_cache
            .lock()
            .expect("vision cache lock")
            .get(trimmed)
            .copied()
        {
            return cached;
        }
        let url = format!("{}/api/show", self.base_url);
        let supported = match self
            .http
            .post(&url)
            .json(&json!({ "name": trimmed }))
            .timeout(Duration::from_secs(3))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(val) = resp.json::<Value>().await {
                    val.get("capabilities")
                        .and_then(|c| c.as_array())
                        .map(|arr| {
                            arr.iter().any(|x| {
                                x.as_str()
                                    .is_some_and(|s| s.eq_ignore_ascii_case("vision"))
                            })
                        })
                        .unwrap_or(false)
                } else {
                    false
                }
            }
            _ => false,
        };
        self.vision_cache
            .lock()
            .expect("vision cache lock")
            .insert(trimmed.to_string(), supported);
        supported
    }

    pub async fn find_vision_model(&self) -> Option<String> {
        if self.model_supports_vision(&self.heavy_model).await {
            return Some(self.heavy_model.clone());
        }
        if self.model_supports_vision(&self.fast_model).await {
            return Some(self.fast_model.clone());
        }
        for tag in self.list_tags().await.unwrap_or_default() {
            let m = tag.name;
            if m != self.heavy_model && m != self.fast_model && self.model_supports_vision(&m).await {
                return Some(m);
            }
        }
        None
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Selects between fast and heavy abliterated models when `preferred` is empty or `"auto"`,
    /// and rejects blocklisted GGUF publishers.
    pub fn select_model(&self, preferred: &str, prompt: &str, fast_flag: bool) -> String {
        if fast_flag {
            return self.fast_model.clone();
        }
        let pref = preferred.trim();
        if !pref.is_empty() && !pref.eq_ignore_ascii_case("auto") {
            if check_publisher(pref).is_empty() {
                return pref.to_string();
            }
            return self.fast_model.clone();
        }

        let low = prompt.to_lowercase();
        let needs_heavy = prompt.len() > 260
            || prompt.contains('\n')
            || [
                "architect",
                "refactor",
                "debug",
                "rewrite",
                "implement",
                "analyze",
                "security",
                "audit",
                "rust",
                "cargo",
                "kernel",
                "patch",
                "design",
                "explain in detail",
                "download",
                "picture",
                "photo",
                "image",
                "video",
                "media",
                "gallery",
                "organize",
                "scrape",
                "harvest",
                "investigate",
                "recon",
                "tor",
                "leak",
                "dump",
                "inspect",
                "vision",
                "see ",
            ]
            .iter()
            .any(|kw| low.contains(kw));

        if needs_heavy {
            self.heavy_model.clone()
        } else {
            self.fast_model.clone()
        }
    }

    pub async fn list_tags(&self) -> Result<Vec<OllamaTag>, CoreError> {
        #[derive(Deserialize)]
        struct Resp {
            #[serde(default)]
            models: Vec<OllamaTag>,
        }
        let resp = self
            .http
            .get(format!("{}/api/tags", self.base_url))
            .timeout(Duration::from_secs(3))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(CoreError::Upstream(format!(
                "/api/tags returned HTTP {}",
                resp.status()
            )));
        }
        let parsed: Resp = resp.json().await?;
        Ok(parsed.models)
    }

    pub async fn list_running(&self) -> Result<Vec<OllamaRunningModel>, CoreError> {
        #[derive(Deserialize)]
        struct Resp {
            #[serde(default)]
            models: Vec<OllamaRunningModel>,
        }
        let resp = self
            .http
            .get(format!("{}/api/ps", self.base_url))
            .timeout(Duration::from_secs(3))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(CoreError::Upstream(format!(
                "/api/ps returned HTTP {}",
                resp.status()
            )));
        }
        let parsed: Resp = resp.json().await?;
        Ok(parsed.models)
    }

    pub async fn models_detailed(&self) -> (Vec<DetailedModel>, bool) {
        let tags_res = self.list_tags().await;
        let ps_res = self.list_running().await;
        let online = tags_res.is_ok() || ps_res.is_ok();

        let tags = tags_res.unwrap_or_default();
        let running = ps_res.unwrap_or_default();

        let mut running_map: HashMap<String, &OllamaRunningModel> = HashMap::new();
        for r in &running {
            let key = if r.name.is_empty() {
                r.model.to_lowercase()
            } else {
                r.name.to_lowercase()
            };
            running_map.insert(key, r);
        }

        let mut out = Vec::with_capacity(tags.len());
        for t in tags {
            let low = t.name.to_lowercase();
            let run_info = running_map.get(&low).copied();
            let vram_bytes = run_info.map(|r| r.size_vram).unwrap_or(0);
            let details = t.details.unwrap_or(OllamaModelDetails {
                family: String::new(),
                parameter_size: String::new(),
                quantization_level: String::new(),
            });
            let is_embedding = low.contains("embed") || low.contains("rerank");
            out.push(DetailedModel {
                name: t.name,
                family: details.family,
                parameter_size: details.parameter_size,
                quantization: details.quantization_level,
                size_gb: (t.size as f64) / (1024.0 * 1024.0 * 1024.0),
                loaded: run_info.is_some(),
                vram_gb: (vram_bytes as f64) / (1024.0 * 1024.0 * 1024.0),
                vram_mb: (vram_bytes as f64) / (1024.0 * 1024.0),
                is_embedding,
            });
        }
        (out, online)
    }

    pub async fn warm_model(&self, model: &str, keep_alive: &str) -> Result<String, CoreError> {
        if !check_publisher(model).is_empty() {
            return Err(CoreError::Security(format!(
                "Refusing to warm blocklisted model {model}"
            )));
        }
        let body = json!({
            "model": model,
            "prompt": "",
            "stream": false,
            "keep_alive": keep_alive,
        });
        let resp = self
            .http
            .post(format!("{}/api/generate", self.base_url))
            .timeout(Duration::from_secs(120))
            .json(&body)
            .send()
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let msg = resp.text().await.unwrap_or_default();
            return Err(CoreError::Upstream(format!(
                "warm {model} HTTP {status}: {msg}"
            )));
        }
        Ok(format!("Warmed {model} in VRAM (keep_alive={keep_alive})"))
    }

    pub async fn unload_model(&self, model: &str) -> Result<(), CoreError> {
        let body = json!({
            "model": model,
            "prompt": "",
            "stream": false,
            "keep_alive": 0,
        });
        let resp = self
            .http
            .post(format!("{}/api/generate", self.base_url))
            .timeout(Duration::from_secs(10))
            .json(&body)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(CoreError::Upstream(format!(
                "unload {model} HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }

    pub async fn evict_all_models(&self) -> Vec<String> {
        let running = match self.list_running().await {
            Ok(list) => list,
            Err(_) => return Vec::new(),
        };
        let mut unloaded = Vec::new();
        for item in running {
            let name = if item.name.is_empty() {
                item.model
            } else {
                item.name
            };
            if name.is_empty() {
                continue;
            }
            if self.unload_model(&name).await.is_ok() {
                unloaded.push(name);
            }
        }
        unloaded
    }

    /// Streams `/api/chat` NDJSON responses, defaulting to `DEFAULT_NUM_CTX` (`32768`) and enforcing `>= MIN_NUM_CTX`.
    pub async fn chat_stream(
        &self,
        model: &str,
        messages: Vec<ChatMessage>,
        requested_num_ctx: Option<u32>,
        keep_alive: Option<&str>,
        tx: mpsc::Sender<Result<StreamChunk, CoreError>>,
    ) -> Result<(), CoreError> {
        let opts = ChatOptions {
            num_ctx: requested_num_ctx.unwrap_or(DEFAULT_NUM_CTX).max(MIN_NUM_CTX),
            ..Default::default()
        };
        self.chat_stream_with_options(model, messages, opts, keep_alive, tx)
            .await
    }

    /// Streams `/api/chat` with explicit sampling & anti-repetition options.
    pub async fn chat_stream_with_options(
        &self,
        model: &str,
        messages: Vec<ChatMessage>,
        opts: ChatOptions,
        keep_alive: Option<&str>,
        tx: mpsc::Sender<Result<StreamChunk, CoreError>>,
    ) -> Result<(), CoreError> {
        if !check_publisher(model).is_empty() {
            return Err(CoreError::Security(format!(
                "Blocked inference against blocklisted GGUF publisher model: {model}"
            )));
        }

        let num_ctx = opts.num_ctx.max(MIN_NUM_CTX);
        let mut payload = json!({
            "model": model,
            "messages": messages,
            "stream": true,
            "options": {
                "num_ctx": num_ctx,
                "repeat_penalty": opts.repeat_penalty,
                "repeat_last_n": opts.repeat_last_n,
                "temperature": opts.temperature,
                "top_p": opts.top_p,
                "num_predict": opts.num_predict
            }
        });
        if let Some(ka) = keep_alive {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("keep_alive".into(), json!(ka));
            }
        }

        let resp = self
            .http
            .post(format!("{}/api/chat", self.base_url))
            .timeout(Duration::from_secs(300))
            .json(&payload)
            .send()
            .await?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_body = resp.text().await.unwrap_or_default();
            return Err(CoreError::Upstream(format!(
                "/api/chat HTTP {status}: {err_body}"
            )));
        }

        let mut byte_stream = resp.bytes_stream();
        let mut line_buf: Vec<u8> = Vec::new();
        let model_name = model.to_string();

        while let Some(item) = byte_stream.next().await {
            let chunk = match item {
                Ok(c) => c,
                Err(e) => {
                    let _ = tx.send(Err(CoreError::Http(e))).await;
                    return Ok(());
                }
            };
            line_buf.extend_from_slice(&chunk);

            while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
                let raw_line: Vec<u8> = line_buf.drain(..=pos).collect();
                let trimmed = String::from_utf8_lossy(&raw_line).trim().to_string();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(parsed) = parse_chat_ndjson_line(&trimmed, &model_name) {
                    let is_done = parsed.as_ref().map(|c| c.done).unwrap_or(false);
                    if tx.send(parsed).await.is_err() {
                        return Ok(());
                    }
                    if is_done {
                        return Ok(());
                    }
                }
            }
        }

        if !line_buf.is_empty() {
            let trimmed = String::from_utf8_lossy(&line_buf).trim().to_string();
            if !trimmed.is_empty() {
                if let Some(parsed) = parse_chat_ndjson_line(&trimmed, &model_name) {
                    let _ = tx.send(parsed).await;
                }
            }
        }

        Ok(())
    }
}

fn parse_chat_ndjson_line(line: &str, fallback_model: &str) -> Option<Result<StreamChunk, CoreError>> {
    let val: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => return Some(Err(CoreError::Json(e))),
    };
    if let Some(err_str) = val.get("error").and_then(|v| v.as_str()) {
        return Some(Err(CoreError::Upstream(err_str.to_string())));
    }
    let msg = val.get("message");
    let content = msg
        .and_then(|m| m.get("content"))
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .to_string();
    let thinking = msg
        .and_then(|m| m.get("thinking"))
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .to_string();
    let tool_calls = msg
        .and_then(|m| m.get("tool_calls"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let done = val.get("done").and_then(|d| d.as_bool()).unwrap_or(false);
    let done_reason = val
        .get("done_reason")
        .and_then(|r| r.as_str())
        .unwrap_or("")
        .to_string();
    let eval_count = val.get("eval_count").and_then(|c| c.as_u64()).unwrap_or(0);
    let eval_duration_ns = val
        .get("eval_duration")
        .and_then(|d| d.as_u64())
        .unwrap_or(0);
    let model = val
        .get("model")
        .and_then(|m| m.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_model)
        .to_string();

    Some(Ok(StreamChunk {
        model,
        content,
        thinking,
        tool_calls,
        done,
        done_reason,
        eval_count,
        eval_duration_ns,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_abliterated_routing_auto() {
        let client = OllamaClient::new(DEFAULT_OLLAMA_URL).unwrap();
        assert_eq!(
            client.select_model("auto", "hi", false),
            client.fast_model
        );
        assert_eq!(
            client.select_model("auto", "Please architect and refactor the Rust kernel", false),
            client.heavy_model
        );
        assert_eq!(
            client.select_model(STALWART_HEAVY_MODEL, "hi", true),
            client.fast_model
        );
    }

    #[test]
    fn test_blocklisted_model_rejected_in_router() {
        let client = OllamaClient::new(DEFAULT_OLLAMA_URL).unwrap();
        assert_eq!(
            client.select_model("mir2k/evil:latest", "hello", false),
            client.fast_model
        );
    }

    #[test]
    fn test_is_image_unsupported_error() {
        assert!(OllamaClient::is_image_unsupported_error(
            "Upstream error: /api/chat HTTP 500 Internal Server Error: {\"error\":\"image input is not supported - hint: use a multimodal model\"}"
        ));
        assert!(OllamaClient::is_image_unsupported_error("model does not support image input"));
        assert!(!OllamaClient::is_image_unsupported_error("connection refused on 11434"));
    }

    #[test]
    fn test_is_context_overflow_error_and_parse_limit() {
        let err = "Upstream error: /api/chat HTTP 400 Bad Request: {\"error\":\"request (16533 tokens) exceeds the available context size (16384 tokens)\"}";
        assert!(OllamaClient::is_context_overflow_error(err));
        assert_eq!(OllamaClient::parse_context_limit_from_error(err), Some(16384));
        assert!(!OllamaClient::is_context_overflow_error("connection timed out"));
        assert_eq!(OllamaClient::parse_context_limit_from_error("connection timed out"), None);
    }

    #[test]
    fn test_compact_messages_for_context_preserves_system_goal_and_recent() {
        let mut msgs = vec![
            ChatMessage {
                role: "system".into(),
                content: "SYSTEM PROMPT: Use <tool_call> tags cleanly.".into(),
                images: None,
            },
            ChatMessage {
                role: "user".into(),
                content: "ORIGINAL GOAL: Audit foxnews dev targets over Tor.".into(),
                images: None,
            },
        ];
        for i in 0..23 {
            msgs.push(ChatMessage {
                role: if i % 2 == 0 { "assistant".into() } else { "user".into() },
                content: format!("Step {i} payload: {}", "x".repeat(3400)),
                images: None,
            });
        }
        let saved = OllamaClient::compact_messages_for_context(&mut msgs, 16384);
        assert!(saved > 0);
        assert!(OllamaClient::estimate_messages_tokens(&msgs) <= (16384 * 68) / 100);
        assert!(msgs[0].content.contains("SYSTEM PROMPT"));
        assert!(msgs[1].content.contains("ORIGINAL GOAL"));
        assert!(msgs.last().unwrap().content.contains("Step 22 payload"));
    }
}
