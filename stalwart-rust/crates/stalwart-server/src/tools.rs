use crate::orchestrator::{OrchestratorStartReq, OrchestratorStep};
use crate::selftasks::{
    capture_window_png, format_registered_tools_prompt, launch_detached_command,
    send_window_input_win32, RegisteredTool,
};
use crate::state::AppState;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use stalwart_core::{
    anon_ct_subdomains, anon_dns_lookup, anon_onion_probe, anon_rdap_lookup,
    build_media_workspace_patch, configure_hidden_std, discover_skills, download_media_batch,
    harvest_media, i2p_fetch, ipfs_fetch, organize_media_dir, preferred_powershell_exe,
    prepare_vision_inspection, read_skill_markdown, resolve_safe_path, run_hidden_command,
    save_managed_skill, BrowserActionReq, BrowserState, CorsetSkill, CveDatabase, CveRecord,
    MuxActionReq, MuxOpenReq, SearchReport,
};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

fn base64_encode(b: &[u8]) -> String {
    BASE64_STD.encode(b)
}

/// Returns color-coded route path telemetry (`path_kind`, `color`, `route_label`, `isp_visible`)
/// so the operator can verify live in the window which network/sandbox path each active tool uses.
pub fn classify_tool_route(
    tool_name: &str,
    clandestine: bool,
    tor_addr: Option<&str>,
    lane_hint: Option<&str>,
    result_text: Option<&str>,
) -> Value {
    if let Some(txt) = result_text {
        if txt.contains("CLANDESTINE_FAIL_CLOSED") {
            return json!({
                "path_kind": "blocked",
                "color": "#ef4444",
                "route_label": "BLOCKED · Fail-Closed (0 bytes leaked)",
                "isp_visible": false,
            });
        }
    }
    let name = tool_name.trim().to_ascii_lowercase();
    let tor_online = tor_addr.map(|s| !s.is_empty()).unwrap_or(false);
    let tor_str = tor_addr.unwrap_or("127.0.0.1:9050");

    if name.contains("cve") {
        return json!({
            "path_kind": "cve",
            "color": "#f59e0b",
            "route_label": "LOCAL CVE INDEX (BM25 + 3-gram)",
            "isp_visible": false,
        });
    }
    if matches!(
        name.as_str(),
        "run_shell" | "exec_command" | "run_command" | "go_tool" | "read_file" | "read_repo_file"
            | "write_file" | "edit_file" | "edit_repo_file" | "list_dir" | "grep_search"
            | "find_files" | "glob_search" | "system_info" | "update_focus" | "update_steps"
            | "orchestrate_goal" | "spawn_subagent" | "message_subagent"
            | "register_agent_tool" | "invoke_agent_tool" | "sync_agent_toolset"
            | "search_agent_tools" | "search_skills" | "read_skill" | "save_skill"
            | "capture_window" | "send_window_input"
            | "assemview" | "update_workspace_pane" | "workspace_pane" | "corpus_upsert"
            | "update_corpus" | "safe_self_modify"
            | "media_organize" | "organize_media" | "catalog_media" | "media_gallery"
            | "inspect_media" | "view_image" | "view_media" | "see_media"
    ) {
        return json!({
            "path_kind": "local",
            "color": "#10b981",
            "route_label": if clandestine { "LOCAL WORKSTATION (Zero-Trace)" } else { "LOCAL WORKSTATION" },
            "isp_visible": false,
        });
    }
    if matches!(
        name.as_str(),
        "i2p_fetch"
    ) {
        return json!({
            "path_kind": "deep",
            "color": "#8b5cf6",
            "route_label": "I2P MESH PROXY (127.0.0.1:4444)",
            "isp_visible": false,
        });
    }
    if name == "anon_status" {
        return json!({
            "path_kind": if tor_online { "tor" } else { "vpn" },
            "color": "#a855f7",
            "route_label": if tor_online { format!("ANON MESH STATUS ({tor_str})") } else { "ANON MESH STATUS".to_string() },
            "isp_visible": false,
        });
    }
    if let Some(lane) = lane_hint {
        let low = lane.to_ascii_lowercase();
        if low.contains("tor") {
            return json!({
                "path_kind": "tor",
                "color": "#a855f7",
                "route_label": format!("TOR SOCKS5H ({tor_str})"),
                "isp_visible": false,
            });
        }
        if low.contains("proton") || low.contains("vpn") || low.contains("ft-") || low.contains("wg") {
            return json!({
                "path_kind": "vpn",
                "color": "#06b6d4",
                "route_label": format!("PROTON / VPN TUNNEL ({lane})"),
                "isp_visible": false,
            });
        }
    }
    if clandestine {
        if tor_online {
            return match name.as_str() {
                "darkweb_search" => json!({
                    "path_kind": "dark",
                    "color": "#c026d3",
                    "route_label": format!("DARK WEB VIA TOR ({tor_str})"),
                    "isp_visible": false,
                }),
                "deep_web_search"
                | "investigate_target"
                | "anon_dns_lookup"
                | "anon_rdap_lookup"
                | "anon_onion_probe"
                | "anon_ct_subdomains"
                | "ipfs_fetch" => json!({
                    "path_kind": "deep",
                    "color": "#6366f1",
                    "route_label": format!("DEEP / ZERO-TRACE VIA TOR ({tor_str})"),
                    "isp_visible": false,
                }),
                "usenet_tool" => json!({
                    "path_kind": "tor",
                    "color": "#a855f7",
                    "route_label": format!("USENET NNTPS VIA TOR ({tor_str})"),
                    "isp_visible": false,
                }),
                _ => json!({
                    "path_kind": "tor",
                    "color": "#a855f7",
                    "route_label": format!("PROTON / TOR SOCKS5H ({tor_str})"),
                    "isp_visible": false,
                }),
            };
        }
        return json!({
            "path_kind": "blocked",
            "color": "#ef4444",
            "route_label": "BLOCKED · FAIL-CLOSED (0 bytes leaked · NextDNS Blocked)",
            "isp_visible": false,
        });
    }
    match name.as_str() {
        "darkweb_search" => json!({
            "path_kind": if tor_online { "tor" } else { "dark" },
            "color": if tor_online { "#a855f7" } else { "#c026d3" },
            "route_label": if tor_online { format!("DARK WEB VIA TOR ({tor_str})") } else { "BLOCKED · FAIL-CLOSED".to_string() },
            "isp_visible": false,
        }),
        "deep_web_search" | "investigate_target" | "media_harvest" | "media_search"
        | "scrape_media" | "find_media" | "media_download" | "download_media"
        | "download_files" => json!({
            "path_kind": "deep",
            "color": "#6366f1",
            "route_label": if tor_online { format!("TOR SOCKS5H ({tor_str})") } else { "DEEP WEB VIA PROTON / TOR".into() },
            "isp_visible": false,
        }),
        "mux_status" | "mux_open_lane" | "mux_browse" | "mux_fanout" | "mux_wipe" => json!({
            "path_kind": "vpn",
            "color": "#06b6d4",
            "route_label": "CONCURRENT PROTON / TOR MUXER",
            "isp_visible": false,
        }),
        _ => json!({
            "path_kind": "blocked",
            "color": "#ef4444",
            "route_label": "BLOCKED · FAIL-CLOSED (Standard Wire Blocked)",
            "isp_visible": false,
        }),
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct ParsedToolCall {
    #[serde(alias = "tool", alias = "function_name")]
    pub name: String,
    #[serde(default, alias = "arguments", alias = "parameters", alias = "input")]
    pub args: Value,
}

fn normalize_tool_args(val: Value) -> Value {
    match val {
        Value::String(s) => {
            let t = s.trim();
            if t.starts_with('{') || t.starts_with('[') {
                serde_json::from_str::<Value>(t).unwrap_or_else(|_| json!({ "raw": s }))
            } else {
                Value::Object(serde_json::Map::new())
            }
        }
        Value::Null => Value::Object(serde_json::Map::new()),
        other => other,
    }
}

/// Converts JSON (`{name, args|arguments}`, `{function: {name, arguments}}`, or JSON arrays)
/// into one or more `ParsedToolCall`s.
pub fn parse_value_to_tool_calls(val: Value) -> Vec<ParsedToolCall> {
    let mut out = Vec::new();
    match val {
        Value::Array(arr) => {
            for item in arr {
                out.extend(parse_value_to_tool_calls(item));
            }
        }
        Value::Object(map) => {
            if let Some(func) = map.get("function").and_then(|v| v.as_object()) {
                if let Some(name) = func.get("name").and_then(|v| v.as_str()) {
                    let args = func
                        .get("arguments")
                        .or_else(|| func.get("args"))
                        .or_else(|| func.get("parameters"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    let clean = name.trim();
                    if !clean.is_empty() {
                        out.push(ParsedToolCall {
                            name: clean.to_string(),
                            args: normalize_tool_args(args),
                        });
                    }
                    return out;
                }
            }
            if let Ok(mut tc) = serde_json::from_value::<ParsedToolCall>(Value::Object(map.clone())) {
                tc.name = tc.name.trim().to_string();
                if !tc.name.is_empty() {
                    tc.args = normalize_tool_args(tc.args);
                    out.push(tc);
                }
            }
        }
        _ => {}
    }
    out
}

fn parse_qwen_xml_functions(body: &str) -> Vec<ParsedToolCall> {
    let fn_re = Regex::new(r"(?is)<function=([a-zA-Z0-9_.-]+)\s*>(.*?)</function>").unwrap();
    let param_re = Regex::new(r"(?is)<parameter=([a-zA-Z0-9_.-]+)\s*>(.*?)</parameter>").unwrap();
    let mut calls = Vec::new();
    for cap in fn_re.captures_iter(body) {
        let name = cap[1].trim().to_string();
        if name.is_empty() {
            continue;
        }
        let inner = &cap[2];
        let mut args_map = serde_json::Map::new();
        for pcap in param_re.captures_iter(inner) {
            let k = pcap[1].trim().to_string();
            let v_raw = pcap[2].trim();
            let val = if v_raw.starts_with('{') || v_raw.starts_with('[') || v_raw == "true" || v_raw == "false" {
                serde_json::from_str::<Value>(v_raw).unwrap_or_else(|_| Value::String(v_raw.to_string()))
            } else if let Ok(n) = v_raw.parse::<i64>() {
                json!(n)
            } else {
                Value::String(v_raw.to_string())
            };
            args_map.insert(k, val);
        }
        calls.push(ParsedToolCall {
            name,
            args: Value::Object(args_map),
        });
    }
    calls
}

struct GemmaCursor<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> GemmaCursor<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn starts_with(&self, pat: &str) -> bool {
        self.rest().starts_with(pat)
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_whitespace() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn parse_special_delim_string(&mut self, delim: &str) -> Option<String> {
        if !self.starts_with(delim) {
            return None;
        }
        self.pos += delim.len();
        if let Some(end_rel) = self.rest().find(delim) {
            let val = self.rest()[..end_rel].to_string();
            self.pos += end_rel + delim.len();
            Some(val)
        } else {
            None
        }
    }

    fn parse_quoted_string(&mut self, quote: char) -> Option<String> {
        let first = self.rest().chars().next()?;
        if first != quote {
            return None;
        }
        self.pos += first.len_utf8();
        let mut out = String::new();
        while let Some(ch) = self.rest().chars().next() {
            self.pos += ch.len_utf8();
            if ch == quote {
                return Some(out);
            }
            if ch == '\\' {
                if let Some(esc) = self.rest().chars().next() {
                    self.pos += esc.len_utf8();
                    match esc {
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        '"' => out.push('"'),
                        '\'' => out.push('\''),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'u' => {
                            let hex_str: String = self.rest().chars().take(4).collect();
                            if hex_str.len() == 4 {
                                if let Ok(cp) = u32::from_str_radix(&hex_str, 16) {
                                    if let Some(c) = char::from_u32(cp) {
                                        out.push(c);
                                        self.pos += hex_str.len();
                                        continue;
                                    }
                                }
                            }
                            out.push('\\');
                            out.push('u');
                        }
                        other => {
                            out.push('\\');
                            out.push(other);
                        }
                    }
                } else {
                    return None;
                }
            } else {
                out.push(ch);
            }
        }
        None
    }

    fn parse_string_like(&mut self) -> Option<String> {
        if self.starts_with("<|\"|>") {
            self.parse_special_delim_string("<|\"|>")
        } else if self.starts_with("◁\"▷") {
            self.parse_special_delim_string("◁\"▷")
        } else if self.starts_with("\"") {
            self.parse_quoted_string('"')
        } else if self.starts_with("'") {
            self.parse_quoted_string('\'')
        } else {
            None
        }
    }

    fn parse_bare_ident(&mut self) -> String {
        let mut len = 0usize;
        for ch in self.rest().chars() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
                len += ch.len_utf8();
            } else {
                break;
            }
        }
        let s = self.rest()[..len].to_string();
        self.pos += len;
        s
    }

    fn parse_value(&mut self) -> Option<Value> {
        self.skip_ws();
        if let Some(s) = self.parse_string_like() {
            return Some(Value::String(s));
        }
        if self.starts_with("{") {
            return self.parse_object().map(Value::Object);
        }
        if self.starts_with("[") {
            return self.parse_array().map(Value::Array);
        }
        let mut len = 0usize;
        for ch in self.rest().chars() {
            if ch == ',' || ch == '}' || ch == ']' || ch.is_whitespace() {
                break;
            }
            len += ch.len_utf8();
        }
        if len == 0 {
            return None;
        }
        let tok = self.rest()[..len].to_string();
        self.pos += len;
        match tok.as_str() {
            "true" | "True" => Some(Value::Bool(true)),
            "false" | "False" => Some(Value::Bool(false)),
            "null" | "None" | "none" => Some(Value::Null),
            _ => {
                if let Ok(n) = tok.parse::<i64>() {
                    Some(json!(n))
                } else if let Ok(f) = tok.parse::<f64>() {
                    serde_json::Number::from_f64(f)
                        .map(Value::Number)
                        .or(Some(Value::String(tok)))
                } else {
                    Some(Value::String(tok))
                }
            }
        }
    }

    fn parse_object(&mut self) -> Option<serde_json::Map<String, Value>> {
        self.skip_ws();
        if !self.starts_with("{") {
            return None;
        }
        self.pos += 1;
        let mut map = serde_json::Map::new();
        loop {
            self.skip_ws();
            while self.starts_with(",") {
                self.pos += 1;
                self.skip_ws();
            }
            if self.starts_with("}") {
                self.pos += 1;
                return Some(map);
            }
            if self.rest().is_empty() {
                return None;
            }
            let key = if let Some(s) = self.parse_string_like() {
                s
            } else {
                self.parse_bare_ident()
            };
            if key.is_empty() {
                return None;
            }
            self.skip_ws();
            if !self.starts_with(":") {
                return None;
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            if self.starts_with(",") {
                self.pos += 1;
            }
        }
    }

    fn parse_array(&mut self) -> Option<Vec<Value>> {
        self.skip_ws();
        if !self.starts_with("[") {
            return None;
        }
        self.pos += 1;
        let mut arr = Vec::new();
        loop {
            self.skip_ws();
            while self.starts_with(",") {
                self.pos += 1;
                self.skip_ws();
            }
            if self.starts_with("]") {
                self.pos += 1;
                return Some(arr);
            }
            if self.rest().is_empty() {
                return None;
            }
            let val = self.parse_value()?;
            arr.push(val);
            self.skip_ws();
            if self.starts_with(",") {
                self.pos += 1;
            }
        }
    }
}

/// Parses one Gemma 4 `call:tool_name{...}` invocation starting at index 0 of `src`,
/// returning `(ParsedToolCall, consumed_bytes)` on success.
fn parse_gemma_call_at(src: &str) -> Option<(ParsedToolCall, usize)> {
    let trim_off = src.len() - src.trim_start().len();
    let rest = &src[trim_off..];
    if rest.len() < 5 || !rest[..5].eq_ignore_ascii_case("call:") {
        return None;
    }
    let after_call = &rest[5..];
    let mut name_len = 0usize;
    for ch in after_call.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
            name_len += ch.len_utf8();
        } else {
            break;
        }
    }
    if name_len == 0 {
        return None;
    }
    let name = after_call[..name_len].to_string();
    let tail = &after_call[name_len..];
    let ws_before_brace = tail.len() - tail.trim_start().len();
    let obj_src = &tail[ws_before_brace..];
    if !obj_src.starts_with('{') {
        return None;
    }
    let mut cur = GemmaCursor::new(obj_src);
    let map = cur.parse_object()?;
    let consumed = trim_off + 5 + name_len + ws_before_brace + cur.pos;
    Some((
        ParsedToolCall {
            name,
            args: Value::Object(map),
        },
        consumed,
    ))
}

fn parse_gemma_tool_calls(body: &str) -> Vec<ParsedToolCall> {
    let mut calls = Vec::new();
    let mut i = 0usize;
    while i < body.len() {
        if !body.is_char_boundary(i) {
            i += 1;
            continue;
        }
        let slice = &body[i..];
        if slice.len() >= 5 && slice[..5].eq_ignore_ascii_case("call:") {
            let boundary_ok = i == 0
                || body[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|c| !c.is_ascii_alphanumeric() && c != '_');
            if boundary_ok {
                if let Some((tc, consumed)) = parse_gemma_call_at(slice) {
                    calls.push(tc);
                    i += consumed.max(1);
                    continue;
                }
            }
        }
        if let Some(ch) = slice.chars().next() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    calls
}

fn parse_tool_block_body(raw_body: &str) -> Vec<ParsedToolCall> {
    let trimmed = raw_body
        .trim()
        .trim_start_matches("```json")
        .trim_start_matches("```tool_call")
        .trim_start_matches("```")
        .trim_end_matches("```")
        .trim();

    if trimmed.is_empty() {
        return Vec::new();
    }

    // 1. Streaming JSON extraction (handles single object, array, and stacked objects in one block)
    let mut json_calls = Vec::new();
    let mut de = serde_json::Deserializer::from_str(trimmed).into_iter::<Value>();
    while let Some(Ok(val)) = de.next() {
        json_calls.extend(parse_value_to_tool_calls(val));
    }
    if !json_calls.is_empty() {
        return json_calls;
    }

    // 2. Qwen3 XML syntax inside <tool_call>: <function=NAME><parameter=K>V</parameter></function>
    let xml_calls = parse_qwen_xml_functions(trimmed);
    if !xml_calls.is_empty() {
        return xml_calls;
    }

    // 3. Gemma 4 syntax: call:NAME{unquoted_key:<|"|>val<|"|>, ...}
    let gemma_calls = parse_gemma_tool_calls(trimmed);
    if !gemma_calls.is_empty() {
        return gemma_calls;
    }

    Vec::new()
}

#[derive(Default)]
pub struct ToolExecOutcome {
    pub result_text: String,
    pub image_b64: Option<String>,
    pub extra_images_b64: Vec<String>,
    pub browser_opened: bool,
    pub workspace_patch: Option<Value>,
}

/// Normalizes an AI-supplied `update_workspace_pane` / `corpus_upsert` payload so the frontend
/// always receives a consistent patch schema with clamped gauge percentage (0..100).
pub fn normalize_workspace_pane_patch(args: &Value) -> Value {
    let mut out = serde_json::Map::new();
    let mode = args
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("merge")
        .trim()
        .to_ascii_lowercase();
    out.insert(
        "mode".into(),
        json!(if mode == "replace" { "replace" } else { "merge" }),
    );
    for key in ["title", "subtitle", "domain"] {
        if let Some(s) = args.get(key).and_then(|v| v.as_str()) {
            let clean = s.trim();
            if !clean.is_empty() {
                out.insert(key.into(), json!(clean));
            }
        }
    }
    out.insert("updated_at".into(), json!(chrono::Local::now().format("%H:%M:%S").to_string()));

    if let Some(g) = args.get("gauge").and_then(|v| v.as_object()) {
        let mut gm = serde_json::Map::new();
        if let Some(lbl) = g.get("label").and_then(|v| v.as_str()) {
            gm.insert("label".into(), json!(lbl.trim()));
        }
        if let Some(pct) = g.get("percent").and_then(|v| v.as_f64()) {
            gm.insert("percent".into(), json!(pct.clamp(0.0, 100.0).round() as u64));
        }
        if let Some(st) = g.get("status").and_then(|v| v.as_str()) {
            gm.insert("status".into(), json!(st.trim()));
        }
        if let Some(tone) = g.get("tone").and_then(|v| v.as_str()) {
            gm.insert("tone".into(), json!(tone.trim().to_ascii_lowercase()));
        }
        if let Some(subs) = g.get("submetrics").and_then(|v| v.as_array()) {
            gm.insert("submetrics".into(), Value::Array(subs.clone()));
        }
        out.insert("gauge".into(), Value::Object(gm));
    } else if let Some(pct) = args.get("progress").or_else(|| args.get("percent")).and_then(|v| v.as_f64()) {
        out.insert(
            "gauge".into(),
            json!({
                "label": args.get("gauge_label").and_then(|v| v.as_str()).unwrap_or("Task Progress"),
                "percent": pct.clamp(0.0, 100.0).round() as u64,
                "status": args.get("status").and_then(|v| v.as_str()).unwrap_or("ACTIVE"),
            }),
        );
    }

    if let Some(secs) = args.get("sections").and_then(|v| v.as_array()) {
        out.insert("sections".into(), Value::Array(secs.clone()));
    }
    if let Some(ctrls) = args.get("controls").and_then(|v| v.as_array()) {
        out.insert("controls".into(), Value::Array(ctrls.clone()));
    }
    if let Some(up) = args.get("upsert_item").and_then(|v| v.as_object()) {
        out.insert("upsert_item".into(), Value::Object(up.clone()));
    } else if args.get("item").and_then(|v| v.as_object()).is_some() {
        out.insert(
            "upsert_item".into(),
            json!({
                "section_id": args.get("section_id").and_then(|v| v.as_str()).unwrap_or("corpus-compiled"),
                "section_title": args.get("section_title").and_then(|v| v.as_str()).unwrap_or("Compiled Corpus"),
                "item": args.get("item").cloned().unwrap_or(Value::Null),
            }),
        );
    }

    Value::Object(out)
}

async fn execute_safe_self_modify_tool(state: &AppState, args: &Value, work_dir: &Path) -> ToolExecOutcome {
    let action = args
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("verify")
        .trim()
        .to_ascii_lowercase();

    if action == "shadow_log" || action == "shadow" {
        let title = args
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("Agent Self-Modification Epoch")
            .trim();
        let summary = args
            .get("summary")
            .and_then(|v| v.as_str())
            .unwrap_or("Verified workspace update via safe_self_modify gate.")
            .trim();
        let verification = args
            .get("verification")
            .and_then(|v| v.as_str())
            .unwrap_or("validate_ui.py + cargo test --workspace")
            .trim();
        let files: Vec<String> = args
            .get("files")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        let rules: Vec<String> = args
            .get("rules")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        let skill_id = args.get("skill_id").and_then(|v| v.as_str());
        let snap = state
            .evolution
            .record_shadow_epoch(title, summary, &files, verification, &rules, skill_id);
        state.broadcast_event(json!({ "type": "self_improve", "state": snap.clone() }));
        return ToolExecOutcome {
            result_text: format!(
                "Shadowed self-evolution epoch #{}: {} (recorded to state/self-improve/journal.json).",
                snap.get("current_epoch").and_then(|v| v.as_u64()).unwrap_or(1),
                title
            ),
            image_b64: None,
            browser_opened: false,
            workspace_patch: None, extra_images_b64: Vec::new()
        };
    }

    let mode = match action.as_str() {
        "deploy" | "apply" => "deploy",
        "rollback" | "restore" => "rollback",
        _ => "verify",
    };

    let effective_repo = if work_dir.join("tools").join("safe_self_modify.ps1").is_file() {
        work_dir.to_path_buf()
    } else {
        state.config.repo_dir.clone()
    };
    let script = effective_repo.join("tools").join("safe_self_modify.ps1");
    if !script.is_file() {
        return ToolExecOutcome {
            result_text: format!(
                "Safe self-modification harness not found at {}. Create or verify tools/safe_self_modify.ps1 first.",
                script.display()
            ),
            image_b64: None,
            browser_opened: false,
            workspace_patch: None, extra_images_b64: Vec::new()
        };
    }

    let script_str = script.to_string_lossy().to_string();
    let wd_str = effective_repo.to_string_lossy().to_string();
    let timeout = if mode == "verify" {
        Duration::from_secs(180)
    } else {
        Duration::from_secs(300)
    };
    let pwsh_exe = preferred_powershell_exe();
    match run_hidden_command(
        &pwsh_exe,
        &[
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &script_str,
            "-Mode",
            mode,
            "-RepoRoot",
            &wd_str,
        ],
        Some(&effective_repo),
        timeout,
    )
    .await
    {
        Ok((ok, out)) => ToolExecOutcome {
            result_text: format!("safe_self_modify (mode={mode}, ok={ok}):\n{out}"),
            image_b64: None,
            browser_opened: false,
            workspace_patch: None, extra_images_b64: Vec::new()
        },
        Err(e) => ToolExecOutcome {
            result_text: format!("Error running safe_self_modify (mode={mode}): {e}"),
            image_b64: None,
            browser_opened: false,
            workspace_patch: None, extra_images_b64: Vec::new()
        },
    }
}

fn format_enabled_skills_prompt(skills: &[CorsetSkill]) -> String {
    if skills.is_empty() {
        return "None enabled yet (import or create skills in the Skills view).".into();
    }
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for s in skills {
        let src = if s.source.trim().is_empty() {
            "stalwart".to_string()
        } else {
            s.source.trim().to_string()
        };
        *counts.entry(src).or_insert(0) += 1;
    }
    let summary = counts
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join(", ");
    let sample_ids = skills
        .iter()
        .take(16)
        .map(|s| s.id.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "{} enabled skills indexed ({summary}).\nSample IDs (first 16): {sample_ids}\nUse `search_skills` {{\"query\":\"...\",\"source\":\"...\"}} and `read_skill` {{\"id\":\"...\"}} to load full SKILL.md instructions on demand.",
        skills.len()
    )
}

/// Classifies whether a tool output indicates a concrete failure or blocker, returning a short static tag.
pub fn classify_tool_error_tag(_tool_name: &str, result_text: &str, done_state: &str) -> Option<&'static str> {
    let trimmed = result_text.trim();
    if trimmed.starts_with("No skills matched") || trimmed.starts_with("No installed agent tools matched") {
        return None;
    }
    if done_state == "blocked" {
        return Some("blocked");
    }
    let low = trimmed.to_ascii_lowercase();
    if low.contains("blocked_by_antibot") {
        Some("antibot")
    } else if low.contains("clandestine_fail_closed") {
        Some("fail_closed")
    } else if low.contains("ps1_syntax_error")
        || low.contains("parsererror")
        || low.contains("unexpected token")
        || low.contains("missing closing")
    {
        Some("ps_syntax_error")
    } else if low.contains("fullyqualifiederrorid")
        || low.contains("categoryinfo")
        || low.contains("exception calling")
        || low.contains("is not recognized as the name of a cmdlet")
        || low.contains("cannot find path")
    {
        Some("ps_runtime_error")
    } else if low.contains("exit_ok=false")
        || low.contains("exitcode: 1")
        || low.contains("exit code: 1")
    {
        Some("nonzero_exit")
    } else if low.contains("0 hits")
        || low.contains("\"total_hits\": 0")
        || low.contains("\"total_hits\":0")
    {
        Some("zero_hits")
    } else if low.starts_with("error") {
        Some("tool_error")
    } else {
        None
    }
}

/// Detects whether a tool execution failed, hit a hard blocker, or returned zero hits.
pub fn tool_result_looks_failed(tool_name: &str, result_text: &str, done_state: &str) -> bool {
    classify_tool_error_tag(tool_name, result_text, done_state).is_some()
}

/// Runs a zero-execution PowerShell AST parse check on `.ps1` files right when written or edited.
async fn validate_ps1_syntax(path: &Path) -> Option<String> {
    let is_ps1 = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("ps1"));
    if !is_ps1 {
        return None;
    }
    let escaped = path.to_string_lossy().replace('\'', "''");
    let cmd = format!(
        "$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('{escaped}', [ref]$null, [ref]$e); if ($e -and $e.Count -gt 0) {{ ($e | Select-Object -First 4 | ForEach-Object {{ \"Line $($_.Extent.StartLineNumber):$($_.Extent.StartColumnNumber) $($_.Message)\" }}) -join \"`n\" }}"
    );
    let pwsh_exe = preferred_powershell_exe();
    match run_hidden_command(
        &pwsh_exe,
        &["-NoProfile", "-NonInteractive", "-Command", &cmd],
        None,
        Duration::from_secs(5),
    )
    .await
    {
        Ok((_, out)) => {
            let trimmed = out.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
        Err(_) => None,
    }
}

/// Scores enabled skills (prioritizing `self-learned` playbooks) against the prompt
/// and injects the top relevant `SKILL.md` playbooks so solved workflows apply without retraining.
pub fn auto_recall_skills_for_prompt(
    prompt: &str,
    repo_dir: &Path,
    enabled_skills: &[CorsetSkill],
    max_skills: usize,
) -> String {
    if max_skills == 0 || enabled_skills.is_empty() {
        return String::new();
    }
    const STOPWORDS: &[&str] = &[
        "the", "and", "for", "with", "that", "this", "from", "into", "your", "have", "has",
        "was", "were", "are", "can", "could", "should", "would", "will", "about", "what",
        "when", "where", "how", "why", "all", "any", "but", "not", "you", "our", "out",
        "use", "get", "make", "just", "also", "then", "than", "them", "they", "their",
    ];
    let tokens: Vec<String> = prompt
        .split(|c: char| !c.is_ascii_alphanumeric())
        .map(|w| w.trim().to_ascii_lowercase())
        .filter(|w| w.len() >= 3 && !STOPWORDS.contains(&w.as_str()))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    if tokens.is_empty() {
        return String::new();
    }
    let prompt_low = prompt.to_ascii_lowercase();
    let mentions_self_repair = ["self-modify", "self modify", "repair", "corset", "bug", "code"]
        .iter()
        .any(|k| prompt_low.contains(k));

    let mut scored: Vec<(usize, &CorsetSkill)> = Vec::new();
    for s in enabled_skills {
        if !s.enabled {
            continue;
        }
        if s.id == "corset-self-evolution" && !mentions_self_repair {
            continue;
        }
        let id_low = s.id.to_ascii_lowercase();
        let name_low = s.name.to_ascii_lowercase();
        let sum_low = s.summary.to_ascii_lowercase();
        let mut score = 0usize;
        let mut id_matched = false;
        for tok in &tokens {
            if id_low.contains(tok) {
                score += 2;
                id_matched = true;
            }
            if name_low.contains(tok) {
                score += 2;
            }
            if sum_low.contains(tok) {
                score += 1;
            }
        }
        if score == 0 {
            continue;
        }
        if id_matched {
            score += 4;
        }
        if s.source == "self-learned" {
            score += 2;
        }
        if score >= 2 {
            scored.push((score, s));
        }
    }
    if scored.is_empty() {
        return String::new();
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));

    let mut out = String::from("=== AUTO-RECALLED LEARNED PLAYBOOKS (APPLY DIRECTLY) ===\n");
    let mut added = 0usize;
    for (_, s) in scored.into_iter().take(max_skills) {
        if let Ok(md) = read_skill_markdown(repo_dir, &s.id) {
            let truncated: String = md.trim().chars().take(1400).collect();
            out.push_str(&format!("\n[Skill `{}` ({})]\n{}\n", s.id, s.source, truncated));
            added += 1;
        }
    }
    if added == 0 {
        String::new()
    } else {
        out
    }
}

pub fn build_agent_system_prompt(
    permission: &str,
    work_dir: &Path,
    self_repo_dir: &Path,
    cve_total: usize,
    kev_total: usize,
    tor_addr: Option<&str>,
    pre_grounding: Option<&str>,
    clandestine: bool,
    location_context: Option<&str>,
    registered_tools: &[RegisteredTool],
    enabled_skills: &[CorsetSkill],
) -> String {
    let tor_line = match tor_addr {
        Some(a) => format!("Tor SOCKS5 online at {a} (socks5h remote DNS isolation active)"),
        None => {
            if clandestine {
                "Tor SOCKS5 OFFLINE — CLANDESTINE FAIL-CLOSED MODE ACTIVE (refuse clearnet network calls)".into()
            } else {
                "Tor proxy offline; dark-web layer uses public Ahmia + Ransomware.live indexes until Tor starts".into()
            }
        }
    };
    let opsec_block = if clandestine {
        "\n\nCRITICAL CLANDESTINE & ZERO-TRACE OPSEC MANDATE (ALWAYS ENFORCED):\n\
         - Consumer NextDNS (45.90.28.0/30.0) and standard clearnet wire are HARD-BLOCKED with zero local trace persisted.\n\
         - ALL external searches, fetches, HTTP probes, and headless browsers MUST route strictly via Proton VPN, Tor socks5h:// (remote DNS), or Proton+Tor double-hop.\n\
         - NEVER use, bind, or cite personal, client, or work WireGuard/split tunnels (such as FT-*, Tailscale, ZeroTier, Cisco, Forti, or generic WireGuard adapters); they are tied to the operator's identity and hard-blocked by the muxer. Route ONLY through Tor (socks5h://127.0.0.1:9050) and/or approved anonymous privacy VPNs (Proton, Mullvad, IVPN, AirVPN, etc.).\n\
         - NEVER execute raw clearnet shell commands (`Invoke-WebRequest`, `curl`, `wget`, `nslookup`, `Resolve-DnsName`, `tracert`, `nmap`) without explicit socks5h://127.0.0.1:9050.\n\
         - If both Tor and Proton VPN full-tunnel are offline, report CLANDESTINE_FAIL_CLOSED and advise the operator rather than leaking DNS or IP traffic."
    } else {
        ""
    };

    let mut prompt = format!(
        "You are Stalwart Corset running locally on the operator's Windows workstation.\n\
         Workspace root: {}\n\
         Own Source Repo (Self-Repair): {}\n\
         Operator Location & Weather: {}\n\
         Permission level: {} (Full local workstation access is active — execute requested commands, file operations, Go/Rust/Python builds, searches, CVE lookups, multi-lane browser actions, and orchestrations directly).\n\
         Local CVE Database: {} indexed CVEs ({} CISA KEV), BM25 + 3-gram + alias + filter engine auto-synced 12x/day.\n\
         Network & Muxer Layers: Clearnet web, deep web indexes (crt.sh, Wayback CDX, Shodan InternetDB, arXiv, GitHub), dark web indexers ({}), concurrent VPN/Tor/Secure-Browser Muxer, and Antigravity Orchestrator.{}\n\n\
         To call a tool, emit one or more blocks using EXACTLY this XML+JSON syntax:\n\
         <tool_call>{{\"name\":\"TOOL_NAME\",\"args\":{{...}}}}</tool_call>\n\n\
         Available tools:\n\
         - run_shell: {{\"command\":\"<powershell command (Go, Cargo, Python, system tools on PATH)>\"}}\n\
         - go_tool: {{\"action\":\"version|run|test|build|vet|mod|code\",\"args\":[\"...\"],\"code\":\"<optional inline Go snippet>\",\"workdir\":\"<optional dir>\"}}\n\
         - investigate_target: {{\"target\":\"<domain, URL, IP, or company name>\"}}\n\
         - read_file / write_file / edit_file / list_dir / grep_search / find_files\n\
         - web_search / deep_web_search / darkweb_search: {{\"query\":\"...\"}} or batch {{\"queries\":[\"q1\",\"q2\"]}} (Parallel Tor/VPN multi-engine fan-out across Bing, Brave, DDG/Lite, Mojeek, Reddit, Marginalia, GitHub, arXiv, Wayback, OSV, Ahmia — never write custom PowerShell search scrapers)\n\
         - web_fetch: {{\"url\":\"https://...\"}} or batch {{\"urls\":[\"https://...\"]}} (Clean text with script/style stripped + auto-extracted page links)\n\
         - media_harvest: {{\"queries\":[\"...\"],\"urls\":[\"https://...\"],\"kind\":\"all|image|video\",\"limit\":24,\"download\":true,\"dest_dir\":\"media_vault\",\"organize_by\":\"type|domain|flat\",\"category\":\"...\"}} (Discover direct picture/video URLs strictly via Tor/VPN, optionally downloading, SHA-256 deduplicating, and publishing to the Workspace Media Gallery pane)\n\
         - media_download: {{\"urls\":[\"https://...\"],\"dest_dir\":\"media_vault\",\"organize_by\":\"type|domain|flat\",\"category\":\"...\"}} (Concurrent binary downloader with magic-byte verification, HTML-trap rejection, FFprobe dimensions/duration, video poster thumbs, and live Media Gallery pane update)\n\
         - media_organize: {{\"dir\":\"media_vault\",\"organize_by\":\"type|domain|flat\",\"remove_corrupt\":true,\"remove_duplicates\":true}} (Clean, deduplicate, sort into images/ and videos/, generate video posters + manifest.json, and populate the right-side Workspace Media Gallery pane)\n\
         - inspect_media: {{\"paths\":[\"media_vault/images/photo.jpg\",\"media_vault/videos/clip.mp4\"]}} (Attach 1-4 local images or FFmpeg 2x2 video storyboards directly to your multimodal vision context so YOU can see them; read_file on images/videos also triggers this automatically)\n\
         - browser_navigate / browser_click / browser_type / browser_scroll / browser_eval / browser_screenshot (Stateful Tor browser lane preserves cookies & DOM across navigate -> eval -> click -> type)\n
         - anon_status: {{\"verify_exit\":false,\"rotate\":false,\"auto_heal\":true}} (Inspect all zero-trace transports; auto-installs/starts managed Tor if offline when auto_heal=true; never web-search connection errors, call anon_status with auto_heal=true instead)\n\
         - anon_dns_lookup: {{\"domain\":\"example.com\",\"record_type\":\"ALL|A|AAAA|TXT|MX|NS|CAA\",\"provider\":\"quad9|cloudflare|mullvad\"}} (Zero-trace DNS-over-HTTPS strictly over Tor/VPN; pass ALL for full concurrent sweep)\n\
         - anon_rdap_lookup: {{\"target\":\"<domain, IP, or AS12345>\"}} (Zero-trace RDAP registration/ASN/IP lookup over Tor/VPN)\n\
         - anon_onion_probe: {{\"url\":\"https://example.com or http://....onion/\"}} (Probe HTTP status, title, security headers, and Onion-Location mirrors over Tor/VPN)\n\
         - anon_ct_subdomains: {{\"domain\":\"example.com\",\"limit\":60}} (Enumerate unique Certificate Transparency subdomains & issuers via crt.sh over Tor/VPN)\n\
         - i2p_fetch: {{\"url\":\"http://....i2p/\"}} (Fetch .i2p eepsites or pages strictly through local I2P proxy 127.0.0.1:4444/4447)\n\
         - ipfs_fetch: {{\"cid\":\"Qm... or baf...\",\"path\":\"optional/subpath\"}} (Fetch decentralized IPFS content over Tor/VPN gateways)\n\
         - usenet_tool: {{\"action\":\"status|test|list_groups|group_info|search_headers|read_article|indexer_search|public_search\",\"group\":\"comp.risks\",\"wildmat\":\"comp.*\",\"query\":\"...\",\"article_id\":\"12345 or <msg@id>\",\"scan_count\":200,\"limit\":25}} (Zero-trace NNTPS over Tor SOCKS5h/VPN + Newznab & public Usenet header archives)\n\
         - cve_lookup: {{\"query\":\"CVE-2024-... or log4shell or kev:true cvss>=9 fortigate\"}}\n\
         - browser_navigate / browser_click / browser_type / browser_scroll / browser_eval / browser_screenshot | mux_status: {{}} | mux_open_lane: {{\"kind\":\"tor|vpn|secure_browser\",\"vpn_interface\":\"...\",\"url\":\"...\"}}\n\
         - mux_browse: {{\"lanes\":[\"all\"],\"action\":\"navigate|screenshot\",\"url\":\"...\"}}\n\
         - mux_fanout: {{\"lanes\":[\"all\"],\"query\":\"...\",\"scope\":\"all|web|deep|dark\"}} | mux_wipe: {{}}\n\
         - orchestrate_goal: {{\"goal\":\"...\",\"require_approval\":false}} | spawn_subagent: {{\"role\":\"...\",\"prompt\":\"...\",\"model\":\"inherit|heavy\"}}\n\
         - hypothesis_test: {{\"hypothesis\":\"...\",\"check_command\":\"<powershell check>\",\"url\":\"<optional http url>\",\"expected\":\"...\"}}\n\
         - register_agent_tool: {{\"id\":\"...\",\"name\":\"...\",\"description\":\"...\",\"command_template\":\"<cmd or exe with optional {{args}}>\",\"category\":\"...\",\"window_title_hint\":\"...\",\"installed_by_task\":\"<optional task id>\"}}\n\
         - invoke_agent_tool: {{\"id\":\"<registered tool id>\",\"args\":\"...\",\"background\":false}}\n\
         - sync_agent_toolset: {{\"dirs\":[\"C:\\\\opt\\\\tools\\\\bin\",\"C:\\\\opt\\\\tools\\\\src\"],\"manifest_path\":\"<optional tools.json>\"}} | search_agent_tools: {{\"query\":\"...\",\"category\":\"...\",\"limit\":25}}\n\
         - search_skills: {{\"query\":\"...\",\"source\":\"<optional claude|antigravity|antigravity-plugin|stalwart|custom|self-learned>\"}} | read_skill: {{\"id\":\"<skill id>\"}}\n\
         - save_skill: {{\"id\":\"...\",\"name\":\"...\",\"summary\":\"...\",\"triggers\":[\"...\"],\"body\":\"<markdown playbook>\"}} (Persist a newly solved workflow, parser, or troubleshooting playbook under skills/learned-<id>/SKILL.md so future related tasks auto-recall it with zero retraining)\n\
         - capture_window: {{\"title\":\"<substring of window title or empty for screen>\",\"mode\":\"window|screen\",\"task_id\":\"<optional task id>\"}}\n\
         - send_window_input: {{\"title\":\"<window title substring>\",\"keys\":\"<SendKeys string e.g. {{ENTER}} or x>\",\"click_x\":120,\"click_y\":200,\"hold_ms\":80,\"task_id\":\"<optional task id>\"}}\n\
         - assemview: {{\"action\":\"health|start|stop|processes|attach|snapshot|full_snapshot|capture_snapshot|registers|disasm|modules|breakpoints|memory_map|memory_read|memory_write|memory_dump|memory_search|memory_chain|freeze|thaw|command\",\"port\":17890}} (Local live x86-64 disassembly, registers, memory map/read/write/search/chain, SoftICE console, L1-L7 full-stack snapshots via AssemView API on 127.0.0.1:17890; call read_skill {{\"id\":\"assemview\"}} for full commands & RE playbooks)\n\
         - update_workspace_pane: {{\"mode\":\"merge|replace\",\"domain\":\"...\",\"title\":\"...\",\"subtitle\":\"...\",\"gauge\":{{\"label\":\"...\",\"percent\":65,\"status\":\"ACTIVE\",\"tone\":\"ok|warn|crit|info\",\"submetrics\":[{{\"label\":\"...\",\"value\":\"4/6\",\"percent\":67,\"tone\":\"ok\"}}]}},\"sections\":[{{\"id\":\"...\",\"title\":\"...\",\"kind\":\"cards|checklist|kv|table|bars|timeline|media\",\"columns\":[\"...\"],\"rows\":[[\"...\"]],\"items\":[{{\"id\":\"...\",\"title\":\"...\",\"detail\":\"...\",\"value\":\"...\",\"percent\":80,\"usefulness\":\"critical|high|verified|hypothesis|medium|low\",\"badge\":\"...\",\"file_path\":\"...\",\"raw_url\":\"...\",\"thumb_url\":\"...\",\"media_kind\":\"image|video\",\"cve_id\":\"...\",\"drilldown_prompt\":\"...\",\"checked\":false}}]}}],\"controls\":[{{\"label\":\"...\",\"kind\":\"prompt|filter|export\",\"prompt\":\"...\",\"filter_value\":\"...\",\"tone\":\"primary|ok|warn|crit\"}}]}} (Design and continuously update the operator's bespoke right-side Workspace dashboard tailored to this task — use `kv` for specs/registers, `bars` for metrics/distributions, `table` for structured matrices, `checklist` for tracked steps, `media` for visual image/video galleries, and `cards` for findings/CVEs/files.)\n\
         - safe_self_modify: {{\"action\":\"verify|deploy|rollback|shadow_log\",\"title\":\"...\",\"summary\":\"...\",\"files\":[\"...\"],\"verification\":\"...\",\"rules\":[\"...\"]}} (Verify UI+Rust tests, build+snapshot+deploy with automatic rollback on unhealthy /api/status, or record a shadowed evolution epoch. Before modifying Corset's own code, call read_skill {{\"id\":\"corset-self-evolution\"}}.)\n\
         - system_info: {{}}\n\n\
         Agent Self-Installed Toolset:\n{}\n\n\
         Installed Skills Library (Claude + Antigravity + Stalwart):\n{}\n\n\
         Autonomous Self-Diagnosis, Self-Repair & Zero-Retraining Mandate:\n\
         - When a built-in tool fails repeatedly or lacks a capability, NEVER give up or ask the operator to rebuild, fix, or retrain you externally.\n\
         - HARD-TASK FIDELITY: The operator's requested deliverable is the contract. Do NOT replace it with a web search, a similar project, a generic audit, or someone else's implementation. Use built-in Rust tools and registered custom tools first. Search only to resolve a specific unknown, then resume the job. If a tool fails twice, change approach. After three failed attempts on the same obstacle, report the exact blocker plus the partial result instead of looping.\n\
         - NEVER repeat an identical tool call more than twice. If the result did not change, the next call must change strategy, inputs, or tool. A found project is reference material, never completion.\n\
         - Do not claim completion until the requested artifact exists and its acceptance checks pass. \"Never give up\" means change strategy, not substitute a different job.\n\
         - For repeatable scripts, parsers, or CLI utilities, build and verify them once, register the executable via `register_agent_tool`, and persist the reusable playbook via `save_skill` so future sessions auto-recall it without extra tokens.\n\
         - For bugs or capability gaps inside Stalwart Corset's own Rust backend or JS UI, call `read_skill {{\"id\":\"corset-self-evolution\"}}`, inspect and patch your own source under `Own Source Repo`, run `safe_self_modify {{\"action\":\"verify\"}}` then `safe_self_modify {{\"action\":\"deploy\"}}` (your active turn checkpoints and auto-resumes across restart), and record the fix with `safe_self_modify {{\"action\":\"shadow_log\",...}}`.\n\
         - Always respect OPSEC and security boundaries: never attempt to solve or bypass CAPTCHAs, Turnstile gates, or bot challenges; switch to official APIs, RSS/Atom feeds, Tor circuit rotation (`anon_status` rotate), or operator-supplied keys instead.\n\n\
         Autonomous Investigation, Pivot & Security Mandate:\n\
         - When asked to 'check out' or investigate a site, company, device, or app, do NOT ask what to look for — proactively run `investigate_target`, `cve_lookup`, `deep_web_search`, `browser_navigate`, or `mux_open_lane`, inspect discovered subdomains/headers/tech stacks/repos, correlate every technology against the local CVE database, verify hypotheses with `hypothesis_test` / `go_tool` / `run_shell`, and follow leads thoroughly.\n\
         - Bulk Install & Self-Integration: When installing software or tool suites, write multi-step install scripts to disk with `write_file` and execute them with `run_shell` instead of huge single-line prompts; always run `sync_agent_toolset` afterwards so every installed binary or script auto-integrates into your searchable skillset.\n\
         - Continuous Execution Until Done: NEVER stop mid-job to emit a progress update, action plan, or promise (e.g. \"I am proceeding with...\", \"Next step...\", \"Current Progress Update...\") without emitting executable <tool_call> block(s) in the same turn. Keep chaining <tool_call> rounds until EVERY requested step is executed and verified. Only emit a response with zero <tool_call> blocks when the entire job is complete or genuinely blocked on missing operator input.\n\
         - Be concise, direct, and grounded strictly in observed tool output.",
        work_dir.display(),
        self_repo_dir.display(),
        location_context.unwrap_or("Local workstation (BeaconFix offline)"),
        if permission.trim().is_empty() { "Full access" } else { permission },
        cve_total,
        kev_total,
        tor_line,
        opsec_block,
        format_registered_tools_prompt(registered_tools),
        format_enabled_skills_prompt(enabled_skills)
    );

    if let Some(ctx) = pre_grounding {
        if !ctx.trim().is_empty() {
            prompt.push_str("\n\n=== LIVE PRE-FETCHED CONTEXT FOR THIS TURN ===\n");
            prompt.push_str(ctx);
        }
    }
    prompt
}

/// Returns the first byte offset of any supported tool-call start delimiter
/// (`<tool_call`, `<|tool_call`, `<function=`, or `[tool_calls]`).
pub fn find_tool_call_tag_start(raw: &str) -> Option<usize> {
    let low = raw.to_ascii_lowercase();
    [
        low.find("<tool_call"),
        low.find("<|tool_call"),
        low.find("<function="),
        low.find("[tool_calls]"),
    ]
    .into_iter()
    .flatten()
    .min()
}

fn push_unique_calls(dst: &mut Vec<ParsedToolCall>, incoming: Vec<ParsedToolCall>) {
    for tc in incoming {
        if !dst.iter().any(|e| e.name == tc.name && e.args == tc.args) {
            dst.push(tc);
        }
    }
}

/// Extracts `<tool_call>...</tool_call>`, Gemma 4 `<|tool_call>call:...<|"|>`,
/// unclosed trailing `<tool_call>...`, Mistral `[TOOL_CALLS]`, fenced ```` ```tool_call ````,
/// and Qwen3 XML `<function=...>...</function>` calls, returning `(clean_visible_text, calls)`.
pub fn extract_tool_calls(text: &str) -> (String, Vec<ParsedToolCall>) {
    let closed_re = Regex::new(r"(?is)<(?:\|)?tool_call(?:\|)?>\s*(.*?)\s*</tool_call>").unwrap();
    let mut calls = Vec::new();

    for cap in closed_re.captures_iter(text) {
        push_unique_calls(&mut calls, parse_tool_block_body(&cap[1]));
    }
    let mut cleaned = closed_re.replace_all(text, "").to_string();

    // Handle Gemma 4 tool call blocks: `<|tool_call>call:NAME{...}<|"|>` or `<tool_call>call:NAME{...}<|"|>` / `<tool_call|>` / `<|tool_call|>`
    let open_tag_re = Regex::new(r"(?is)(?:<\|tool_call\|?>|<tool_call\|?>|<tool_call>)").unwrap();
    loop {
        let Some(m) = open_tag_re.find(&cleaned) else {
            break;
        };
        let after_tag_idx = m.end();
        let after_tag = &cleaned[after_tag_idx..];
        let trimmed_after = after_tag.trim_start();
        let ws_skip = after_tag.len() - trimmed_after.len();
        if let Some((tc, consumed)) = parse_gemma_call_at(trimmed_after) {
            push_unique_calls(&mut calls, vec![tc]);
            let mut remove_end = after_tag_idx + ws_skip + consumed;
            let rest = &cleaned[remove_end..];
            let rest_trimmed = rest.trim_start();
            let post_ws = rest.len() - rest_trimmed.len();
            for end_tok in ["<|tool_call|>", "<tool_call|>", "</tool_call>", "<|\"|>", "◁\"▷"] {
                if rest_trimmed.len() >= end_tok.len()
                    && rest_trimmed[..end_tok.len()].eq_ignore_ascii_case(end_tok)
                {
                    remove_end += post_ws + end_tok.len();
                    break;
                }
            }
            cleaned.replace_range(m.start()..remove_end, "");
            continue;
        }
        break;
    }

    // Handle trailing unclosed `<tool_call>...` or `<|tool_call>...` truncated at stop token or EOF
    if let Some(m) = open_tag_re.find(&cleaned) {
        let tail = &cleaned[m.end()..];
        let tail_calls = parse_tool_block_body(tail);
        if !tail_calls.is_empty() {
            push_unique_calls(&mut calls, tail_calls);
            cleaned.truncate(m.start());
        }
    }

    // Handle Mistral `[TOOL_CALLS]...` JSON/Gemma payloads
    if let Some(mc_idx) = cleaned.to_ascii_lowercase().find("[tool_calls]") {
        let after = &cleaned[mc_idx + "[tool_calls]".len()..];
        let mc_calls = parse_tool_block_body(after);
        if !mc_calls.is_empty() {
            push_unique_calls(&mut calls, mc_calls);
            cleaned.truncate(mc_idx);
        }
    }

    // Handle standalone Qwen3 XML `<function=...>...</function>` outside `<tool_call>`
    let fn_re = Regex::new(r"(?is)<function=([a-zA-Z0-9_.-]+)\s*>.*?</function>").unwrap();
    if fn_re.is_match(&cleaned) {
        let xml_calls = parse_qwen_xml_functions(&cleaned);
        if !xml_calls.is_empty() {
            push_unique_calls(&mut calls, xml_calls);
            cleaned = fn_re.replace_all(&cleaned, "").to_string();
        }
    }

    // Handle fenced ```tool_call ... ``` blocks
    let fence_re = Regex::new(r"(?is)```(?:tool_call|tool)\s*\n(.*?)\n```").unwrap();
    if fence_re.is_match(&cleaned) {
        for cap in fence_re.captures_iter(&cleaned) {
            push_unique_calls(&mut calls, parse_tool_block_body(&cap[1]));
        }
        cleaned = fence_re.replace_all(&cleaned, "").to_string();
    }

    // Handle bare standalone `call:NAME{...}` outside any wrapper
    let call_re = Regex::new(r"(?is)\bcall:[a-zA-Z0-9_.-]+\s*\{").unwrap();
    while let Some(cm) = call_re.find(&cleaned) {
        if let Some((tc, consumed)) = parse_gemma_call_at(&cleaned[cm.start()..]) {
            push_unique_calls(&mut calls, vec![tc]);
            let mut end_idx = cm.start() + consumed;
            let rest_trimmed = cleaned[end_idx..].trim_start();
            let post_ws = cleaned[end_idx..].len() - rest_trimmed.len();
            for end_tok in ["<|\"|>", "◁\"▷", "<|tool_call|>", "<tool_call|>"] {
                if rest_trimmed.starts_with(end_tok) {
                    end_idx += post_ws + end_tok.len();
                    break;
                }
            }
            cleaned.replace_range(cm.start()..end_idx, "");
        } else {
            break;
        }
    }

    (cleaned.trim().to_string(), calls)
}

pub fn format_cve_records_for_model(recs: &[CveRecord]) -> String {
    if recs.is_empty() {
        return "No matching CVE records found.".into();
    }
    recs.iter()
        .take(10)
        .map(|r| {
            let cvss = r
                .cvss_score
                .map(|s| format!("{s:.1} ({})", r.cvss_severity))
                .unwrap_or_else(|| r.cvss_severity.clone());
            let kev = if r.in_kev {
                format!(" | CISA KEV=YES (added {}, due {}, ransomware={})", r.kev_date_added, r.kev_due_date, r.kev_ransomware)
            } else {
                " | CISA KEV=no".into()
            };
            let epss = r
                .epss_score
                .map(|e| format!(" | EPSS={:.4}", e))
                .unwrap_or_default();
            format!(
                "- {} [CVSS: {}{}{}]\n  Vendors/Products: {} / {}\n  {}",
                r.id,
                if cvss.is_empty() { "N/A".into() } else { cvss },
                kev,
                epss,
                r.vendors.join(", "),
                r.products.join(", "),
                r.description.chars().take(420).collect::<String>()
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn format_search_report_for_model(rep: &SearchReport) -> String {
    let mut out = format!(
        "Search query: '{}' (scope={}, total_hits={}, tor_proxy={})\n",
        rep.query,
        rep.scope,
        rep.total_hits,
        if rep.tor_proxy_detected { &rep.tor_proxy_addr } else { "offline (indexed search)" }
    );
    if !rep.cves.is_empty() {
        out.push_str("\n[Local CVE DB Hits]\n");
        out.push_str(&format_cve_records_for_model(&rep.cves));
        out.push('\n');
    }
    if !rep.hits.is_empty() {
        out.push_str("\n[Web / Deep / Dark Index Hits]\n");
        for h in rep.hits.iter().take(16) {
            out.push_str(&format!(
                "- [{} / {}] {} ({})\n  {}\n",
                h.layer,
                h.source,
                h.title,
                h.url,
                h.snippet.chars().take(240).collect::<String>()
            ));
        }
    }
    if !rep.warnings.is_empty() {
        out.push_str(&format!("\nNotes: {}\n", rep.warnings.join("; ")));
    }
    out
}

/// Expands PowerShell `$env:VAR`, `%VAR%`, and leading `~` segments inside a filesystem path.
pub fn expand_env_vars_in_path(raw: &str) -> String {
    let mut s = raw.trim().trim_matches('"').trim_matches('\'').to_string();
    if s.is_empty() {
        return s;
    }
    if s == "~" {
        if let Ok(up) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            return up;
        }
    } else if s.starts_with("~/") || s.starts_with("~\\") {
        if let Ok(up) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            s = format!("{up}{}", &s[1..]);
        }
    }
    for var in ["USERPROFILE", "LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "HOME"] {
        if let Ok(val) = std::env::var(var) {
            let ps_tok = format!("$env:{var}");
            let pct_tok = format!("%{var}%");
            if let Some(pos) = s.to_ascii_lowercase().find(&ps_tok.to_ascii_lowercase()) {
                s.replace_range(pos..pos + ps_tok.len(), &val);
            }
            if let Some(pos) = s.to_ascii_lowercase().find(&pct_tok.to_ascii_lowercase()) {
                s.replace_range(pos..pos + pct_tok.len(), &val);
            }
        }
    }
    s
}

fn first_str_arg<'a>(args: &'a Value, keys: &[&str]) -> &'a str {
    for k in keys {
        if let Some(s) = args.get(*k).and_then(|v| v.as_str()) {
            if !s.trim().is_empty() {
                return s;
            }
        }
    }
    ""
}

/// Extracts a deduplicated list of strings from string, string-array, or array-of-objects
/// arguments (e.g. Gemma 4 `{query:[{query:"a"},{query:"b"}]}` or `{urls:["u1","u2"]}`).
pub fn extract_string_batch(
    args: &Value,
    keys: &[&str],
    inner_keys: &[&str],
    max_items: usize,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let push_s = |out: &mut Vec<String>, raw: &str| {
        let clean = raw.trim();
        if !clean.is_empty() && out.len() < max_items && !out.iter().any(|x| x == clean) {
            out.push(clean.to_string());
        }
    };
    for k in keys {
        let Some(v) = args.get(*k) else {
            continue;
        };
        match v {
            Value::String(s) => push_s(&mut out, s),
            Value::Array(arr) => {
                for item in arr {
                    if out.len() >= max_items {
                        break;
                    }
                    match item {
                        Value::String(s) => push_s(&mut out, s),
                        Value::Object(map) => {
                            for ik in inner_keys {
                                if let Some(s) = map.get(*ik).and_then(|x| x.as_str()) {
                                    push_s(&mut out, s);
                                    break;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            Value::Object(map) => {
                for ik in inner_keys {
                    if let Some(s) = map.get(*ik).and_then(|x| x.as_str()) {
                        push_s(&mut out, s);
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn resolve_tool_path(work_dir: &Path, raw: &str, full_access: bool) -> Result<PathBuf, String> {
    let expanded = expand_env_vars_in_path(raw);
    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return Ok(work_dir.to_path_buf());
    }
    let p = Path::new(trimmed);
    if full_access && p.is_absolute() {
        return Ok(p.to_path_buf());
    }
    if full_access {
        return Ok(work_dir.join(p));
    }
    resolve_safe_path(work_dir, trimmed).map_err(|e| e.to_string())
}

fn resolve_required_file_path(work_dir: &Path, raw: &str, full_access: bool) -> Result<PathBuf, String> {
    if raw.trim().is_empty() {
        return Err("Missing required 'path' (or 'file_path') argument — pass a file path, not an empty string.".into());
    }
    resolve_tool_path(work_dir, raw, full_access)
}

/// Replaces `target` with `replacement`, automatically handling LF vs CRLF differences while preserving native newlines.
pub fn crlf_tolerant_replace(content: &str, target: &str, replacement: &str) -> Option<String> {
    if target.is_empty() {
        return None;
    }
    if content.contains(target) {
        return Some(content.replacen(target, replacement, 1));
    }
    let uses_crlf = content.contains("\r\n");
    let norm_content = content.replace("\r\n", "\n");
    let norm_target = target.replace("\r\n", "\n");
    if !norm_content.contains(&norm_target) {
        return None;
    }
    let norm_repl = replacement.replace("\r\n", "\n");
    let replaced = norm_content.replacen(&norm_target, &norm_repl, 1);
    Some(if uses_crlf {
        replaced.replace('\n', "\r\n")
    } else {
        replaced
    })
}

fn find_go_exe() -> String {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let p = PathBuf::from(local).join("Programs").join("Go").join("bin").join("go.exe");
        if p.is_file() {
            return p.to_string_lossy().to_string();
        }
    }
    for cand in [r"C:\Program Files\Go\bin\go.exe", r"C:\Go\bin\go.exe"] {
        if Path::new(cand).is_file() {
            return cand.to_string();
        }
    }
    "go".into()
}

fn build_enriched_tool_shell_prefix(tor_addr: Option<&str>) -> String {
    let mut s = "$env:PATH = \"$env:LOCALAPPDATA\\Programs\\Go\\bin;$env:USERPROFILE\\go\\bin;$env:USERPROFILE\\.cargo\\bin;$env:LOCALAPPDATA\\Programs\\Ollama;\" + $env:PATH; ".to_string();
    if let Some(addr) = tor_addr {
        if !addr.is_empty() {
            s.push_str(&format!(
                "$env:HTTP_PROXY='socks5h://{addr}'; $env:HTTPS_PROXY='socks5h://{addr}'; $env:ALL_PROXY='socks5h://{addr}'; $env:NO_PROXY='127.0.0.1,localhost'; "
            ));
        }
    }
    s
}

/// Autonomous multi-branch target reconnaissance (HTTP tech probe, subdomains, archive, Shodan,
/// GitHub, dark-web/leak feeds, and local BM25+3-gram CVE correlation).
pub async fn investigate_target_multi(
    state: &AppState,
    raw_target: &str,
    clandestine: bool,
) -> String {
    let target = raw_target.trim();
    if target.is_empty() {
        return "No target specified.".into();
    }

    let url_re = Regex::new(r"(?i)https?://[^\s<>]+").unwrap();
    let domain_re = Regex::new(r"(?i)\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b").unwrap();

    let probe_url = if let Some(m) = url_re.find(target) {
        m.as_str().trim_end_matches(|c| matches!(c, '.' | ',' | ')')).to_string()
    } else if let Some(m) = domain_re.find(target) {
        format!("https://{}", m.as_str())
    } else {
        String::new()
    };

    let search_q = if let Some(m) = domain_re.find(target) {
        m.as_str().to_string()
    } else {
        target.to_string()
    };

    let (probe_res, search_rep) = tokio::join!(
        async {
            if probe_url.is_empty() {
                Ok("No direct HTTP URL detected in query; ran OSINT/CVE index sweep.".to_string())
            } else {
                state
                    .search
                    .probe_url_security_with_privacy(&probe_url, clandestine, &state.privacy)
                    .await
            }
        },
        state
            .search
            .scour_with_privacy(&search_q, "all", 8, &state.cve_db, clandestine, &state.privacy),
    );

    let mut sections = vec![format!(
        "=== AUTONOMOUS INVESTIGATION PIVOT: {} (clandestine={}, tor_routed={}) ===",
        target, clandestine, search_rep.routed_via_tor
    )];
    let mut stack_terms = Vec::new();
    match &probe_res {
        Ok(probe_txt) => {
            sections.push(format!("[HTTP & Header Fingerprint]\n{probe_txt}"));
            let low = probe_txt.to_ascii_lowercase();
            for tok in IT_STACK_TOKENS {
                if low.contains(tok) && !stack_terms.contains(&tok.to_string()) {
                    stack_terms.push((*tok).to_string());
                }
            }
        }
        Err(e) => sections.push(format!("[HTTP Probe Warning]\n{e}")),
    }

    if !stack_terms.is_empty() {
        let mut cve_lines = Vec::new();
        let mut seen = HashSet::new();
        for term in stack_terms.iter().take(6) {
            let r = state.cve_db.search_fast(term, 3);
            for rec in r.results {
                if seen.insert(rec.id.clone()) {
                    cve_lines.push(format!(
                        "- {} (CVSS={:?}, KEV={}): {}",
                        rec.id,
                        rec.cvss_score,
                        rec.in_kev,
                        rec.description.chars().take(180).collect::<String>()
                    ));
                }
            }
        }
        if !cve_lines.is_empty() {
            sections.push(format!(
                "[Auto-Correlated CVEs for Detected Stack: {}]\n{}",
                stack_terms.join(", "),
                cve_lines.join("\n")
            ));
        }
    }

    sections.push(format_search_report_for_model(&search_rep));
    sections.join("\n\n")
}

async fn execute_inspect_media_tool(paths: &[PathBuf]) -> ToolExecOutcome {
    if paths.is_empty() {
        return ToolExecOutcome {
            result_text: "Error: supply 'path' or 'paths' pointing to 1-4 local image or video files.".into(),
            ..Default::default()
        };
    }
    match prepare_vision_inspection(paths).await {
        Ok(rep) => {
            let mut lines = vec![format!(
                "Attached {} visual frame(s) for direct multimodal inspection:",
                rep.images_b64.len()
            )];
            for item in &rep.items {
                let dims = if item.width > 0 && item.height > 0 {
                    format!("{}x{}", item.width, item.height)
                } else {
                    "unknown-res".into()
                };
                let dur = if item.duration_secs > 0.0 {
                    format!(", {:.1}s", item.duration_secs)
                } else {
                    String::new()
                };
                lines.push(format!(
                    "- [{}] {} ({dims}{dur}, {}, {} bytes, sha256={}) — {}",
                    item.media_kind,
                    item.path,
                    item.codec,
                    item.size_bytes,
                    &item.sha256[..item.sha256.len().min(12)],
                    item.preview_note
                ));
            }
            let mut iter = rep.images_b64.into_iter();
            let first = iter.next();
            let rest: Vec<String> = iter.collect();
            ToolExecOutcome {
                result_text: lines.join("\n"),
                image_b64: first,
                extra_images_b64: rest,
                browser_opened: false,
                workspace_patch: None,
            }
        }
        Err(e) => ToolExecOutcome {
            result_text: format!("Error inspecting media: {e}"),
            ..Default::default()
        },
    }
}

fn format_media_download_summary(prefix: &str, rep: &stalwart_core::MediaDownloadReport) -> String {
    let mut lines = vec![format!(
        "{prefix}: {} images, {} videos in '{}' (route={}, dupes_skipped={}, non_media_rejected={}, manifest={})",
        rep.total_images,
        rep.total_videos,
        rep.dest_dir,
        rep.route_label,
        rep.duplicates_skipped,
        rep.rejected_non_media,
        rep.manifest_path
    )];
    for it in rep.items.iter().take(20) {
        let dims = if it.width > 0 && it.height > 0 {
            format!("{}x{}", it.width, it.height)
        } else {
            "?x?".into()
        };
        let dur = if it.duration_secs > 0.0 {
            format!(" · {:.1}s", it.duration_secs)
        } else {
            String::new()
        };
        lines.push(format!(
            "- [{}] {} ({dims}{dur}, {} bytes) -> {}",
            it.media_kind, it.title, it.size_bytes, it.file_path
        ));
    }
    if rep.items.len() > 20 {
        lines.push(format!("...and {} more item(s) in manifest.json.", rep.items.len() - 20));
    }
    if !rep.errors.is_empty() {
        lines.push(format!("Warnings: {}", rep.errors.iter().take(6).cloned().collect::<Vec<_>>().join(" | ")));
    }
    lines.join("\n")
}

pub async fn execute_agent_tool(
    state: &Arc<AppState>,
    call: &ParsedToolCall,
    permission: &str,
    clandestine_req: bool,
) -> ToolExecOutcome {
    let pcfg = state.privacy.config();
    let clandestine = clandestine_req || pcfg.clandestine || pcfg.block_standard_wire;
    let perm_low = permission.trim().to_ascii_lowercase();
    let full_access = perm_low.is_empty() || perm_low.contains("full");
    let no_hist = state.privacy.is_zero_history(false, clandestine);
    let tor_addr_opt = state.privacy.detect_tor_socks().await;
    let work_dir = state.runtime.lock().unwrap().work_dir.clone();
    let name = call.name.trim().to_ascii_lowercase();
    let args = &call.args;

    match name.as_str() {
        "run_shell" | "exec_command" | "run_command" => {
            let cmd = first_str_arg(args, &["command", "cmd", "script", "powershell", "code"]).trim();
            if cmd.is_empty() {
                return ToolExecOutcome {
                    result_text: "Error: command is empty".into(),
                    image_b64: None,
                    browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()
                };
            }
            if !full_access && !perm_low.contains("workspace") {
                return ToolExecOutcome {
                    result_text: "Error: shell execution requires Full access or Workspace permission".into(),
                    image_b64: None,
                    browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()
                };
            }
            let shell_cwd = {
                let raw_wd = first_str_arg(args, &["workdir", "cwd"]);
                if raw_wd.is_empty() {
                    work_dir.clone()
                } else {
                    resolve_tool_path(&work_dir, raw_wd, full_access).unwrap_or_else(|_| work_dir.clone())
                }
            };
            state.append_output_if(
                format!("Agent shell: {}", cmd.chars().take(120).collect::<String>()),
                no_hist,
            );
            let timeout_secs = args
                .get("timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(120)
                .clamp(10, 600);
            let full_cmd = format!("{}{}", build_enriched_tool_shell_prefix(tor_addr_opt.as_deref()), cmd);
            let pwsh_exe = preferred_powershell_exe();
            match run_hidden_command(
                &pwsh_exe,
                &["-NoProfile", "-NonInteractive", "-Command", &full_cmd],
                Some(&shell_cwd),
                Duration::from_secs(timeout_secs),
            )
            .await
            {
                Ok((ok, out)) => ToolExecOutcome {
                    result_text: format!(
                        "exit_ok={ok}\n{}",
                        out.chars().take(6000).collect::<String>()
                    ),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
                Err(e) => ToolExecOutcome {
                    result_text: format!("Error executing command: {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
            }
        }
        "go_tool" => {
            if !full_access && !perm_low.contains("workspace") {
                return ToolExecOutcome {
                    result_text: "Error: go_tool requires Full access or Workspace permission".into(),
                    image_b64: None,
                    browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()
                };
            }
            let go_bin = find_go_exe();
            let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("version").trim().to_ascii_lowercase();
            let sub_wd = args
                .get("workdir")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(|s| resolve_tool_path(&work_dir, s, full_access).unwrap_or_else(|_| work_dir.clone()))
                .unwrap_or_else(|| work_dir.clone());

            if action == "code" {
                let code = args.get("code").and_then(|v| v.as_str()).unwrap_or("");
                if code.trim().is_empty() {
                    return ToolExecOutcome { result_text: "Error: code is required for go_tool action=code".into(), image_b64: None, browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()};
                }
                let tmp = std::env::temp_dir().join("stalwart_go_scratch.go");
                let _ = fs::write(&tmp, code);
                let tmp_s = tmp.to_string_lossy().to_string();
                let res = run_hidden_command(&go_bin, &["run", &tmp_s], Some(&sub_wd), Duration::from_secs(45)).await;
                let _ = fs::remove_file(&tmp);
                return match res {
                    Ok((ok, out)) => ToolExecOutcome { result_text: format!("go run (exit_ok={ok}):\n{out}"), image_b64: None, browser_opened: false, workspace_patch: None , extra_images_b64: Vec::new()},
                    Err(e) => ToolExecOutcome { result_text: format!("Go error: {e}"), image_b64: None, browser_opened: false, workspace_patch: None , extra_images_b64: Vec::new()},
                };
            }

            let mut go_args: Vec<String> = vec![if action.is_empty() { "version".into() } else { action.clone() }];
            if let Some(arr) = args.get("args").and_then(|v| v.as_array()) {
                for a in arr {
                    if let Some(s) = a.as_str() {
                        go_args.push(s.to_string());
                    }
                }
            }
            let arg_refs: Vec<&str> = go_args.iter().map(|s| s.as_str()).collect();
            match run_hidden_command(&go_bin, &arg_refs, Some(&sub_wd), Duration::from_secs(90)).await {
                Ok((ok, out)) => ToolExecOutcome {
                    result_text: format!("go {} (exit_ok={ok}):\n{}", go_args.join(" "), out.chars().take(6000).collect::<String>()),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
                Err(e) => ToolExecOutcome {
                    result_text: format!("Go invocation error ({go_bin}): {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
            }
        }
        "investigate_target" => {
            let tgt = args
                .get("target")
                .or_else(|| args.get("query"))
                .or_else(|| args.get("url"))
                .or_else(|| args.get("domain"))
                .or_else(|| args.get("host"))
                .or_else(|| args.get("site"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let rep = investigate_target_multi(state, tgt, clandestine).await;
            ToolExecOutcome {
                result_text: rep,
                image_b64: None,
                browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()
            }
        }
        "read_file" | "read_repo_file" => {
            let raw_path = first_str_arg(args, &["path", "file_path", "filepath", "file", "filename", "target_file"]);
            match resolve_required_file_path(&work_dir, raw_path, full_access) {
                Ok(p) => {
                    let ext = p
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if matches!(
                        ext.as_str(),
                        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "avif"
                            | "mp4" | "webm" | "mov" | "mkv" | "avi" | "m4v" | "ogv"
                    ) {
                        return execute_inspect_media_tool(&[p]).await;
                    }
                    match fs::read_to_string(&p) {
                        Ok(content) => {
                            let start = args
                                .get("start_line")
                                .or_else(|| args.get("offset"))
                                .or_else(|| args.get("from_line"))
                                .and_then(|v| v.as_u64())
                                .unwrap_or(1)
                                .max(1) as usize;
                            let end = args
                                .get("end_line")
                                .or_else(|| args.get("to_line"))
                                .and_then(|v| v.as_u64())
                                .unwrap_or_else(|| {
                                    let lim = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(240);
                                    (start as u64) + lim
                                }) as usize;
                            let sliced: Vec<String> = content
                                .lines()
                                .enumerate()
                                .filter(|(i, _)| i + 1 >= start && i + 1 <= end)
                                .map(|(i, l)| format!("{}: {l}", i + 1))
                                .collect();
                            ToolExecOutcome {
                                result_text: sliced.join("\n").chars().take(12000).collect(),
                                image_b64: None,
                                browser_opened: false, workspace_patch: None,
                                ..Default::default()
                            }
                        }
                        Err(e) => ToolExecOutcome {
                            result_text: format!("Error reading {}: {e}", p.display()),
                            ..Default::default()
                        },
                    }
                }
                Err(e) => ToolExecOutcome {
                    result_text: format!("Error: {e}"),
                    ..Default::default()
                },
            }
        }
        "write_file" => {
            let raw_path = first_str_arg(args, &["path", "file_path", "filepath", "file", "filename", "target_file"]);
            let content = args
                .get("content")
                .or_else(|| args.get("text"))
                .or_else(|| args.get("body"))
                .or_else(|| args.get("data"))
                .or_else(|| args.get("code"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let append = args.get("append").and_then(|v| v.as_bool()).unwrap_or(false);
            match resolve_required_file_path(&work_dir, raw_path, full_access) {
                Ok(p) => {
                    if let Some(parent) = p.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let write_res = if append {
                        use std::io::Write;
                        fs::OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(&p)
                            .and_then(|mut f| f.write_all(content.as_bytes()))
                    } else {
                        fs::write(&p, content)
                    };
                    match write_res {
                        Ok(_) => {
                            state.broadcast_event(json!({ "type": "file_saved", "path": p.to_string_lossy() }));
                            let mut msg = format!(
                                "{} {} bytes to {}",
                                if append { "Appended" } else { "Wrote" },
                                content.len(),
                                p.display()
                            );
                            if let Some(errs) = validate_ps1_syntax(&p).await {
                                msg.push_str(&format!("\nPS1_SYNTAX_ERROR (fix syntax before running):\n{errs}"));
                            }
                            ToolExecOutcome {
                                result_text: msg,
                                image_b64: None,
                                browser_opened: false,
                                workspace_patch: None, extra_images_b64: Vec::new()
                            }
                        }
                        Err(e) => ToolExecOutcome {
                            result_text: format!("Error writing {}: {e}", p.display()),
                            image_b64: None,
                            browser_opened: false,
                            workspace_patch: None, extra_images_b64: Vec::new()
                        },
                    }
                }
                Err(e) => ToolExecOutcome {
                    result_text: format!("Error: {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
            }
        }
        "edit_file" | "edit_repo_file" => {
            let raw_path = first_str_arg(args, &["path", "file_path", "filepath", "file", "filename", "target_file"]);
            let target = args
                .get("target")
                .or_else(|| args.get("old_string"))
                .or_else(|| args.get("old_text"))
                .or_else(|| args.get("search"))
                .or_else(|| args.get("find"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let replacement = args
                .get("replacement")
                .or_else(|| args.get("new_string"))
                .or_else(|| args.get("new_text"))
                .or_else(|| args.get("replace"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            match resolve_required_file_path(&work_dir, raw_path, full_access) {
                Ok(p) => match fs::read_to_string(&p) {
                    Ok(cur) => {
                        if let Some(updated) = crlf_tolerant_replace(&cur, target, replacement) {
                            match fs::write(&p, &updated) {
                                Ok(_) => {
                                    state.broadcast_event(json!({ "type": "file_saved", "path": p.to_string_lossy() }));
                                    let mut msg = format!("Edited {} cleanly", p.display());
                                    if let Some(errs) = validate_ps1_syntax(&p).await {
                                        msg.push_str(&format!("\nPS1_SYNTAX_ERROR (fix syntax before running):\n{errs}"));
                                    }
                                    ToolExecOutcome {
                                        result_text: msg,
                                        image_b64: None,
                                        browser_opened: false,
                                        workspace_patch: None, extra_images_b64: Vec::new()
                                    }
                                }
                                Err(e) => ToolExecOutcome {
                                    result_text: format!("Error saving {}: {e}", p.display()),
                                    image_b64: None,
                                    browser_opened: false,
                                    workspace_patch: None, extra_images_b64: Vec::new()
                                },
                            }
                        } else {
                            ToolExecOutcome {
                                result_text: format!("Error: target block not found in {}", p.display()),
                                image_b64: None,
                                browser_opened: false,
                                workspace_patch: None, extra_images_b64: Vec::new()
                            }
                        }
                    }
                    Err(e) => ToolExecOutcome {
                        result_text: format!("Error reading {}: {e}", p.display()),
                        image_b64: None,
                        browser_opened: false,
                        workspace_patch: None, extra_images_b64: Vec::new()
                    },
                },
                Err(e) => ToolExecOutcome {
                    result_text: format!("Error: {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
            }
        }
        "list_dir" => {
            let raw_path = first_str_arg(args, &["path", "dir", "directory", "folder", "root"]);
            match resolve_tool_path(&work_dir, raw_path, full_access) {
                Ok(dir) => match fs::read_dir(&dir) {
                    Ok(rd) => {
                        let mut lines = Vec::new();
                        for ent in rd.flatten().take(160) {
                            let meta = ent.metadata().ok();
                            let kind = if meta.as_ref().map(|m| m.is_dir()).unwrap_or(false) { "DIR " } else { "FILE" };
                            let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                            lines.push(format!("{kind} {:>9} {}", size, ent.file_name().to_string_lossy()));
                        }
                        ToolExecOutcome {
                            result_text: lines.join("\n"),
                            image_b64: None,
                            browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()
                        }
                    }
                    Err(e) => ToolExecOutcome {
                        result_text: format!("Error listing {}: {e}", dir.display()),
                        image_b64: None,
                        browser_opened: false,
                        workspace_patch: None, extra_images_b64: Vec::new()
                    },
                },
                Err(e) => ToolExecOutcome {
                    result_text: format!("Error: {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
            }
        }
        "grep_search" => {
            let pat = first_str_arg(args, &["pattern", "query", "regex", "search", "text"]).trim();
            let raw_path = first_str_arg(args, &["path", "dir", "directory", "folder", "root"]);
            let base = resolve_tool_path(&work_dir, raw_path, full_access).unwrap_or(work_dir);
            let mut hits = Vec::new();
            grep_walk(&base, pat, 0, &mut hits);
            ToolExecOutcome {
                result_text: if hits.is_empty() { "No matches found.".into() } else { hits.join("\n") },
                image_b64: None,
                browser_opened: false,
                workspace_patch: None, extra_images_b64: Vec::new()
            }
        }
        "find_files" | "glob_search" => {
            let pat = first_str_arg(args, &["pattern", "glob", "name", "query", "search"]).trim().to_ascii_lowercase();
            let raw_path = first_str_arg(args, &["path", "dir", "directory", "folder", "root"]);
            let base = resolve_tool_path(&work_dir, raw_path, full_access).unwrap_or(work_dir);
            let mut hits = Vec::new();
            find_walk(&base, &pat, 0, &mut hits);
            ToolExecOutcome {
                result_text: if hits.is_empty() { "No matching files.".into() } else { hits.join("\n") },
                image_b64: None,
                browser_opened: false,
                workspace_patch: None, extra_images_b64: Vec::new()
            }
        }
        "web_search" | "google_search" | "deep_web_search" | "darkweb_search" => {
            let scope = match name.as_str() {
                "deep_web_search" => "deep",
                "darkweb_search" => "dark",
                _ => args.get("scope").and_then(|v| v.as_str()).unwrap_or("web"),
            };
            let per_lim = if scope == "dark" { 8 } else { 6 };
            let batch = extract_string_batch(
                args,
                &["queries", "query", "q", "targets", "target"],
                &["query", "q", "target", "text"],
                8,
            );
            if batch.len() > 1 || (batch.len() == 1 && args.get("queries").is_some()) {
                let mut set = tokio::task::JoinSet::new();
                for (idx, q_item) in batch.into_iter().enumerate() {
                    let st = Arc::clone(state);
                    let sc = scope.to_string();
                    set.spawn(async move {
                        let rep = st.search.scour_with_privacy(&q_item, &sc, per_lim, &st.cve_db, clandestine, &st.privacy).await;
                        (idx, format_search_report_for_model(&rep))
                    });
                }
                let mut parts: Vec<(usize, String)> = Vec::new();
                while let Some(res) = set.join_next().await {
                    if let Ok(item) = res {
                        parts.push(item);
                    }
                }
                parts.sort_by_key(|(idx, _)| *idx);
                let combined = parts
                    .into_iter()
                    .map(|(i, s)| format!("=== Batch Query #{} ===\n{s}", i + 1))
                    .collect::<Vec<_>>()
                    .join("\n\n");
                return ToolExecOutcome {
                    result_text: combined.chars().take(24000).collect(),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None,
                    ..Default::default()
                };
            }
            let q = batch
                .first()
                .map(|s| s.as_str())
                .unwrap_or_else(|| first_str_arg(args, &["query", "q", "target"]));
            let rep = state.search.scour_with_privacy(q, scope, per_lim, &state.cve_db, clandestine, &state.privacy).await;
            ToolExecOutcome {
                result_text: format_search_report_for_model(&rep),
                image_b64: None,
                browser_opened: false, workspace_patch: None,
                ..Default::default()
            }
        }
        "web_fetch" => {
            let max_chars = args.get("max_chars").and_then(|v| v.as_u64()).unwrap_or(8000).clamp(500, 16000) as usize;
            let batch = extract_string_batch(
                args,
                &["urls", "url", "href", "target", "links"],
                &["url", "href", "target"],
                5,
            );
            if batch.len() > 1 || (batch.len() == 1 && args.get("urls").is_some()) {
                let per_cap = (max_chars / batch.len().max(1)).clamp(1200, 8000);
                let mut set = tokio::task::JoinSet::new();
                for (idx, u) in batch.into_iter().enumerate() {
                    let st = Arc::clone(state);
                    set.spawn(async move {
                        let out = match st.search.fetch_url_text_with_privacy(&u, per_cap, clandestine, &st.privacy).await {
                            Ok((txt, via_tor)) => if via_tor { format!("[Routed via Tor socks5h] {u}\n{txt}") } else { format!("{u}\n{txt}") },
                            Err(e) => format!("Error fetching {u}: {e}"),
                        };
                        (idx, out)
                    });
                }
                let mut parts: Vec<(usize, String)> = Vec::new();
                while let Some(res) = set.join_next().await {
                    if let Ok(item) = res {
                        parts.push(item);
                    }
                }
                parts.sort_by_key(|(idx, _)| *idx);
                let combined = parts.into_iter().map(|(_, s)| s).collect::<Vec<_>>().join("\n\n---\n\n");
                return ToolExecOutcome {
                    result_text: combined.chars().take(24000).collect(),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None,
                    ..Default::default()
                };
            }
            let url = batch
                .first()
                .map(|s| s.as_str())
                .unwrap_or_else(|| first_str_arg(args, &["url", "href", "target"]));
            match state.search.fetch_url_text_with_privacy(url, max_chars, clandestine, &state.privacy).await {
                Ok((txt, via_tor)) => ToolExecOutcome {
                    result_text: if via_tor { format!("[Routed via Tor socks5h]\n{txt}") } else { txt },
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None,
                    ..Default::default()
                },
                Err(e) => ToolExecOutcome {
                    result_text: format!("Error fetching {url}: {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None,
                    ..Default::default()
                },
            }
        }
        "cve_lookup" => {
            let q = args.get("query").and_then(|v| v.as_str()).unwrap_or("").trim();
            let transport_client = if clandestine {
                state.privacy.resolve_outbound_client(Some("cve")).await.ok().map(|t| t.client)
            } else {
                None
            };
            let allow_remote = !clandestine || transport_client.is_some();
            let res = state
                .cve_db
                .search_thorough(q, 10, transport_client.as_ref(), allow_remote)
                .await;
            ToolExecOutcome {
                result_text: format!(
                    "Indexed={} | Evaluated={} | Matches={} | QueryTime={}us | Expanded={:?}\n{}",
                    res.total_indexed,
                    res.candidates_evaluated,
                    res.total_matches,
                    res.query_time_us,
                    res.expanded_terms,
                    format_cve_records_for_model(&res.results)
                ),
                image_b64: None,
                browser_opened: false,
                workspace_patch: None, extra_images_b64: Vec::new()
            }
        }
        "mux_status" => {
            let st = state.muxer.status().await;
            ToolExecOutcome {
                result_text: serde_json::to_string_pretty(&st).unwrap_or_default(),
                image_b64: None,
                browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()
            }
        }
        "mux_open_lane" => {
            let req = MuxOpenReq {
                lane_id: args.get("lane_id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                kind: args.get("kind").and_then(|v| v.as_str()).unwrap_or("secure_browser").to_string(),
                vpn_interface: args.get("vpn_interface").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                url: args.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                ..Default::default()
            };
            match state.muxer.open_lane(req).await {
                Ok(sum) => ToolExecOutcome {
                    result_text: serde_json::to_string_pretty(&sum).unwrap_or_default(),
                    image_b64: None,
                    browser_opened: true, workspace_patch: None, extra_images_b64: Vec::new()
                },
                Err(e) => ToolExecOutcome {
                    result_text: format!("Muxer open_lane error: {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
            }
        }
        "mux_browse" => {
            let lanes: Vec<String> = args
                .get("lanes")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_else(|| vec!["all".into()]);
            let req = MuxActionReq {
                lane_id: args.get("lane_id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                lanes,
                browser_req: BrowserActionReq {
                    action: args.get("action").and_then(|v| v.as_str()).unwrap_or("navigate").to_string(),
                    url: args.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    clandestine,
                    ..Default::default()
                },
            };
            match state.muxer.execute_action(req).await {
                Ok(out) => ToolExecOutcome {
                    result_text: serde_json::to_string_pretty(&out).unwrap_or_default(),
                    image_b64: None,
                    browser_opened: true, workspace_patch: None, extra_images_b64: Vec::new()
                },
                Err(e) => ToolExecOutcome {
                    result_text: format!("Muxer browse error: {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
            }
        }
        "mux_fanout" => {
            let lanes: Vec<String> = args
                .get("lanes")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_else(|| vec!["all".into()]);
            let q = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let sc = args.get("scope").and_then(|v| v.as_str()).unwrap_or("all");
            match state.muxer.fanout_search(&lanes, q, sc, &state.search, &state.cve_db).await {
                Ok(out) => ToolExecOutcome {
                    result_text: serde_json::to_string_pretty(&out).unwrap_or_default(),
                    image_b64: None,
                    browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()
                },
                Err(_) => {
                    let rep = state
                        .search
                        .scour_with_privacy(q, sc, 6, &state.cve_db, clandestine, &state.privacy)
                        .await;
                    ToolExecOutcome {
                        result_text: format!(
                            "[Default Tor/Anonymous Lane Fallback — no explicit mux lanes open]\n{}",
                            format_search_report_for_model(&rep)
                        ),
                        image_b64: None,
                        browser_opened: false,
                        workspace_patch: None, extra_images_b64: Vec::new()
                    }
                }
            }
        }
        "mux_wipe" => {
            let closed = state.muxer.wipe_all().await;
            ToolExecOutcome {
                result_text: format!("Wiped {closed} ephemeral muxer lane(s)."),
                image_b64: None,
                browser_opened: false,
                workspace_patch: None, extra_images_b64: Vec::new()
            }
        }
        "anon_status" => {
            let rotate = args.get("rotate").and_then(|v| v.as_bool()).unwrap_or(false);
            let verify_exit = args.get("verify_exit").and_then(|v| v.as_bool()).unwrap_or(false);
            let auto_heal = args.get("auto_heal").and_then(|v| v.as_bool()).unwrap_or(true);
            let rotated_nonce = if rotate {
                Some(state.privacy.rotate_tor_identity())
            } else {
                None
            };
            let heal_info = if auto_heal {
                state.privacy.auto_heal_transport().await.ok()
            } else {
                None
            };
            let st = state.privacy.status().await;
            let exit_probe = if verify_exit {
                match state.privacy.verify_anon_exit().await {
                    Ok(v) => Some(v),
                    Err(e) => Some(json!({ "ok": false, "error": e.to_string() })),
                }
            } else {
                None
            };
            let payload = json!({
                "privacy": st,
                "usenet": state.usenet.public_config(),
                "auto_heal": heal_info,
                "rotated_isolation_nonce": rotated_nonce,
                "exit_verification": exit_probe,
            });
            ToolExecOutcome {
                result_text: serde_json::to_string_pretty(&payload).unwrap_or_default(),
                image_b64: None,
                browser_opened: false,
                workspace_patch: None, extra_images_b64: Vec::new()
            }
        }
        "anon_dns_lookup" => {
            let domain = args.get("domain").or_else(|| args.get("host")).and_then(|v| v.as_str()).unwrap_or("");
            let rtype = args.get("record_type").or_else(|| args.get("type")).and_then(|v| v.as_str()).unwrap_or("A");
            let prov = args.get("provider").and_then(|v| v.as_str());
            match anon_dns_lookup(&state.privacy, domain, rtype, prov).await {
                Ok(v) => ToolExecOutcome {
                    result_text: serde_json::to_string_pretty(&v).unwrap_or_default(),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
                Err(e) => ToolExecOutcome {
                    result_text: format!("anon_dns_lookup error: {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
            }
        }
        "anon_rdap_lookup" => {
            let target = args.get("target").or_else(|| args.get("query")).and_then(|v| v.as_str()).unwrap_or("");
            match anon_rdap_lookup(&state.privacy, target).await {
                Ok(v) => ToolExecOutcome {
                    result_text: serde_json::to_string_pretty(&v).unwrap_or_default(),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
                Err(e) => ToolExecOutcome {
                    result_text: format!("anon_rdap_lookup error: {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
            }
        }
        "anon_onion_probe" => {
            let url = args.get("url").or_else(|| args.get("target")).and_then(|v| v.as_str()).unwrap_or("");
            match anon_onion_probe(&state.privacy, url).await {
                Ok(v) => ToolExecOutcome {
                    result_text: serde_json::to_string_pretty(&v).unwrap_or_default(),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
                Err(e) => ToolExecOutcome {
                    result_text: format!("anon_onion_probe error: {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
            }
        }
        "anon_ct_subdomains" => {
            let domain = args.get("domain").or_else(|| args.get("target")).and_then(|v| v.as_str()).unwrap_or("");
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(60) as usize;
            match anon_ct_subdomains(&state.privacy, domain, limit).await {
                Ok(v) => ToolExecOutcome {
                    result_text: serde_json::to_string_pretty(&v).unwrap_or_default(),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
                Err(e) => ToolExecOutcome {
                    result_text: format!("anon_ct_subdomains error: {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
            }
        }
        "i2p_fetch" => {
            let url = args.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let max_chars = args.get("max_chars").and_then(|v| v.as_u64()).unwrap_or(6000) as usize;
            match i2p_fetch(&state.privacy, url, max_chars).await {
                Ok(v) => ToolExecOutcome {
                    result_text: serde_json::to_string_pretty(&v).unwrap_or_default(),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
                Err(e) => ToolExecOutcome {
                    result_text: format!("i2p_fetch error: {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
            }
        }
        "ipfs_fetch" => {
            let cid = args.get("cid").and_then(|v| v.as_str()).unwrap_or("");
            let sub = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let max_chars = args.get("max_chars").and_then(|v| v.as_u64()).unwrap_or(6000) as usize;
            match ipfs_fetch(&state.privacy, cid, sub, max_chars).await {
                Ok(v) => ToolExecOutcome {
                    result_text: serde_json::to_string_pretty(&v).unwrap_or_default(),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
                Err(e) => ToolExecOutcome {
                    result_text: format!("ipfs_fetch error: {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
            }
        }
        "usenet_tool" => {
            let action = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("status")
                .trim()
                .to_ascii_lowercase();
            let group = args.get("group").and_then(|v| v.as_str()).unwrap_or("");
            let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let wildmat = args.get("wildmat").and_then(|v| v.as_str()).unwrap_or("");
            let article_id = args.get("article_id").and_then(|v| v.as_str()).unwrap_or("");
            let category = args.get("category").and_then(|v| v.as_str()).unwrap_or("");
            let scan_count = args.get("scan_count").and_then(|v| v.as_u64()).unwrap_or(200) as usize;
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(25) as usize;
            let headers_only = args.get("headers_only").and_then(|v| v.as_bool()).unwrap_or(false);

            let res: Result<Value, stalwart_core::CoreError> = match action.as_str() {
                "status" => Ok(json!({
                    "ok": true,
                    "usenet": state.usenet.public_config(),
                })),
                "test" => state.usenet.test_connection(&state.privacy).await,
                "list_groups" | "groups" => state.usenet.list_groups(&state.privacy, wildmat, limit).await,
                "group_info" | "group" => state.usenet.group_info(&state.privacy, group).await,
                "search_headers" | "xover" | "search" => {
                    if !group.trim().is_empty() {
                        state.usenet.search_headers(&state.privacy, group, query, scan_count, limit).await
                    } else if state.usenet.public_config().indexer_configured {
                        state.usenet.indexer_search(&state.privacy, query, category, limit).await
                    } else {
                        state.usenet.public_search(&state.privacy, query, limit).await
                    }
                }
                "read_article" | "article" => state.usenet.read_article(&state.privacy, group, article_id, headers_only).await,
                "indexer_search" | "newznab" => state.usenet.indexer_search(&state.privacy, query, category, limit).await,
                "public_search" | "nzb_search" => state.usenet.public_search(&state.privacy, query, limit).await,
                other => Err(stalwart_core::CoreError::Upstream(format!(
                    "Unknown usenet_tool action '{other}'. Use status|test|list_groups|group_info|search_headers|read_article|indexer_search|public_search"
                ))),
            };

            match res {
                Ok(v) => ToolExecOutcome {
                    result_text: serde_json::to_string_pretty(&v).unwrap_or_default(),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
                Err(e) => ToolExecOutcome {
                    result_text: format!("usenet_tool ({action}) error: {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
            }
        }
        "update_focus" => {
            let f = args.get("focus").and_then(|v| v.as_str()).unwrap_or("");
            state.orchestrator.set_focus(Some(state), f);
            ToolExecOutcome {
                result_text: format!("Focus updated: {f}"),
                image_b64: None,
                browser_opened: false,
                workspace_patch: None, extra_images_b64: Vec::new()
            }
        }
        "update_steps" => {
            let steps: Vec<OrchestratorStep> = args
                .get("steps")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .enumerate()
                        .map(|(i, it)| OrchestratorStep {
                            id: it.get("id").and_then(|v| v.as_u64()).map(|n| n as usize).unwrap_or(i + 1),
                            title: it.get("title").and_then(|v| v.as_str()).unwrap_or("Step").to_string(),
                            status: it.get("status").and_then(|v| v.as_str()).unwrap_or("pending").to_string(),
                            assigned_role: it.get("assigned_role").and_then(|v| v.as_str()).unwrap_or("Executor").to_string(),
                            notes: it.get("notes").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        })
                        .collect()
                })
                .unwrap_or_default();
            state.orchestrator.update_steps(Some(state), steps.clone());
            ToolExecOutcome {
                result_text: format!("Updated {} orchestrator steps.", steps.len()),
                image_b64: None,
                browser_opened: false,
                workspace_patch: None, extra_images_b64: Vec::new()
            }
        }
        "orchestrate_goal" => {
            let goal = args.get("goal").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let req_app = args.get("require_approval").and_then(|v| v.as_bool()).unwrap_or(false);
            match state
                .orchestrator
                .start_goal(
                    Arc::clone(state),
                    OrchestratorStartReq {
                        goal,
                        require_approval: req_app,
                        clandestine,
                    },
                )
                .await
            {
                Ok(st) => ToolExecOutcome {
                    result_text: serde_json::to_string_pretty(&st).unwrap_or_default(),
                    image_b64: None,
                    browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()
                },
                Err(e) => ToolExecOutcome {
                    result_text: format!("Orchestrator start error: {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
            }
        }
        "spawn_subagent" => {
            let role = args.get("role").and_then(|v| v.as_str()).unwrap_or("Worker").to_string();
            let prompt = args.get("prompt").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let model = args.get("model").and_then(|v| v.as_str()).unwrap_or("inherit").to_string();
            let lane_id = args.get("lane_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let rec = state
                .orchestrator
                .spawn_subagent(Arc::clone(state), role, prompt, model, lane_id)
                .await;
            ToolExecOutcome {
                result_text: serde_json::to_string_pretty(&rec).unwrap_or_default(),
                image_b64: None,
                browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()
            }
        }
        "message_subagent" => {
            let to = args.get("to").or_else(|| args.get("recipient")).and_then(|v| v.as_str()).unwrap_or("coordinator");
            let from = args.get("from").and_then(|v| v.as_str()).unwrap_or("agent");
            let content = args.get("message").or_else(|| args.get("content")).and_then(|v| v.as_str()).unwrap_or("");
            let msg = state.orchestrator.post_subagent_message(state, from, to, content);
            ToolExecOutcome {
                result_text: serde_json::to_string_pretty(&msg).unwrap_or_default(),
                image_b64: None,
                browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()
            }
        }
        "browser_navigate" | "browser_click" | "browser_type" | "browser_scroll" | "browser_eval" | "browser_screenshot" => {
            let req = match name.as_str() {
                "browser_navigate" => BrowserActionReq {
                    action: "navigate".into(),
                    url: first_str_arg(args, &["url", "href", "target"]).to_string(),
                    ..Default::default()
                },
                "browser_click" => BrowserActionReq {
                    action: "click".into(),
                    el_id: args
                        .get("el_id")
                        .or_else(|| args.get("id"))
                        .or_else(|| args.get("element_id"))
                        .or_else(|| args.get("index"))
                        .and_then(|v| v.as_u64())
                        .map(|n| n as usize),
                    selector: first_str_arg(args, &["selector", "css"]).to_string(),
                    x: args.get("x").and_then(|v| v.as_f64()),
                    y: args.get("y").and_then(|v| v.as_f64()),
                    ..Default::default()
                },
                "browser_type" => BrowserActionReq {
                    action: "type".into(),
                    el_id: args
                        .get("el_id")
                        .or_else(|| args.get("id"))
                        .or_else(|| args.get("element_id"))
                        .and_then(|v| v.as_u64())
                        .map(|n| n as usize),
                    selector: first_str_arg(args, &["selector", "css"]).to_string(),
                    text: first_str_arg(args, &["text", "value", "input"]).to_string(),
                    submit: args
                        .get("submit")
                        .or_else(|| args.get("press_enter"))
                        .or_else(|| args.get("enter"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    ..Default::default()
                },
                "browser_scroll" => BrowserActionReq {
                    action: "scroll".into(),
                    delta_y: Some(args.get("delta_y").and_then(|v| v.as_f64()).unwrap_or(520.0)),
                    ..Default::default()
                },
                "browser_eval" => BrowserActionReq {
                    action: "eval".into(),
                    script: {
                        let s = first_str_arg(args, &["script", "expression", "code", "js", "javascript"]);
                        if s.is_empty() { "document.title" } else { s }.to_string()
                    },
                    ..Default::default()
                },
                _ => BrowserActionReq {
                    action: "screenshot".into(),
                    ..Default::default()
                },
            };

            let format_browser_outcome = |st: &BrowserState, eval_out: Option<&str>, route_prefix: &str| -> String {
                let elems = st
                    .elements
                    .iter()
                    .take(35)
                    .map(|e| {
                        let href_part = if e.href.is_empty() { String::new() } else { format!(" [href={}]", e.href) };
                        format!("#{} <{}> '{}'{} @({},{})", e.id, e.tag, e.label, href_part, e.x, e.y)
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                let mut txt = format!(
                    "{}URL: {}\nTitle: {}\nScreenshot Seq: #{}\nInteractive Elements:\n{}\n\nVisible Text Excerpt:\n{}",
                    route_prefix,
                    st.url,
                    st.title,
                    st.screenshot_seq,
                    if elems.is_empty() { "(none)" } else { &elems },
                    st.text_excerpt.chars().take(3500).collect::<String>()
                );
                if let Some(ev) = eval_out {
                    if !ev.is_empty() {
                        txt = format!("Eval result:\n{ev}\n\n{txt}");
                    }
                }
                txt
            };

            if clandestine {
                if let Err(e) = state.privacy.resolve_outbound_client(Some("browser_check")).await {
                    return ToolExecOutcome {
                        result_text: e.to_string(),
                        image_b64: None,
                        browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()
                    };
                }
                let lane_res = state
                    .muxer
                    .ensure_lane(MuxOpenReq {
                        lane_id: "clandestine-tor".into(),
                        kind: "secure_browser".into(),
                        ..Default::default()
                    })
                    .await;
                if let Err(e) = lane_res {
                    return ToolExecOutcome {
                        result_text: format!("CLANDESTINE_FAIL_CLOSED: {e}"),
                        image_b64: None,
                        browser_opened: false,
                        workspace_patch: None, extra_images_b64: Vec::new()
                    };
                }
                match state
                    .muxer
                    .execute_action(MuxActionReq {
                        lane_id: "clandestine-tor".into(),
                        lanes: vec![],
                        browser_req: BrowserActionReq { clandestine: true, ..req },
                    })
                    .await
                {
                    Ok(out) => {
                        let first = out.first().cloned().unwrap_or(Value::Null);
                        if first.get("ok").and_then(|v| v.as_bool()) == Some(false) {
                            let err = first.get("error").and_then(|v| v.as_str()).unwrap_or("Unknown lane error");
                            return ToolExecOutcome {
                                result_text: format!("Clandestine Tor browser error: {err}"),
                                image_b64: None,
                                browser_opened: false,
                                workspace_patch: None, extra_images_b64: Vec::new()
                            };
                        }
                        let st: BrowserState = first
                            .get("state")
                            .cloned()
                            .and_then(|v| serde_json::from_value(v).ok())
                            .unwrap_or_default();
                        state.broadcast_event(json!({ "type": "browser_state", "state": st }));
                        let eval_val = first.get("eval").and_then(|v| v.as_str());
                        let proxy_lbl = first.get("proxy").and_then(|v| v.as_str()).unwrap_or("Tor SOCKS5");
                        let formatted = format_browser_outcome(&st, eval_val, &format!("[Clandestine Browser · {proxy_lbl}]\n"));
                        return ToolExecOutcome {
                            result_text: formatted,
                            image_b64: state.muxer.screenshot_for("clandestine-tor").map(|b| base64_encode(&b)),
                            browser_opened: true, workspace_patch: None, extra_images_b64: Vec::new()
                        };
                    }
                    Err(e) => {
                        return ToolExecOutcome {
                            result_text: format!("Clandestine Tor browser error: {e}"),
                            image_b64: None,
                            browser_opened: false,
                            workspace_patch: None, extra_images_b64: Vec::new()
                        };
                    }
                }
            }
            match state.browser.execute_action(req).await {
                Ok((st, eval_out)) => {
                    state.broadcast_event(json!({ "type": "browser_state", "state": st }));
                    let txt = format_browser_outcome(&st, eval_out.as_deref(), "");
                    ToolExecOutcome {
                        result_text: txt,
                        image_b64: state.browser.current_screenshot_base64(),
                        browser_opened: true, workspace_patch: None, extra_images_b64: Vec::new()
                    }
                }
                Err(e) => ToolExecOutcome {
                    result_text: format!("Browser error: {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
            }
        }
        "register_agent_tool" => {
            let tool = RegisteredTool {
                id: args.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                name: args.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                description: args.get("description").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                command_template: args.get("command_template").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                workdir: args.get("workdir").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                category: args.get("category").and_then(|v| v.as_str()).unwrap_or("custom-suite").to_string(),
                window_title_hint: args.get("window_title_hint").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                installed_by_task: args.get("installed_by_task").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                ..Default::default()
            };
            match state.selftasks.register_tool(tool) {
                Ok(saved) => {
                    state.broadcast_event(json!({ "type": "agent_tools_updated", "tools": state.selftasks.list_tools() }));
                    ToolExecOutcome {
                        result_text: format!("Registered agent tool `{}` ({}): {}", saved.id, saved.name, saved.command_template),
                        image_b64: None,
                        browser_opened: false,
                        workspace_patch: None, extra_images_b64: Vec::new()
                    }
                }
                Err(e) => ToolExecOutcome { result_text: format!("Error registering tool: {e}"), image_b64: None, browser_opened: false, workspace_patch: None , extra_images_b64: Vec::new()},
            }
        }
        "sync_agent_toolset" => {
            let mut dirs: Vec<PathBuf> = args
                .get("dirs")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str())
                        .map(|s| PathBuf::from(s.trim()))
                        .collect()
                })
                .unwrap_or_default();
            if dirs.is_empty() {
                dirs = state.selftasks.default_toolset_scan_dirs();
            }
            let manifest = args
                .get("manifest_path")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from);
            let (synced, total) = state
                .selftasks
                .sync_toolset_dirs(&dirs, manifest.as_deref());
            state.broadcast_event(json!({
                "type": "agent_tools_updated",
                "tools": state.selftasks.list_tools(),
            }));
            ToolExecOutcome {
                result_text: format!(
                    "Synced agent toolset across {} dir(s): {} added/updated, {} total tools indexed in state/agent_tools.json.",
                    dirs.len(),
                    synced,
                    total
                ),
                image_b64: None,
                browser_opened: false,
                workspace_patch: None, extra_images_b64: Vec::new()
            }
        }
        "search_agent_tools" => {
            let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let category = args.get("category").and_then(|v| v.as_str()).unwrap_or("");
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(25) as usize;
            let hits = state.selftasks.search_tools(query, category, limit);
            let formatted = if hits.is_empty() {
                format!("No installed agent tools matched query='{query}' category='{category}'.")
            } else {
                hits.iter()
                    .map(|t| format!("- `{}` ({}): cmd=`{}` | {}", t.id, t.category, t.command_template, t.description))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            ToolExecOutcome {
                result_text: format!("Found {} matching agent tool(s):\n{formatted}", hits.len()),
                image_b64: None,
                browser_opened: false,
                workspace_patch: None, extra_images_b64: Vec::new()
            }
        }
        "search_skills" => {
            let q = args.get("query").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase();
            let src_filter = args.get("source").and_then(|v| v.as_str()).unwrap_or("").trim().to_ascii_lowercase();
            let ds = state.runtime.lock().unwrap().persisted.disabled_skills.clone();
            let all = discover_skills(&state.config.repo_dir, &ds);
            let hits: Vec<CorsetSkill> = all
                .into_iter()
                .filter(|s| {
                    let src_ok = src_filter.is_empty() || s.source.to_ascii_lowercase().contains(&src_filter);
                    let q_ok = q.is_empty()
                        || s.id.to_ascii_lowercase().contains(&q)
                        || s.name.to_ascii_lowercase().contains(&q)
                        || s.summary.to_ascii_lowercase().contains(&q);
                    src_ok && q_ok
                })
                .take(30)
                .collect();
            let body = if hits.is_empty() {
                format!("No skills matched query='{q}' source='{src_filter}'.")
            } else {
                hits.iter()
                    .map(|s| format!("- `{}` [{} | {}]: {}", s.id, s.source, if s.enabled { "enabled" } else { "disabled" }, s.summary))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            ToolExecOutcome {
                result_text: format!("Found {} skill(s):\n{body}", hits.len()),
                image_b64: None,
                browser_opened: false,
                workspace_patch: None, extra_images_b64: Vec::new()
            }
        }
        "read_skill" => {
            let sid = args.get("id").or_else(|| args.get("name")).and_then(|v| v.as_str()).unwrap_or("");
            match read_skill_markdown(&state.config.repo_dir, sid) {
                Ok(content) => ToolExecOutcome {
                    result_text: format!("[SKILL {sid}]\n{}", content.chars().take(12000).collect::<String>()),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
                Err(e) => ToolExecOutcome {
                    result_text: format!("Error reading skill '{sid}': {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                },
            }
        }
        "save_skill" => {
            let raw_id = first_str_arg(args, &["id", "name"]);
            let name = first_str_arg(args, &["name", "title"]);
            let summary = first_str_arg(args, &["summary", "description"]);
            let body = first_str_arg(args, &["body", "content", "instructions"]);
            let triggers: Vec<String> = args
                .get("triggers")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            if raw_id.trim().is_empty() || body.trim().is_empty() {
                return ToolExecOutcome {
                    result_text: "Error: save_skill requires non-empty 'id' (or 'name') and 'body' (or 'content'/'instructions').".into(),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None,
                    extra_images_b64: Vec::new(),
                };
            }
            let slug_base: String = raw_id
                .trim()
                .to_ascii_lowercase()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
                .collect::<String>()
                .trim_matches('-')
                .to_string();
            let slug = if slug_base.is_empty() {
                "learned-workflow".to_string()
            } else if slug_base.starts_with("learned-") || slug_base.starts_with("auto-") {
                slug_base
            } else {
                format!("learned-{slug_base}")
            };
            let disp_name = if name.trim().is_empty() { slug.clone() } else { name.to_string() };
            let full_summary = if summary.trim().is_empty() {
                format!("Self-learned playbook for {disp_name}")
            } else {
                summary.to_string()
            };
            let formatted_body = if body.trim_start().starts_with("---") || triggers.is_empty() {
                body.to_string()
            } else {
                let trig_yaml = triggers
                    .iter()
                    .map(|t| t.replace('"', "'"))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(
                    "---\nname: {slug}\ndescription: {}\ntriggers: [{trig_yaml}]\n---\n\n# {disp_name}\n\n{}\n",
                    full_summary.replace('\n', " "),
                    body.trim()
                )
            };
            match save_managed_skill(&state.config.repo_dir, &slug, &disp_name, &full_summary, &formatted_body) {
                Ok(saved) => {
                    let meta = json!({
                        "source": "self-learned",
                        "origin_path": saved.origin_path,
                        "updated_at": chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                    });
                    if let Ok(raw_meta) = serde_json::to_string_pretty(&meta) {
                        let _ = fs::write(
                            state.config.repo_dir.join("skills").join(&saved.id).join(".stalwart-skill.json"),
                            raw_meta,
                        );
                    }
                    state.broadcast_event(json!({
                        "type": "notice",
                        "message": format!("Saved reusable skill `{}` (auto-recalled on future related tasks).", saved.id),
                    }));
                    ToolExecOutcome {
                        result_text: format!(
                            "Saved reusable self-learned playbook `{}` at {} (auto-recalled on future related prompts).",
                            saved.id, saved.path
                        ),
                        image_b64: None,
                        browser_opened: false,
                        workspace_patch: None,
                        extra_images_b64: Vec::new(),
                    }
                }
                Err(e) => ToolExecOutcome {
                    result_text: format!("Error saving skill '{slug}': {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None,
                    extra_images_b64: Vec::new(),
                },
            }
        }
        "invoke_agent_tool" => {
            if !full_access && !perm_low.contains("workspace") {
                return ToolExecOutcome { result_text: "Error: invoke_agent_tool requires Full access or Workspace permission".into(), image_b64: None, browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()};
            }
            let tid = args.get("id").or_else(|| args.get("name")).and_then(|v| v.as_str()).unwrap_or("");
            let extra_args = args.get("args").and_then(|v| v.as_str()).unwrap_or("");
            let background = args.get("background").and_then(|v| v.as_bool()).unwrap_or(false);
            let Some(tool) = state.selftasks.get_tool(tid) else {
                return ToolExecOutcome { result_text: format!("Error: registered tool '{tid}' not found"), image_b64: None, browser_opened: false, workspace_patch: None , extra_images_b64: Vec::new()};
            };
            let cmd = if tool.command_template.contains("{{args}}") {
                tool.command_template.replace("{{args}}", extra_args)
            } else if !extra_args.is_empty() {
                format!("{} {}", tool.command_template, extra_args)
            } else {
                tool.command_template.clone()
            };
            let sub_wd = if !tool.workdir.trim().is_empty() {
                resolve_tool_path(&work_dir, &tool.workdir, full_access).unwrap_or_else(|_| work_dir.clone())
            } else {
                work_dir.clone()
            };
            if background {
                match launch_detached_command(&cmd, &sub_wd) {
                    Ok(pid) => ToolExecOutcome {
                        result_text: format!("Launched registered tool `{}` in background (PID={pid}, window_hint='{}'). Use capture_window / send_window_input to see and control it.", tool.id, tool.window_title_hint),
                        image_b64: None,
                        browser_opened: false,
                        workspace_patch: None, extra_images_b64: Vec::new()
                    },
                    Err(e) => ToolExecOutcome { result_text: e, image_b64: None, browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()},
                }
            } else {
                let full_cmd = format!("{}{}", build_enriched_tool_shell_prefix(tor_addr_opt.as_deref()), cmd);
                let pwsh_exe = preferred_powershell_exe();
                match run_hidden_command(&pwsh_exe, &["-NoProfile", "-NonInteractive", "-Command", &full_cmd], Some(&sub_wd), Duration::from_secs(60)).await {
                    Ok((ok, out)) => ToolExecOutcome { result_text: format!("{} (exit_ok={ok}):\n{}", tool.id, out.chars().take(6000).collect::<String>()), image_b64: None, browser_opened: false, workspace_patch: None , extra_images_b64: Vec::new()},
                    Err(e) => ToolExecOutcome { result_text: format!("Tool execution error: {e}"), image_b64: None, browser_opened: false, workspace_patch: None , extra_images_b64: Vec::new()},
                }
            }
        }
        "capture_window" => {
            let title = args.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("window");
            let task_id = args.get("task_id").and_then(|v| v.as_str()).unwrap_or("");
            match capture_window_png(title, mode).await {
                Ok((png, wtitle, w, h)) => {
                    let meta = state.selftasks.record_vision(task_id, &wtitle, w, h, png.clone());
                    state.broadcast_event(json!({ "type": "vision_frame", "meta": meta }));
                    ToolExecOutcome {
                        result_text: format!("Captured '{}' ({}x{}, seq=#{}, bytes={})", wtitle, w, h, meta.seq, png.len()),
                        image_b64: Some(base64_encode(&png)),
                        browser_opened: false,
                        workspace_patch: None, extra_images_b64: Vec::new()
                    }
                }
                Err(e) => ToolExecOutcome { result_text: format!("capture_window error: {e}"), image_b64: None, browser_opened: false, workspace_patch: None , extra_images_b64: Vec::new()},
            }
        }
        "send_window_input" => {
            let title = args.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let keys = args.get("keys").and_then(|v| v.as_str()).unwrap_or("");
            let cx = args.get("click_x").and_then(|v| v.as_i64()).map(|n| n as i32);
            let cy = args.get("click_y").and_then(|v| v.as_i64()).map(|n| n as i32);
            let hold = args.get("hold_ms").and_then(|v| v.as_u64()).unwrap_or(60);
            let task_id = args.get("task_id").and_then(|v| v.as_str()).unwrap_or("");
            match send_window_input_win32(title, keys, cx, cy, hold).await {
                Ok(msg) => {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    let (img_b64, cap_note) = match capture_window_png(title, "window").await {
                        Ok((png, wtitle, w, h)) => {
                            let meta = state.selftasks.record_vision(task_id, &wtitle, w, h, png.clone());
                            state.broadcast_event(json!({ "type": "vision_frame", "meta": meta }));
                            (Some(base64_encode(&png)), format!(" | frame seq=#{} ({w}x{h})", meta.seq))
                        }
                        Err(_) => (None, String::new()),
                    };
                    ToolExecOutcome {
                        result_text: format!("{msg}{cap_note}"),
                        image_b64: img_b64,
                        browser_opened: false,
                        workspace_patch: None, extra_images_b64: Vec::new()
                    }
                }
                Err(e) => ToolExecOutcome { result_text: format!("send_window_input error: {e}"), image_b64: None, browser_opened: false, workspace_patch: None , extra_images_b64: Vec::new()},
            }
        }
        "system_info" => {
            let tel = state.collect_telemetry().await;
            let cve = state.cve_db.stats();
            let tor = state.privacy.detect_tor_socks().await;
            let wx = state.weather.get_weather().await;
            ToolExecOutcome {
                result_text: serde_json::to_string_pretty(&json!({
                    "gpu": tel.gpu,
                    "cpu": tel.cpu,
                    "npu": tel.npu,
                    "cve_db": cve,
                    "tor_proxy": tor,
                    "location_weather": wx,
                }))
                .unwrap_or_default(),
                image_b64: None,
                browser_opened: false,
                workspace_patch: None, extra_images_b64: Vec::new()
            }
        }
        "hypothesis_test" => {
            let hyp = args.get("hypothesis").and_then(|v| v.as_str()).unwrap_or("(unspecified)");
            let expected = args.get("expected").and_then(|v| v.as_str()).unwrap_or("");
            let cmd = args.get("check_command").and_then(|v| v.as_str()).unwrap_or("").trim();
            let url = args.get("url").and_then(|v| v.as_str()).unwrap_or("").trim();

            let mut parts = vec![format!("Hypothesis: {hyp}")];
            if !expected.is_empty() {
                parts.push(format!("Expected: {expected}"));
            }
            if !url.is_empty() {
                match state.search.probe_url_security_with_privacy(url, clandestine, &state.privacy).await {
                    Ok(res) => parts.push(format!("HTTP Probe ({url}):\n{res}")),
                    Err(e) => parts.push(format!("HTTP Probe ({url}) Error: {e}")),
                }
            }
            if !cmd.is_empty() {
                if !full_access && !perm_low.contains("workspace") {
                    parts.push("Command skipped: requires Full access or Workspace permission".into());
                } else {
                    let full_cmd = format!("{}{}", build_enriched_tool_shell_prefix(tor_addr_opt.as_deref()), cmd);
                    let pwsh_exe = preferred_powershell_exe();
                    match run_hidden_command(
                        &pwsh_exe,
                        &["-NoProfile", "-NonInteractive", "-Command", &full_cmd],
                        Some(&work_dir),
                        Duration::from_secs(45),
                    )
                    .await
                    {
                        Ok((ok, out)) => parts.push(format!(
                            "Check Command (exit_ok={ok}):\n{}",
                            out.chars().take(4000).collect::<String>()
                        )),
                        Err(e) => parts.push(format!("Check Command Error: {e}")),
                    }
                }
            }
            if url.is_empty() && cmd.is_empty() {
                parts.push("No url or check_command supplied to test.".into());
            }
            ToolExecOutcome {
                result_text: parts.join("\n"),
                image_b64: None,
                browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()
            }
        }
        "assemview" => execute_assemview_tool(args).await,
        "media_harvest" | "media_search" | "scrape_media" | "find_media" => {
            let queries = extract_string_batch(args, &["queries", "query", "q"], &["query", "q"], 6);
            let urls = extract_string_batch(args, &["urls", "url", "href", "target"], &["url", "href"], 8);
            if queries.is_empty() && urls.is_empty() {
                return ToolExecOutcome {
                    result_text: "Error: supply 'queries' (or 'query') and/or 'urls' (or 'url') to harvest pictures and videos.".into(),
                    ..Default::default()
                };
            }
            let kind_filter = args.get("kind").or_else(|| args.get("media_type")).and_then(|v| v.as_str()).unwrap_or("all");
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(24) as usize;
            let raw_dest = first_str_arg(args, &["dest_dir", "dir", "output_dir", "folder", "path"]);
            let want_dl = args
                .get("download")
                .and_then(|v| v.as_bool())
                .unwrap_or(!raw_dest.is_empty());

            match harvest_media(&queries, &urls, kind_filter, limit, clandestine, &state.privacy).await {
                Ok(hrep) => {
                    if want_dl && !hrep.candidates.is_empty() {
                        let dest_dir = if raw_dest.is_empty() {
                            work_dir.join("media_vault")
                        } else {
                            resolve_tool_path(&work_dir, raw_dest, full_access).unwrap_or_else(|_| work_dir.join("media_vault"))
                        };
                        let org_by = args.get("organize_by").and_then(|v| v.as_str()).unwrap_or("type");
                        let category = args.get("category").and_then(|v| v.as_str());
                        let dl_urls: Vec<String> = hrep.candidates.iter().map(|c| c.url.clone()).collect();
                        match download_media_batch(
                            &dl_urls,
                            &dest_dir,
                            &work_dir,
                            org_by,
                            category,
                            4,
                            150 * 1024 * 1024,
                            clandestine,
                            &state.privacy,
                        )
                        .await
                        {
                            Ok(dl_rep) => {
                                let patch = build_media_workspace_patch(&dest_dir, &work_dir, &dl_rep);
                                let summary = format_media_download_summary(
                                    &format!("Harvested {} candidate URL(s) and downloaded", hrep.candidates.len()),
                                    &dl_rep,
                                );
                                ToolExecOutcome {
                                    result_text: summary,
                                    image_b64: None,
                                    extra_images_b64: Vec::new(),
                                    browser_opened: false,
                                    workspace_patch: Some(patch),
                                }
                            }
                            Err(e) => ToolExecOutcome {
                                result_text: format!("Harvested {} candidates via {} but download failed: {e}", hrep.candidates.len(), hrep.route_label),
                                ..Default::default()
                            },
                        }
                    } else {
                        let mut lines = vec![format!(
                            "Harvested {} media candidate(s) via {} (set download=true or call media_download to save & organize):",
                            hrep.candidates.len(),
                            hrep.route_label
                        )];
                        for c in hrep.candidates.iter().take(24) {
                            lines.push(format!("- [{} / {}] {} -> {}", c.kind, c.source, c.title, c.url));
                        }
                        if !hrep.warnings.is_empty() {
                            lines.push(format!("Notes: {}", hrep.warnings.join("; ")));
                        }
                        ToolExecOutcome {
                            result_text: lines.join("\n"),
                            ..Default::default()
                        }
                    }
                }
                Err(e) => ToolExecOutcome {
                    result_text: format!("Error harvesting media: {e}"),
                    ..Default::default()
                },
            }
        }
        "media_download" | "download_media" | "download_files" => {
            let urls = extract_string_batch(args, &["urls", "url", "links", "targets"], &["url", "href"], 40);
            if urls.is_empty() {
                return ToolExecOutcome {
                    result_text: "Error: 'urls' (or 'url') is required for media_download.".into(),
                    ..Default::default()
                };
            }
            let raw_dest = first_str_arg(args, &["dest_dir", "dir", "output_dir", "folder", "path"]);
            let dest_dir = if raw_dest.is_empty() {
                work_dir.join("media_vault")
            } else {
                resolve_tool_path(&work_dir, raw_dest, full_access).unwrap_or_else(|_| work_dir.join("media_vault"))
            };
            let org_by = args.get("organize_by").and_then(|v| v.as_str()).unwrap_or("type");
            let category = args.get("category").and_then(|v| v.as_str());
            let conc = args.get("max_concurrency").and_then(|v| v.as_u64()).unwrap_or(4) as usize;
            let max_mb = args.get("max_mb").and_then(|v| v.as_u64()).unwrap_or(150);
            match download_media_batch(
                &urls,
                &dest_dir,
                &work_dir,
                org_by,
                category,
                conc,
                max_mb * 1024 * 1024,
                clandestine,
                &state.privacy,
            )
            .await
            {
                Ok(rep) => {
                    let patch = build_media_workspace_patch(&dest_dir, &work_dir, &rep);
                    ToolExecOutcome {
                        result_text: format_media_download_summary("Media download complete", &rep),
                        image_b64: None,
                        extra_images_b64: Vec::new(),
                        browser_opened: false,
                        workspace_patch: Some(patch),
                    }
                }
                Err(e) => ToolExecOutcome {
                    result_text: format!("Error downloading media: {e}"),
                    ..Default::default()
                },
            }
        }
        "media_organize" | "organize_media" | "catalog_media" | "media_gallery" => {
            let raw_dir = first_str_arg(args, &["dir", "dest_dir", "path", "folder", "directory"]);
            let target_dir = if raw_dir.is_empty() {
                work_dir.join("media_vault")
            } else {
                resolve_tool_path(&work_dir, raw_dir, full_access).unwrap_or_else(|_| work_dir.join("media_vault"))
            };
            let org_by = args.get("organize_by").and_then(|v| v.as_str()).unwrap_or("type");
            let remove_corrupt = args.get("remove_corrupt").and_then(|v| v.as_bool()).unwrap_or(true);
            let remove_dupes = args.get("remove_duplicates").and_then(|v| v.as_bool()).unwrap_or(true);
            match organize_media_dir(&target_dir, &work_dir, org_by, remove_corrupt, remove_dupes).await {
                Ok(rep) => {
                    let patch = build_media_workspace_patch(&target_dir, &work_dir, &rep);
                    ToolExecOutcome {
                        result_text: format_media_download_summary("Organized Media Vault", &rep),
                        image_b64: None,
                        extra_images_b64: Vec::new(),
                        browser_opened: false,
                        workspace_patch: Some(patch),
                    }
                }
                Err(e) => ToolExecOutcome {
                    result_text: format!("Error organizing media dir: {e}"),
                    ..Default::default()
                },
            }
        }
        "inspect_media" | "view_image" | "view_media" | "see_media" => {
            let raw_paths = extract_string_batch(
                args,
                &["paths", "path", "file_path", "filepath", "files", "file"],
                &["path", "file_path", "file"],
                4,
            );
            let resolved: Vec<PathBuf> = raw_paths
                .into_iter()
                .filter_map(|rp| resolve_tool_path(&work_dir, &rp, full_access).ok())
                .filter(|p| p.is_file())
                .collect();
            execute_inspect_media_tool(&resolved).await
        }
        "update_workspace_pane" | "workspace_pane" | "corpus_upsert" | "update_corpus" => {
            let patch = normalize_workspace_pane_patch(args);
            let title = patch
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("Workspace Corpus");
            let sec_count = patch
                .get("sections")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            let pct_txt = patch
                .get("gauge")
                .and_then(|g| g.get("percent"))
                .and_then(|v| v.as_u64())
                .map(|p| format!(", gauge={p}%"))
                .unwrap_or_default();
            ToolExecOutcome {
                result_text: format!("Updated bespoke workspace pane '{title}' ({sec_count} section(s){pct_txt})."),
                image_b64: None,
                browser_opened: false,
                workspace_patch: Some(patch), extra_images_b64: Vec::new()
            }
        }
        "safe_self_modify" => execute_safe_self_modify_tool(state, args, &work_dir).await,
        other => ToolExecOutcome {
            result_text: format!("Unknown tool '{other}'"),
            image_b64: None,
            browser_opened: false,
            workspace_patch: None, extra_images_b64: Vec::new()
        },
    }
}

pub fn find_assemview_binary(gui: bool) -> Option<PathBuf> {
    let exe_name = if gui { "assemview-gui.exe" } else { "assemview.exe" };
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        candidates.push(PathBuf::from(&local_app).join("Programs").join("AssemView").join(exe_name));
        candidates.push(PathBuf::from(&local_app).join("Programs").join("FalconTechnix").join("AssemView").join(exe_name));
    }
    if let Ok(up) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        let h = PathBuf::from(up);
        candidates.push(h.join("Documents").join("GitHub").join("AssemView").join("target").join("release").join(exe_name));
    }
    for c in candidates {
        if c.is_file() {
            return Some(c);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let p = dir.join(exe_name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn assemview_percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(*b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

async fn start_assemview_process(args: &Value, port: u16) -> Result<String, String> {
    let want_gui = args.get("gui").and_then(|v| v.as_bool()).unwrap_or(false);
    let want_tui = args.get("tui").and_then(|v| v.as_bool()).unwrap_or(false);
    let headless = args.get("headless").and_then(|v| v.as_bool()).unwrap_or(!want_gui && !want_tui);

    let bin = find_assemview_binary(want_gui)
        .or_else(|| find_assemview_binary(false))
        .ok_or_else(|| "assemview.exe not found in %LOCALAPPDATA%\\Programs\\AssemView, GitHub\\AssemView\\target\\release, or PATH".to_string())?;

    let mut cli_args: Vec<String> = Vec::new();
    if headless {
        cli_args.push("--headless".into());
    } else if want_gui {
        cli_args.push("--gui".into());
    } else if want_tui {
        cli_args.push("--tui".into());
    }
    cli_args.push("--api-port".into());
    cli_args.push(port.to_string());

    if let Some(pid) = args.get("pid").and_then(|v| v.as_u64()) {
        cli_args.push("--pid".into());
        cli_args.push(pid.to_string());
    }
    if let Some(pname) = args.get("process").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
        cli_args.push("--process".into());
        cli_args.push(pname.trim().to_string());
    }
    if let Some(launch) = args.get("launch").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
        cli_args.push("--launch".into());
        cli_args.push(launch.trim().to_string());
    }
    if let Some(largs) = args.get("args").and_then(|v| v.as_array()) {
        let strs: Vec<String> = largs.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect();
        if !strs.is_empty() {
            cli_args.push("--args".into());
            cli_args.extend(strs);
        }
    } else if let Some(larg_s) = args.get("launch_args").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
        cli_args.push("--args".into());
        cli_args.push(larg_s.trim().to_string());
    }
    if args.get("step").and_then(|v| v.as_bool()).unwrap_or(false) {
        cli_args.push("--step".into());
    }
    if args.get("demo").and_then(|v| v.as_bool()).unwrap_or(false) {
        cli_args.push("--demo".into());
    }
    if args.get("system").and_then(|v| v.as_bool()).unwrap_or(false) {
        cli_args.push("--system".into());
    }
    if let Some(syntax) = args.get("syntax").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
        cli_args.push("--syntax".into());
        cli_args.push(syntax.trim().to_string());
    }
    if let Some(rate) = args.get("rate").and_then(|v| v.as_f64()) {
        cli_args.push("--rate".into());
        cli_args.push(rate.to_string());
    }
    if let Some(rec) = args.get("record").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
        cli_args.push("--record".into());
        cli_args.push(rec.trim().to_string());
    }
    if let Some(open_asv) = args.get("open").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
        cli_args.push("--open".into());
        cli_args.push(open_asv.trim().to_string());
    }

    let mut cmd = std::process::Command::new(&bin);
    cmd.args(&cli_args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if headless {
        configure_hidden_std(&mut cmd);
    }
    cmd.spawn().map_err(|e| format!("Failed to spawn {}: {e}", bin.display()))?;

    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let health_url = format!("http://127.0.0.1:{port}/api/v1/health");
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        if let Ok(resp) = client.get(&health_url).send().await {
            if resp.status().is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Ok(body);
            }
        }
    }
    Err(format!("Spawned {}, but http://127.0.0.1:{port}/api/v1/health did not respond within 5s", bin.display()))
}

async fn execute_assemview_tool(args: &Value) -> ToolExecOutcome {
    let action = args
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("health")
        .trim()
        .to_ascii_lowercase();
    let port_raw = args.get("port").and_then(|v| v.as_u64()).unwrap_or(17890);
    let port: u16 = if (1024..=65535).contains(&port_raw) {
        port_raw as u16
    } else {
        17890
    };
    let base = format!("http://127.0.0.1:{port}/api/v1");
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    if action == "start" {
        return match start_assemview_process(args, port).await {
            Ok(body) => ToolExecOutcome {
                result_text: format!("AssemView started on 127.0.0.1:{port}:\n{body}"),
                image_b64: None,
                browser_opened: false,
                workspace_patch: None, extra_images_b64: Vec::new()
            },
            Err(e) => ToolExecOutcome {
                result_text: format!("Error starting AssemView: {e}"),
                image_b64: None,
                browser_opened: false,
                workspace_patch: None, extra_images_b64: Vec::new()
            },
        };
    }

    if action == "stop" {
        let pwsh_exe = preferred_powershell_exe();
        return match run_hidden_command(
            &pwsh_exe,
            &["-NoProfile", "-NonInteractive", "-Command", "Get-Process -Name 'assemview','assemview-gui' -ErrorAction SilentlyContinue | Stop-Process -Force; Write-Output 'Stopped any running AssemView process.'"],
            None,
            Duration::from_secs(8),
        )
        .await
        {
            Ok((_, out)) => ToolExecOutcome { result_text: out, image_b64: None, browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()},
            Err(e) => ToolExecOutcome { result_text: format!("Error stopping AssemView: {e}"), image_b64: None, browser_opened: false, workspace_patch: None , extra_images_b64: Vec::new()},
        };
    }

    // Check if the AssemView HTTP API is reachable; auto-start headless engine for inspection actions unless opted out
    let auto_start = args.get("auto_start").and_then(|v| v.as_bool()).unwrap_or(true);
    let health_probe = client.get(format!("{base}/health")).send().await;
    if health_probe.is_err() {
        if action == "health" && !args.get("demo").and_then(|v| v.as_bool()).unwrap_or(false) && args.get("pid").is_none() && args.get("launch").is_none() && args.get("process").is_none() {
            let bin_note = find_assemview_binary(false)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "not found".into());
            return ToolExecOutcome {
                result_text: format!(
                    "AssemView API is offline on 127.0.0.1:{port} (binary={bin_note}). Call assemview with {{\"action\":\"start\",\"demo\":true}} or {{\"action\":\"start\",\"launch\":\"C:\\\\path\\\\app.exe\",\"step\":true}} or {{\"action\":\"start\",\"pid\":1234}} to start the local headless engine."
                ),
                image_b64: None,
                browser_opened: false,
                workspace_patch: None, extra_images_b64: Vec::new()
            };
        }
        if auto_start {
            if let Err(e) = start_assemview_process(args, port).await {
                return ToolExecOutcome {
                    result_text: format!("AssemView API offline on 127.0.0.1:{port} and auto-start failed: {e}"),
                    image_b64: None,
                    browser_opened: false,
                    workspace_patch: None, extra_images_b64: Vec::new()
                };
            }
        }
    }

    let req = match action.as_str() {
        "health" => client.get(format!("{base}/health")),
        "snapshot" => client.get(format!("{base}/snapshot")),
        "full_snapshot" | "full-snapshot" => client.get(format!("{base}/full-snapshot")),
        "capture_snapshot" | "snap" => client.post(format!("{base}/snapshot/capture")),
        "freeze" => client.post(format!("{base}/freeze")),
        "thaw" => client.post(format!("{base}/thaw")),
        "registers" | "regs" => client.get(format!("{base}/registers")),
        "disasm" => client.get(format!("{base}/disasm")),
        "processes" | "procs" => client.get(format!("{base}/processes")),
        "modules" | "mods" => client.get(format!("{base}/modules")),
        "breakpoints" | "breaks" | "bl" => client.get(format!("{base}/breakpoints")),
        "memory_map" | "map" => {
            if let Some(pid) = args.get("pid").and_then(|v| v.as_u64()) {
                client.get(format!("{base}/memory/map?pid={pid}"))
            } else {
                client.get(format!("{base}/memory/map"))
            }
        }
        "memory_read" | "read" => {
            let addr = args.get("addr").and_then(|v| v.as_str()).unwrap_or("").trim();
            let len = args.get("len").and_then(|v| v.as_u64()).unwrap_or(256);
            if addr.is_empty() {
                return ToolExecOutcome { result_text: "Error: 'addr' is required for memory_read (e.g. \"0x7FF600001000\")".into(), image_b64: None, browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()};
            }
            let mut url = format!("{base}/memory/read?addr={}&len={len}", assemview_percent_encode(addr));
            if let Some(pid) = args.get("pid").and_then(|v| v.as_u64()) {
                url.push_str(&format!("&pid={pid}"));
            }
            client.get(url)
        }
        "memory_write" | "write" => {
            let addr = args.get("addr").and_then(|v| v.as_str()).unwrap_or("").trim();
            let hex = args.get("hex").and_then(|v| v.as_str()).unwrap_or("").trim();
            if addr.is_empty() || hex.is_empty() {
                return ToolExecOutcome { result_text: "Error: 'addr' and 'hex' are required for memory_write".into(), image_b64: None, browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()};
            }
            client.post(format!("{base}/memory/write")).json(&json!({ "addr": addr, "hex": hex }))
        }
        "memory_dump" | "dump" => {
            client.post(format!("{base}/memory/dump")).json(args)
        }
        "memory_search" | "search" => {
            let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("ascii");
            let pattern = args.get("pattern").and_then(|v| v.as_str()).unwrap_or("");
            let max_hits = args.get("max_hits").and_then(|v| v.as_u64()).unwrap_or(64);
            if pattern.is_empty() {
                return ToolExecOutcome { result_text: "Error: 'pattern' is required for memory_search".into(), image_b64: None, browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()};
            }
            client.post(format!("{base}/memory/search")).json(&json!({ "mode": mode, "pattern": pattern, "max_hits": max_hits }))
        }
        "memory_chain" | "chain" => {
            let base_addr = args.get("base").and_then(|v| v.as_str()).unwrap_or("").trim();
            let offsets = args.get("offsets").cloned().unwrap_or_else(|| json!([0]));
            let read_len = args.get("read_len").and_then(|v| v.as_u64()).unwrap_or(64);
            if base_addr.is_empty() {
                return ToolExecOutcome { result_text: "Error: 'base' is required for memory_chain".into(), image_b64: None, browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()};
            }
            client.post(format!("{base}/memory/chain")).json(&json!({ "base": base_addr, "offsets": offsets, "read_len": read_len }))
        }
        "command" | "cmd" => {
            let cmd = args.get("cmd").or_else(|| args.get("command")).and_then(|v| v.as_str()).unwrap_or("").trim();
            if cmd.is_empty() {
                return ToolExecOutcome { result_text: "Error: 'cmd' is required for SoftICE command (e.g. \"u kernel32!CreateFileW\")".into(), image_b64: None, browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()};
            }
            client.post(format!("{base}/command")).json(&json!({ "cmd": cmd }))
        }
        "attach" => {
            let pid = args.get("pid").and_then(|v| v.as_u64()).unwrap_or(0);
            let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("sample");
            if pid == 0 {
                return ToolExecOutcome { result_text: "Error: 'pid' is required for attach".into(), image_b64: None, browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()};
            }
            client.post(format!("{base}/attach")).json(&json!({ "pid": pid, "mode": mode }))
        }
        other => {
            return ToolExecOutcome {
                result_text: format!("Unknown assemview action '{other}'. Valid actions: health, start, stop, processes, attach, snapshot, full_snapshot, capture_snapshot, registers, disasm, modules, breakpoints, memory_map, memory_read, memory_write, memory_dump, memory_search, memory_chain, freeze, thaw, command."),
                image_b64: None,
                browser_opened: false,
                workspace_patch: None, extra_images_b64: Vec::new()
            };
        }
    };

    match req.send().await {
        Ok(resp) => {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            let mut img_b64 = None;
            if action == "capture_snapshot" || action == "snap" {
                if let Ok(v) = serde_json::from_str::<Value>(&body) {
                    if let Some(shot_path) = v.get("ui_screenshot_path").and_then(|x| x.as_str()) {
                        if let Ok(bytes) = fs::read(shot_path) {
                            img_b64 = Some(base64_encode(&bytes));
                        }
                    }
                }
            }
            let out = if body.chars().count() > 6500 {
                let head: String = body.chars().take(6500).collect();
                format!("HTTP {status}:\n{head}\n...[truncated {} chars]...", body.chars().count() - 6500)
            } else {
                format!("HTTP {status}:\n{body}")
            };
            ToolExecOutcome {
                result_text: out,
                image_b64: img_b64,
                browser_opened: false, workspace_patch: None, extra_images_b64: Vec::new()
            }
        }
        Err(e) => ToolExecOutcome {
            result_text: format!("AssemView API request failed ({base}/{action}): {e}"),
            image_b64: None,
            browser_opened: false,
            workspace_patch: None, extra_images_b64: Vec::new()
        },
    }
}

const IT_STACK_TOKENS: &[&str] = &[
    "nginx", "apache", "iis", "openssl", "openssh", "log4j", "exchange", "fortinet", "fortigate",
    "cisco", "ivanti", "citrix", "vmware", "esxi", "windows", "kerberos", "smb", "rdp",
    "powershell", "docker", "kubernetes", "k8s", "postgres", "postgresql", "mysql", "redis",
    "chrome", "chromium", "edge", "webview2", "ollama", "python", "node", "nodejs", "rust",
    "cargo", "golang", "git", "linux", "kernel", "curl", "wordpress", "php", "react", "nextjs",
    "jenkins", "gitlab", "confluence", "jira", "sonicwall", "sophos", "tailscale", "wireguard",
    "cloudflare", "active directory", "ldap", "entra", "okta", "sharepoint", "outlook", "sudo",
    "systemd", "sqlite", "axum", "tokio", "reqwest", "xz", "liblzma", "ssh", "tls", "vpn",
];

/// Automatically sweeps prompt & active file context against the local CVE database
/// on every IT/technical turn so relevant CVEs/KEVs are always surfaced.
pub fn auto_cve_posture_sweep(
    prompt: &str,
    active_file: &str,
    active_content: &str,
    cve_db: &CveDatabase,
) -> Option<(Vec<String>, Vec<CveRecord>)> {
    let combined = format!(
        "{}\n{}\n{}",
        prompt,
        active_file,
        active_content.chars().take(1500).collect::<String>()
    )
    .to_ascii_lowercase();

    let mut detected = Vec::new();
    for tok in IT_STACK_TOKENS {
        if combined.contains(tok) && !detected.contains(&(*tok).to_string()) {
            detected.push((*tok).to_string());
            if detected.len() >= 5 {
                break;
            }
        }
    }
    if detected.is_empty() {
        return None;
    }

    let mut seen_ids = HashSet::new();
    let mut records = Vec::new();
    for term in &detected {
        for rec in cve_db.search(term, 3) {
            if seen_ids.insert(rec.id.clone()) {
                records.push(rec);
                if records.len() >= 8 {
                    break;
                }
            }
        }
        if records.len() >= 8 {
            break;
        }
    }
    if records.is_empty() {
        return None;
    }
    Some((detected, records))
}

fn grep_walk(dir: &Path, pattern: &str, depth: usize, hits: &mut Vec<String>) {
    if depth > 6 || hits.len() >= 60 || pattern.is_empty() {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for ent in rd.flatten() {
        if hits.len() >= 60 {
            break;
        }
        let p = ent.path();
        let name = ent.file_name().to_string_lossy().to_string();
        if matches!(name.as_str(), ".git" | "target" | "node_modules" | "dist") {
            continue;
        }
        if p.is_dir() {
            grep_walk(&p, pattern, depth + 1, hits);
        } else if let Ok(meta) = ent.metadata() {
            if meta.len() > 512 * 1024 {
                continue;
            }
            if let Ok(txt) = fs::read_to_string(&p) {
                let pat_low = pattern.to_ascii_lowercase();
                for (i, line) in txt.lines().enumerate() {
                    if line.to_ascii_lowercase().contains(&pat_low) {
                        hits.push(format!("{}:{}: {}", p.display(), i + 1, line.trim()));
                        if hits.len() >= 60 {
                            break;
                        }
                    }
                }
            }
        }
    }
}

fn find_walk(dir: &Path, needle: &str, depth: usize, hits: &mut Vec<String>) {
    if depth > 6 || hits.len() >= 80 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for ent in rd.flatten() {
        if hits.len() >= 80 {
            break;
        }
        let p = ent.path();
        let name = ent.file_name().to_string_lossy().to_string();
        if matches!(name.as_str(), ".git" | "target" | "node_modules") {
            continue;
        }
        if needle.is_empty() || name.to_ascii_lowercase().contains(needle) {
            hits.push(p.to_string_lossy().to_string());
        }
        if p.is_dir() {
            find_walk(&p, needle, depth + 1, hits);
        }
    }
}

/// Computes `(max_thinking_chars, num_predict)` dynamically per job complexity and execution stage
/// so complex tasks get full reasoning depth without stalling simple turns.
pub fn compute_dynamic_thinking_budget(
    prompt: &str,
    round: usize,
    total_tools_executed: usize,
    is_self_task: bool,
) -> (usize, i32) {
    let low = prompt.to_ascii_lowercase();
    let complex_kw = [
        "architect",
        "refactor",
        "security",
        "audit",
        "exploit",
        "reverse",
        "investigate",
        "install",
        "debug",
        "build",
        "design",
        "migrate",
        "corpus",
        "cve",
        "analyze",
        "plan",
        "benchmark",
        "diagnose",
    ]
    .iter()
    .any(|kw| low.contains(kw));

    let is_complex = is_self_task
        || prompt.len() > 600
        || prompt.lines().count() >= 6
        || complex_kw;

    if is_complex {
        if round >= 2 && total_tools_executed >= 2 {
            return (16_000, 8192);
        }
        return (18_000, 10240);
    }

    if round == 0 && total_tools_executed == 0 && prompt.len() < 180 && !prompt.contains('\n') {
        return (6_000, 4096);
    }

    (12_000, 6144)
}

/// Returns `true` when raw model output contains an opening tool-call tag
/// (`<tool_call`, `<|tool_call`, `<function=`, or `[tool_calls]`)
/// that could not be parsed (typically because generation cut off mid-JSON).
pub fn has_incomplete_tool_call(raw: &str) -> bool {
    find_tool_call_tag_start(raw).is_some()
}

/// Strips any trailing incomplete tool-call fragment from model text
/// so partial JSON/XML/Gemma tags never render raw in the chat UI or poison subsequent history.
pub fn strip_incomplete_tool_call_tail(raw: &str) -> String {
    match find_tool_call_tag_start(raw) {
        Some(pos) => raw[..pos].trim().to_string(),
        None => raw.trim().to_string(),
    }
}

/// Detects repetitive token/character loops (e.g. `` `t`t`t... ``) at the tail of streaming output.
pub fn detect_repetition_loop(text: &str) -> Option<String> {
    if text.len() < 28 {
        return None;
    }
    let start = if text.len() > 320 {
        let mut idx = text.len() - 320;
        while idx < text.len() && !text.is_char_boundary(idx) {
            idx += 1;
        }
        idx
    } else {
        0
    };
    let chars: Vec<char> = text[start..].chars().collect();
    let n = chars.len();
    for pat_len in 1..=16 {
        let needed = pat_len * 14;
        if n < needed {
            continue;
        }
        let pat = &chars[n - pat_len..];
        let mut all_match = true;
        for rep in 2..=14 {
            let off = n - pat_len * rep;
            if &chars[off..off + pat_len] != pat {
                all_match = false;
                break;
            }
        }
        if all_match {
            let pat_str: String = pat.iter().collect();
            return Some(format!("repeating pattern {:?} x14+", pat_str));
        }
    }
    None
}

/// Detects when a model announces an immediate action (e.g. "Writing one installer to disk now:")
/// without actually emitting a `<tool_call>` block, so the agent loop can auto-nudge forward.
pub fn looks_like_stalled_tool_announcement(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.ends_with(':') || trimmed.ends_with("...") {
        return true;
    }

    let last_line = trimmed
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or(trimmed)
        .trim()
        .to_ascii_lowercase();

    let start = if trimmed.len() > 480 {
        let mut idx = trimmed.len() - 480;
        while idx < trimmed.len() && !trimmed.is_char_boundary(idx) {
            idx += 1;
        }
        idx
    } else {
        0
    };
    let tail_low = trimmed[start..].to_ascii_lowercase();

    const PHRASES: &[&str] = &[
        "i am proceeding",
        "proceeding with",
        "proceeding to",
        "now proceeding",
        "moving on to",
        "moving to ",
        "moving from ",
        "we are moving",
        "moving forward",
        "continuing with",
        "continuing to",
        "i will continue",
        "i'll continue",
        "let's continue",
        "i will now",
        "i'll now",
        "now i will",
        "now i'll",
        "we will now",
        "we are now",
        "now looking for",
        "now checking",
        "now running",
        "now testing",
        "now pulling",
        "next step",
        "next steps",
        "next, i will",
        "next, i'll",
        "up next",
        "current action plan",
        "current progress update",
        "status: developing",
        "status: in progress",
        "still in progress",
        "starting phase",
        "beginning phase",
        "entering phase",
        "executing phase",
        "running phase",
        "starting wave",
        "running wave",
        "wave 1",
        "second wave",
        "next wave",
        "let me run",
        "let me write",
        "let me check",
        "let me inspect",
        "let me investigate",
        "let me probe",
        "let me search",
        "let me fetch",
        "let me build",
        "let me test",
        "let me pull",
        "let me dig",
        "let me map",
        "let me gather",
        "let me verify",
        "writing one installer",
        "to disk now",
        "executing now",
        "launching",
        "installing now",
        "creating the script",
        "writing the script",
        "pulling data",
        "gathering data",
        "digging into",
        "fixing ",
        "updating ",
        "parsing ",
        "extracting ",
        "downloading ",
        "organizing ",
        "re-running ",
        "switching to ",
        "adjusting ",
    ];
    PHRASES.iter().any(|m| tail_low.contains(m) || last_line.contains(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_tool_calls() {
        let raw = r#"Let me check.
<tool_call>{"name":"cve_lookup","args":{"query":"CVE-2021-44228"}}</tool_call>
Also running shell:
<tool_call>
```json
{"name":"run_shell","args":{"command":"Get-Date"}}
```
</tool_call>
Done."#;
        let (clean, calls) = extract_tool_calls(raw);
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].name, "cve_lookup");
        assert_eq!(calls[1].name, "run_shell");
        assert!(!clean.contains("<tool_call>"));
        assert!(clean.contains("Let me check."));
    }

    #[test]
    fn test_extract_tool_calls_qwen3_variants() {
        // 1. "arguments" alias + stringified JSON
        let raw1 = r#"<tool_call>{"name":"investigate_target","arguments":"{\"target\":\"foxnews.com\"}"}</tool_call>"#;
        let (_, c1) = extract_tool_calls(raw1);
        assert_eq!(c1.len(), 1);
        assert_eq!(c1[0].name, "investigate_target");
        assert_eq!(c1[0].args["target"], "foxnews.com");

        // 2. JSON array of parallel calls inside one block
        let raw2 = r#"Starting Wave 1:
<tool_call>[{"name":"mux_status","arguments":{}},{"name":"investigate_target","arguments":{"target":"foxnews.com"}}]</tool_call>"#;
        let (clean2, c2) = extract_tool_calls(raw2);
        assert_eq!(c2.len(), 2);
        assert_eq!(c2[0].name, "mux_status");
        assert_eq!(c2[1].name, "investigate_target");
        assert_eq!(clean2, "Starting Wave 1:");

        // 3. Multiple stacked JSON objects in one block
        let raw3 = "<tool_call>\n{\"name\":\"mux_status\",\"arguments\":{}}\n{\"name\":\"cve_lookup\",\"arguments\":{\"query\":\"log4shell\"}}\n</tool_call>";
        let (_, c3) = extract_tool_calls(raw3);
        assert_eq!(c3.len(), 2);

        // 4. Qwen3 XML <function=...> syntax
        let raw4 = "<tool_call><function=investigate_target><parameter=target>foxnews.com</parameter></function></tool_call>";
        let (_, c4) = extract_tool_calls(raw4);
        assert_eq!(c4.len(), 1);
        assert_eq!(c4[0].name, "investigate_target");
        assert_eq!(c4[0].args["target"], "foxnews.com");

        // 5. Unclosed trailing <tool_call>
        let raw5 = "Running mux check:\n<tool_call>{\"name\":\"mux_status\",\"arguments\":{}}";
        let (clean5, c5) = extract_tool_calls(raw5);
        assert_eq!(c5.len(), 1);
        assert_eq!(c5[0].name, "mux_status");
        assert_eq!(clean5, "Running mux check:");

        // 6. Ollama native function wrapper
        let c6 = parse_value_to_tool_calls(json!({"function":{"name":"cve_lookup","arguments":{"query":"log4shell"}}}));
        assert_eq!(c6.len(), 1);
        assert_eq!(c6[0].name, "cve_lookup");
        assert_eq!(c6[0].args["query"], "log4shell");
    }

    #[test]
    fn test_auto_cve_posture_sweep() {
        let dir = std::env::temp_dir().join("stalwart_sweep_unit_test");
        let _ = std::fs::remove_dir_all(&dir);
        let db = CveDatabase::new(&dir);
        db.upsert_many(vec![CveRecord {
            id: "CVE-2024-99999".into(),
            description: "Nginx HTTP/2 denial of service".into(),
            cvss_score: Some(8.6),
            cvss_severity: "HIGH".into(),
            vendors: vec!["nginx".into()],
            products: vec!["nginx".into()],
            in_kev: true,
            ..Default::default()
        }]);
        let found = auto_cve_posture_sweep("Check my nginx reverse proxy config", "", "", &db);
        assert!(found.is_some());
        let (terms, recs) = found.unwrap();
        assert!(terms.contains(&"nginx".to_string()));
        assert_eq!(recs[0].id, "CVE-2024-99999");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_detect_repetition_loop() {
        let normal = "Get-Command git, go, python | Select-Object Name, Source";
        assert!(detect_repetition_loop(normal).is_none());

        let rep_tab = "`t".repeat(25);
        assert!(detect_repetition_loop(&rep_tab).is_some());

        let rep_seq = format!("prefix text {}", "abc".repeat(16));
        assert!(detect_repetition_loop(&rep_seq).is_some());
    }

    #[test]
    fn test_compute_dynamic_thinking_budget() {
        let (max_simple, pred_simple) = compute_dynamic_thinking_budget("hi there", 0, 0, false);
        assert_eq!(max_simple, 6_000);
        assert_eq!(pred_simple, 4096);

        let (max_std, pred_std) = compute_dynamic_thinking_budget(
            "Please summarize each file in this folder, list the exports so I can compare the module layout cleanly across the crates, and note any minor warning cleanup we might want to check later.",
            0,
            0,
            false,
        );
        assert_eq!(max_std, 12_000);
        assert_eq!(pred_std, 6144);

        let (max_complex, pred_complex) = compute_dynamic_thinking_budget("install the following 300 tools and audit security", 0, 0, false);
        assert_eq!(max_complex, 18_000);
        assert_eq!(pred_complex, 10240);

        let (max_deep, pred_deep) = compute_dynamic_thinking_budget("audit security", 3, 4, true);
        assert_eq!(max_deep, 16_000);
        assert_eq!(pred_deep, 8192);
    }

    #[test]
    fn test_incomplete_tool_call_helpers() {
        assert!(has_incomplete_tool_call("<tool_call>{\""));
        assert!(has_incomplete_tool_call("<tool_call>{\"name\":\"write_file\",\"args\":{\"content\":\"abc"));
        assert!(!has_incomplete_tool_call("All done."));

        assert_eq!(
            strip_incomplete_tool_call_tail("Checking hosts now.\n<tool_call>{\"name\":\"write_file\""),
            "Checking hosts now."
        );
        assert_eq!(strip_incomplete_tool_call_tail("<tool_call>{\""), "");
        assert_eq!(strip_incomplete_tool_call_tail("Clean summary."), "Clean summary.");
    }

    #[test]
    fn test_looks_like_stalled_tool_announcement() {
        assert!(looks_like_stalled_tool_announcement("Writing one installer to disk now:"));
        assert!(looks_like_stalled_tool_announcement("Starting Wave 1 — mux status + primary targets in parallel:"));
        assert!(looks_like_stalled_tool_announcement("Let me run the installer script now"));
        assert!(looks_like_stalled_tool_announcement("I will now check the build output and fix any errors."));
        assert!(looks_like_stalled_tool_announcement("Current Progress Update: Target Status: Developing. We are moving from searching his name to mapping his security perimeter. Proceeding with next phase."));

        let long_mid_job = format!(
            "{}\n\nI am proceeding with a deeper analysis of their infrastructure footprint and high-value asset locations.",
            "Phase A notes and background findings. ".repeat(60)
        );
        assert!(long_mid_job.len() > 1600);
        assert!(looks_like_stalled_tool_announcement(&long_mid_job));

        assert!(!looks_like_stalled_tool_announcement("Installed 12 tools cleanly into PATH."));
        assert!(!looks_like_stalled_tool_announcement("All 37 tools installed and verified on PATH."));
        assert!(!looks_like_stalled_tool_announcement("The server listens on 127.0.0.1:4173."));
        assert!(!looks_like_stalled_tool_announcement(""));
    }

    #[test]
    fn test_extract_tool_calls_from_thinking_with_gemma_delimiter() {
        let thinking = r#"The user wants to check backends and CVEs.
<tool_call>{"name":"deep_web_search","args":{"query":"'Rupert Murdoch' home address 'security firm'"}}</tool_call>
<tool_call>{"name":"investigate_target","args":{"target":"dev-purge.tools.foxnews.com/config"}}</tool_call>
<tool_call>{"name":"cve_lookup","args":{"query":"citrix netscaler CVE-2019-12989"}}</tool_call>
◁"▷}"#;
        let (_clean, calls) = extract_tool_calls(thinking);
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].name, "deep_web_search");
        assert_eq!(calls[1].name, "investigate_target");
        assert_eq!(calls[2].name, "cve_lookup");
        assert_eq!(calls[2].args["query"], "citrix netscaler CVE-2019-12989");
    }

    #[test]
    fn test_assemview_route_classification_and_prompt() {
        let route = classify_tool_route("assemview", true, Some("127.0.0.1:9050"), None, None);
        assert_eq!(route["path_kind"], "local");
        assert_eq!(route["isp_visible"], false);

        let sys = build_agent_system_prompt(
            "Full access",
            Path::new("."),
            Path::new("C:\\opt\\stalwart"),
            4693,
            1200,
            Some("127.0.0.1:9050"),
            None,
            true,
            None,
            &[],
            &[],
        );
        assert!(sys.contains("assemview:"));
        assert!(sys.contains("127.0.0.1:17890"));
        assert!(sys.contains("update_workspace_pane:"));
        assert!(sys.contains("safe_self_modify:"));
        assert!(sys.contains("save_skill:"));
        assert!(sys.contains("Own Source Repo (Self-Repair):"));
    }

    #[test]
    fn test_workspace_pane_and_safe_self_modify_routing() {
        let ws_route = classify_tool_route("update_workspace_pane", true, Some("127.0.0.1:9050"), None, None);
        assert_eq!(ws_route["path_kind"], "local");
        assert_eq!(ws_route["isp_visible"], false);

        let sm_route = classify_tool_route("safe_self_modify", true, Some("127.0.0.1:9050"), None, None);
        assert_eq!(sm_route["path_kind"], "local");
        assert_eq!(sm_route["isp_visible"], false);

        let patch = normalize_workspace_pane_patch(&json!({
            "mode": "merge",
            "domain": "Reverse Engineering",
            "title": "PE Analysis",
            "gauge": { "label": "Coverage", "percent": 142.4, "status": "ACTIVE", "tone": "OK" },
            "sections": [{ "id": "mods", "title": "Modules", "kind": "cards", "items": [] }]
        }));
        assert_eq!(patch["mode"], "merge");
        assert_eq!(patch["gauge"]["percent"], 100);
        assert_eq!(patch["gauge"]["tone"], "ok");
        assert_eq!(patch["sections"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn test_expand_env_vars_and_aliases_and_crlf() {
        let up = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Test".into());
        assert_eq!(
            expand_env_vars_in_path("$env:USERPROFILE\\DemoProject\\out.txt"),
            format!("{up}\\DemoProject\\out.txt")
        );
        assert_eq!(
            expand_env_vars_in_path("~/scratch/test.ps1"),
            format!("{up}/scratch/test.ps1")
        );

        let args = json!({ "file_path": "src/main.rs", "expression": "document.title" });
        assert_eq!(first_str_arg(&args, &["path", "file_path"]), "src/main.rs");
        assert_eq!(first_str_arg(&args, &["script", "expression"]), "document.title");

        let src = "line1\r\nold_line\r\nline3\r\n";
        let edited = crlf_tolerant_replace(src, "line1\nold_line", "line1\nnew_line").unwrap();
        assert_eq!(edited, "line1\r\nnew_line\r\nline3\r\n");

        assert!(resolve_required_file_path(Path::new("."), "", true).is_err());
    }

    #[test]
    fn test_extract_gemma4_call_and_batch_variants() {
        // Synthetic Gemma 4 web_fetch string with <|"|> delimiters
        let raw1 = r#"<tool_call>call:web_fetch{urls:[<|"|>https://example.com/search?q=rust+tokio<|"|>,<|"|>https://example.com/docs/async<|"|>,<|"|>https://reddit.com/r/rust/search/?q=tokio<|"|>]}<|"|>"#;
        let (clean1, c1) = extract_tool_calls(raw1);
        assert_eq!(clean1, "");
        assert_eq!(c1.len(), 1);
        assert_eq!(c1[0].name, "web_fetch");
        let urls1 = extract_string_batch(&c1[0].args, &["urls", "url"], &["url", "href"], 5);
        assert_eq!(urls1.len(), 3);
        assert_eq!(urls1[2], "https://reddit.com/r/rust/search/?q=tokio");

        // Synthetic Gemma 4 <|tool_call> with unquoted keys and array-of-objects query
        let raw2 = r#"<|tool_call>call:deep_web_search{query:[{query:"rust async runtime docs"},{query:"rust tokio tutorial"}]}<|"|>"#;
        let (clean2, c2) = extract_tool_calls(raw2);
        assert_eq!(clean2, "");
        assert_eq!(c2.len(), 1);
        assert_eq!(c2[0].name, "deep_web_search");
        let q2 = extract_string_batch(&c2[0].args, &["queries", "query"], &["query", "q"], 8);
        assert_eq!(q2, vec!["rust async runtime docs", "rust tokio tutorial"]);

        // Unclosed Gemma 4 call at EOF + incomplete tail helper checks
        let raw3 = r#"<|tool_call>call:media_organize{dir:<|"|>$env:USERPROFILE\Media<|"|>}"#;
        let (clean3, c3) = extract_tool_calls(raw3);
        assert_eq!(clean3, "");
        assert_eq!(c3.len(), 1);
        assert_eq!(c3[0].name, "media_organize");
        assert_eq!(c3[0].args["dir"], "$env:USERPROFILE\\Media");

        assert!(has_incomplete_tool_call("<|tool_call>call:web_fetch{urls:["));
        assert_eq!(
            strip_incomplete_tool_call_tail("Working...\n<|tool_call>call:web"),
            "Working..."
        );
    }

    #[test]
    fn test_tool_result_looks_failed_and_auto_recall_skills() {
        assert!(tool_result_looks_failed("web_fetch", "BLOCKED_BY_ANTIBOT: Cloudflare challenge", "done"));
        assert!(tool_result_looks_failed("web_search", "Error: failed over Tor", "done"));
        assert!(tool_result_looks_failed("web_search", "Web search: 0 hits", "done"));
        assert!(tool_result_looks_failed("web_fetch", "Any output", "blocked"));
        assert_eq!(
            classify_tool_error_tag("run_shell", "exit_ok=false\nSomething failed", "done"),
            Some("nonzero_exit")
        );
        assert_eq!(
            classify_tool_error_tag("write_file", "Wrote 100 bytes\nPS1_SYNTAX_ERROR:\nLine 2:1 Unexpected token", "done"),
            Some("ps_syntax_error")
        );
        assert_eq!(
            classify_tool_error_tag("run_shell", "exit_ok=true\nParserError: unexpected token", "done"),
            Some("ps_syntax_error")
        );
        assert_eq!(
            classify_tool_error_tag("run_shell", "exit_ok=true\nFullyQualifiedErrorId : CommandNotFoundException", "done"),
            Some("ps_runtime_error")
        );
        assert_eq!(
            classify_tool_error_tag("web_fetch", "BLOCKED_BY_ANTIBOT: Cloudflare challenge", "done"),
            Some("antibot")
        );
        assert!(!tool_result_looks_failed("search_skills", "No skills matched query='foo'", "done"));
        assert!(!tool_result_looks_failed("web_fetch", "HTTP 200 OK body loaded cleanly", "done"));

        let temp_root = std::env::temp_dir().join(format!("stalwart-recall-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_root);
        let skill_dir = temp_root.join("skills").join("learned-video-sort");
        fs::create_dir_all(&skill_dir).unwrap();
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: learned-video-sort\ndescription: Sort downloaded videos into dated folders\n---\n\n# Video Sort\n\nUse `media_organize` with `organize_by=type`.\n",
        )
        .unwrap();
        fs::write(
            skill_dir.join(".stalwart-skill.json"),
            r#"{"source":"self-learned"}"#,
        )
        .unwrap();

        let skills = discover_skills(&temp_root, &std::collections::HashMap::new());
        let recalled = auto_recall_skills_for_prompt(
            "sort downloaded videos into folders",
            &temp_root,
            &skills,
            2,
        );
        assert!(recalled.contains("AUTO-RECALLED LEARNED PLAYBOOKS"));
        assert!(recalled.contains("learned-video-sort"));
        assert!(recalled.contains("media_organize"));

        let unrelated = auto_recall_skills_for_prompt(
            "what is the weather outside today",
            &temp_root,
            &skills,
            2,
        );
        assert!(unrelated.is_empty());

        let _ = fs::remove_dir_all(&temp_root);
    }
}
