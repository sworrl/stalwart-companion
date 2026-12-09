use crate::error::CoreError;
use crate::privacy::PrivacyManager;
use crate::process::run_hidden_command;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use chrono::{DateTime, Local};
use futures_util::StreamExt;
use regex::Regex;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaCandidate {
    pub url: String,
    pub kind: String, // "image" | "video"
    pub source: String,
    pub title: String,
    #[serde(default)]
    pub referer: String,
    #[serde(default)]
    pub thumb_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaItem {
    pub id: String,
    pub title: String,
    pub file_path: String,
    pub raw_url: String,
    #[serde(default)]
    pub thumb_path: String,
    #[serde(default)]
    pub thumb_url: String,
    pub media_kind: String, // "image" | "video"
    pub mime: String,
    pub ext: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub width: u32,
    #[serde(default)]
    pub height: u32,
    #[serde(default)]
    pub duration_secs: f64,
    #[serde(default)]
    pub codec: String,
    pub sha256: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub source_url: String,
    #[serde(default)]
    pub modified: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaHarvestReport {
    pub route_label: String,
    pub routed_via_tor: bool,
    pub routed_via_proton: bool,
    pub candidates: Vec<MediaCandidate>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaDownloadReport {
    pub dest_dir: String,
    pub route_label: String,
    pub items: Vec<MediaItem>,
    pub manifest_path: String,
    pub total_images: usize,
    pub total_videos: usize,
    pub duplicates_skipped: usize,
    pub rejected_non_media: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisionFrameItem {
    pub path: String,
    pub media_kind: String,
    pub width: u32,
    pub height: u32,
    pub duration_secs: f64,
    pub codec: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub preview_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VisionFrameReport {
    pub items: Vec<VisionFrameItem>,
    pub images_b64: Vec<String>,
}

fn encode_url_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn clean_path_str(p: &Path) -> String {
    let s = p.to_string_lossy();
    let stripped = if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s.into_owned()
    };
    stripped.replace('\\', "/")
}

fn display_path_for_ui(abs: &Path, work_dir: &Path) -> String {
    let root_canon = fs::canonicalize(work_dir).unwrap_or_else(|_| work_dir.to_path_buf());
    let abs_canon = fs::canonicalize(abs).unwrap_or_else(|_| abs.to_path_buf());
    if let Ok(rel) = abs_canon.strip_prefix(&root_canon) {
        return rel.to_string_lossy().replace('\\', "/");
    }
    clean_path_str(&abs_canon)
}

fn decode_entities(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#34;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("\\u0026", "&")
        .replace("\\/", "/")
}

fn sanitize_filename_stem(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let collapsed = cleaned.trim_matches(|c| c == '_' || c == '.');
    let out: String = collapsed.chars().take(64).collect();
    if out.is_empty() {
        fallback.to_string()
    } else {
        out
    }
}

fn origin_referer(url: &str) -> Option<String> {
    let low = url.to_ascii_lowercase();
    let scheme_end = if low.starts_with("https://") {
        8
    } else if low.starts_with("http://") {
        7
    } else {
        return None;
    };
    let host_end = url[scheme_end..]
        .find('/')
        .map(|p| scheme_end + p)
        .unwrap_or(url.len());
    Some(format!("{}/", &url[..host_end]))
}

fn resolve_candidate_url(base_url: &str, raw: &str) -> Option<String> {
    let dec = decode_entities(raw.trim());
    let trimmed = dec.trim().trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty()
        || trimmed.starts_with("data:")
        || trimmed.starts_with("javascript:")
        || trimmed.starts_with("blob:")
        || trimmed.starts_with('#')
    {
        return None;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.starts_with("http://") || low.starts_with("https://") {
        return Some(trimmed.to_string());
    }
    let base_scheme = if base_url.to_ascii_lowercase().starts_with("https://") {
        "https:"
    } else {
        "http:"
    };
    if trimmed.starts_with("//") {
        return Some(format!("{base_scheme}{trimmed}"));
    }
    let parsed_origin = origin_referer(base_url)?;
    let origin_no_slash = parsed_origin.trim_end_matches('/');
    if trimmed.starts_with('/') {
        return Some(format!("{origin_no_slash}{trimmed}"));
    }
    let base_dir = base_url
        .rsplit_once('/')
        .map(|(dir, _)| dir)
        .unwrap_or(origin_no_slash);
    Some(format!("{base_dir}/{trimmed}"))
}

fn looks_like_junk_ui_asset(url: &str) -> bool {
    let low = url.to_ascii_lowercase();
    low.contains("favicon")
        || low.contains("1x1")
        || low.contains("spacer.")
        || low.contains("blank.gif")
        || low.contains("/sprite")
        || low.contains(".svg")
        || low.contains("doubleclick.net")
        || low.contains("google-analytics")
        || low.contains("pixel.")
}

fn infer_kind_from_url_or_mime(url: &str, mime: Option<&str>) -> Option<&'static str> {
    if let Some(m) = mime {
        let ml = m.to_ascii_lowercase();
        if ml.starts_with("video/") {
            return Some("video");
        }
        if ml.starts_with("image/") && !ml.contains("svg") {
            return Some("image");
        }
    }
    let clean = url.split(['?', '#']).next().unwrap_or(url).to_ascii_lowercase();
    if clean.ends_with(".mp4")
        || clean.ends_with(".webm")
        || clean.ends_with(".mov")
        || clean.ends_with(".mkv")
        || clean.ends_with(".m4v")
        || clean.ends_with(".avi")
        || clean.ends_with(".ogv")
    {
        return Some("video");
    }
    if clean.ends_with(".jpg")
        || clean.ends_with(".jpeg")
        || clean.ends_with(".png")
        || clean.ends_with(".webp")
        || clean.ends_with(".gif")
        || clean.ends_with(".bmp")
        || clean.ends_with(".avif")
    {
        return Some("image");
    }
    None
}

/// Sniffs magic bytes (and validates against disguised HTML/XML error pages),
/// returning `Some((media_kind, mime, ext))` only for real binary image or video payloads.
pub fn sniff_media_kind_and_ext(
    bytes: &[u8],
    content_type: Option<&str>,
    url_or_name: Option<&str>,
) -> Option<(&'static str, &'static str, &'static str)> {
    if bytes.len() < 12 {
        return None;
    }
    let head = &bytes[..bytes.len().min(512)];
    let head_ascii = String::from_utf8_lossy(head).trim_start().to_ascii_lowercase();
    if head_ascii.starts_with("<!doctype")
        || head_ascii.starts_with("<html")
        || head_ascii.starts_with("<head")
        || head_ascii.starts_with("<body")
        || head_ascii.starts_with("<svg")
        || head_ascii.starts_with("<?xml")
        || head_ascii.starts_with("access denied")
        || (head_ascii.starts_with('{') && head_ascii.contains("\"error\""))
    {
        return None;
    }

    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(("image", "image/jpeg", "jpg"));
    }
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some(("image", "image/png", "png"));
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some(("image", "image/gif", "gif"));
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(("image", "image/webp", "webp"));
    }
    if bytes.starts_with(b"BM") && bytes.len() >= 54 {
        return Some(("image", "image/bmp", "bmp"));
    }
    if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        let header_slice = &bytes[..bytes.len().min(128)];
        let is_mkv = header_slice.windows(8).any(|w| w == b"matroska");
        if is_mkv {
            return Some(("video", "video/x-matroska", "mkv"));
        }
        return Some(("video", "video/webm", "webm"));
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"AVI " {
        return Some(("video", "video/x-msvideo", "avi"));
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        let brand = &bytes[8..12];
        if brand == b"avif" || brand == b"avis" || brand == b"mif1" {
            return Some(("image", "image/avif", "avif"));
        }
        if brand == b"qt  " {
            return Some(("video", "video/quicktime", "mov"));
        }
        return Some(("video", "video/mp4", "mp4"));
    }
    if bytes.starts_with(b"OggS") {
        return Some(("video", "video/ogg", "ogv"));
    }

    // Fallback only if server explicitly declared non-SVG image/video MIME and payload isn't text
    let non_text = head.contains(&0) || std::str::from_utf8(head).is_err();
    if non_text {
        if let Some(ct) = content_type {
            let ctl = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
            match ctl.as_str() {
                "image/jpeg" | "image/jpg" => return Some(("image", "image/jpeg", "jpg")),
                "image/png" => return Some(("image", "image/png", "png")),
                "image/webp" => return Some(("image", "image/webp", "webp")),
                "image/gif" => return Some(("image", "image/gif", "gif")),
                "video/mp4" => return Some(("video", "video/mp4", "mp4")),
                "video/webm" => return Some(("video", "video/webm", "webm")),
                "video/quicktime" => return Some(("video", "video/quicktime", "mov")),
                _ => {}
            }
        }
        if let Some(u) = url_or_name {
            if let Some(k) = infer_kind_from_url_or_mime(u, None) {
                let clean = u.split(['?', '#']).next().unwrap_or(u).to_ascii_lowercase();
                if k == "video" && clean.ends_with(".mp4") {
                    return Some(("video", "video/mp4", "mp4"));
                }
            }
        }
    }
    None
}

/// Reads image pixel `(width, height)` cleanly from PNG, GIF, WebP, or JPEG headers without external decoders.
pub fn read_image_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    // PNG
    if bytes.len() >= 24 && bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        return Some((w, h));
    }
    // GIF
    if bytes.len() >= 10 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        let w = u16::from_le_bytes([bytes[6], bytes[7]]) as u32;
        let h = u16::from_le_bytes([bytes[8], bytes[9]]) as u32;
        return Some((w, h));
    }
    // WEBP
    if bytes.len() >= 30 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        match &bytes[12..16] {
            b"VP8 " if bytes.len() >= 30 => {
                let w = (u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3FFF) as u32;
                let h = (u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3FFF) as u32;
                return Some((w, h));
            }
            b"VP8L" if bytes.len() >= 25 => {
                let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
                let w = (bits & 0x3FFF) + 1;
                let h = ((bits >> 14) & 0x3FFF) + 1;
                return Some((w, h));
            }
            b"VP8X" if bytes.len() >= 30 => {
                let w = 1 + (bytes[24] as u32) + ((bytes[25] as u32) << 8) + ((bytes[26] as u32) << 16);
                let h = 1 + (bytes[27] as u32) + ((bytes[28] as u32) << 8) + ((bytes[29] as u32) << 16);
                return Some((w, h));
            }
            _ => {}
        }
    }
    // JPEG SOF marker scan
    if bytes.len() >= 4 && bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        let mut i = 2usize;
        while i + 9 < bytes.len() {
            if bytes[i] != 0xFF {
                i += 1;
                continue;
            }
            while i < bytes.len() && bytes[i] == 0xFF {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let marker = bytes[i];
            i += 1;
            if marker == 0xD9 || marker == 0xDA {
                break;
            }
            if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
                continue;
            }
            if i + 2 > bytes.len() {
                break;
            }
            let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
            if matches!(
                marker,
                0xC0 | 0xC1 | 0xC2 | 0xC3 | 0xC5 | 0xC6 | 0xC7 | 0xC9 | 0xCA | 0xCB | 0xCD | 0xCE | 0xCF
            ) && i + 7 <= bytes.len()
            {
                let h = u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]) as u32;
                let w = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
                return Some((w, h));
            }
            if seg_len < 2 {
                break;
            }
            i += seg_len;
        }
    }
    None
}

async fn probe_video_with_ffprobe(path: &Path) -> (u32, u32, f64, String) {
    let p_str = path.to_string_lossy().to_string();
    let res = run_hidden_command(
        "ffprobe",
        &[
            "-v",
            "error",
            "-show_entries",
            "stream=width,height,codec_name:format=duration",
            "-of",
            "json",
            &p_str,
        ],
        None,
        Duration::from_secs(15),
    )
    .await;
    if let Ok((true, out)) = res {
        if let Ok(v) = serde_json::from_str::<Value>(&out) {
            let mut w = 0u32;
            let mut h = 0u32;
            let mut codec = String::new();
            if let Some(streams) = v.get("streams").and_then(|s| s.as_array()) {
                for st in streams {
                    let sw = st.get("width").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                    let sh = st.get("height").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                    if sw > 0 && sh > 0 {
                        w = sw;
                        h = sh;
                        codec = st
                            .get("codec_name")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string();
                        break;
                    }
                }
            }
            let dur = v
                .get("format")
                .and_then(|f| f.get("duration"))
                .and_then(|d| d.as_str())
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(0.0);
            return (w, h, dur, codec);
        }
    }
    (0, 0, 0.0, String::new())
}

async fn generate_video_poster(video_path: &Path, thumb_path: &Path) -> bool {
    if let Some(parent) = thumb_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if thumb_path.is_file() && fs::metadata(thumb_path).map(|m| m.len() > 256).unwrap_or(false) {
        return true;
    }
    let vp = video_path.to_string_lossy().to_string();
    let tp = thumb_path.to_string_lossy().to_string();
    for seek in ["00:00:01", "00:00:00"] {
        let res = run_hidden_command(
            "ffmpeg",
            &[
                "-y",
                "-ss",
                seek,
                "-i",
                &vp,
                "-frames:v",
                "1",
                "-vf",
                "scale='min(640,iw)':-2",
                "-q:v",
                "4",
                &tp,
            ],
            None,
            Duration::from_secs(20),
        )
        .await;
        if let Ok((true, _)) = res {
            if thumb_path.is_file() && fs::metadata(thumb_path).map(|m| m.len() > 256).unwrap_or(false) {
                return true;
            }
        }
    }
    false
}

/// Extracts full-size `murl` images from Bing Images HTML (`m="{...}"` JSON payloads).
pub fn extract_media_from_bing_images_html(html: &str, referer: &str) -> Vec<MediaCandidate> {
    let re = Regex::new(r#"(?is)\sm=(?:"([^"]+)"|'([^']+)')"#).unwrap();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for cap in re.captures_iter(html) {
        let raw_attr = cap.get(1).or_else(|| cap.get(2)).map(|m| m.as_str()).unwrap_or("");
        let dec = decode_entities(raw_attr);
        let Ok(val) = serde_json::from_str::<Value>(&dec) else {
            continue;
        };
        let murl = val.get("murl").and_then(|v| v.as_str()).unwrap_or("").trim();
        if murl.is_empty() || !murl.starts_with("http") || looks_like_junk_ui_asset(murl) {
            continue;
        }
        if !seen.insert(murl.to_ascii_lowercase()) {
            continue;
        }
        let title = val
            .get("t")
            .and_then(|v| v.as_str())
            .unwrap_or("Bing Image")
            .trim()
            .to_string();
        let turl = val.get("turl").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let purl = val.get("purl").and_then(|v| v.as_str()).unwrap_or(referer).trim().to_string();
        out.push(MediaCandidate {
            url: murl.to_string(),
            kind: "image".into(),
            source: "Bing Images".into(),
            title,
            referer: purl,
            thumb_url: turl,
        });
    }
    out
}

/// Extracts direct video URLs and video pages from Bing Videos HTML.
pub fn extract_media_from_bing_videos_html(html: &str, referer: &str) -> Vec<MediaCandidate> {
    let vr_re = Regex::new(r#"(?is)vrhm=(?:"([^"]+)"|'([^']+)')"#).unwrap();
    let m_re = Regex::new(r#"(?is)\sm=(?:"([^"]+)"|'([^']+)')"#).unwrap();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for re in [&vr_re, &m_re] {
        for cap in re.captures_iter(html) {
            let raw = cap.get(1).or_else(|| cap.get(2)).map(|m| m.as_str()).unwrap_or("");
            let dec = decode_entities(raw);
            let Ok(val) = serde_json::from_str::<Value>(&dec) else {
                continue;
            };
            let cand = val
                .get("murl")
                .or_else(|| val.get("vidurl"))
                .or_else(|| val.get("purl"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if cand.is_empty() || !cand.starts_with("http") {
                continue;
            }
            if !seen.insert(cand.to_ascii_lowercase()) {
                continue;
            }
            let title = val
                .get("vt")
                .or_else(|| val.get("t"))
                .and_then(|v| v.as_str())
                .unwrap_or("Bing Video")
                .trim()
                .to_string();
            let turl = val.get("turl").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let kind = if infer_kind_from_url_or_mime(cand, None) == Some("image") {
                "image"
            } else {
                "video"
            };
            out.push(MediaCandidate {
                url: cand.to_string(),
                kind: kind.into(),
                source: "Bing Videos".into(),
                title,
                referer: referer.to_string(),
                thumb_url: turl,
            });
        }
    }
    out
}

/// Extracts direct images and `reddit_video` MP4 URLs from Reddit search/subreddit JSON payloads.
pub fn extract_media_from_reddit_json(body: &str) -> Vec<MediaCandidate> {
    let Ok(val) = serde_json::from_str::<Value>(body) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut push_cand = |url: &str, kind: &str, title: &str, referer: &str| {
        let clean = decode_entities(url).trim().to_string();
        if clean.is_empty() || !clean.starts_with("http") || looks_like_junk_ui_asset(&clean) {
            return;
        }
        if seen.insert(clean.to_ascii_lowercase()) {
            out.push(MediaCandidate {
                url: clean,
                kind: kind.to_string(),
                source: "Reddit Media".into(),
                title: title.to_string(),
                referer: referer.to_string(),
                thumb_url: String::new(),
            });
        }
    };

    let children = val
        .get("data")
        .and_then(|d| d.get("children"))
        .and_then(|c| c.as_array())
        .cloned()
        .unwrap_or_default();
    for ch in children {
        let Some(p) = ch.get("data") else {
            continue;
        };
        let title = p.get("title").and_then(|v| v.as_str()).unwrap_or("Reddit Media");
        let perma = p
            .get("permalink")
            .and_then(|v| v.as_str())
            .map(|s| format!("https://www.reddit.com{s}"))
            .unwrap_or_else(|| "https://www.reddit.com/".into());

        if let Some(rv) = p
            .get("secure_media")
            .or_else(|| p.get("media"))
            .and_then(|m| m.get("reddit_video"))
            .and_then(|rv| rv.get("fallback_url"))
            .and_then(|v| v.as_str())
        {
            push_cand(rv, "video", title, &perma);
        }
        if let Some(u) = p
            .get("url_overridden_by_dest")
            .or_else(|| p.get("url"))
            .and_then(|v| v.as_str())
        {
            if let Some(k) = infer_kind_from_url_or_mime(u, None) {
                push_cand(u, k, title, &perma);
            }
        }
        if let Some(meta) = p.get("media_metadata").and_then(|m| m.as_object()) {
            for (_, item) in meta {
                if let Some(mp4) = item.get("s").and_then(|s| s.get("mp4")).and_then(|v| v.as_str()) {
                    push_cand(mp4, "video", title, &perma);
                } else if let Some(iu) = item.get("s").and_then(|s| s.get("u")).and_then(|v| v.as_str()) {
                    push_cand(iu, "image", title, &perma);
                }
            }
        }
    }
    out
}

/// Extracts high-signal picture and video URLs from any web page's meta tags, `<video>/<source>`,
/// `<img src|data-src|srcset>`, `<a href>`, and inline JSON media URLs.
pub fn extract_media_from_page_html(html: &str, base_url: &str) -> Vec<MediaCandidate> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut push_cand = |raw_u: &str, forced_kind: Option<&str>, title: &str, source: &str| {
        let Some(resolved) = resolve_candidate_url(base_url, raw_u) else {
            return;
        };
        if looks_like_junk_ui_asset(&resolved) {
            return;
        }
        let kind = forced_kind
            .or_else(|| infer_kind_from_url_or_mime(&resolved, None))
            .unwrap_or("image");
        if seen.insert(resolved.to_ascii_lowercase()) {
            out.push(MediaCandidate {
                url: resolved,
                kind: kind.to_string(),
                source: source.to_string(),
                title: title.to_string(),
                referer: base_url.to_string(),
                thumb_url: String::new(),
            });
        }
    };

    let meta_re = Regex::new(
        r#"(?is)<meta[^>]+(?:property|name)=["'](og:video(?::secure_url|:url)?|og:image(?::secure_url|:url)?|twitter:image|twitter:player:stream)["'][^>]+content=["']([^"']+)["']|<meta[^>]+content=["']([^"']+)["'][^>]+(?:property|name)=["'](og:video(?::secure_url|:url)?|og:image(?::secure_url|:url)?|twitter:image|twitter:player:stream)["']"#,
    )
    .unwrap();
    for cap in meta_re.captures_iter(html) {
        let prop = cap.get(1).or_else(|| cap.get(4)).map(|m| m.as_str()).unwrap_or("");
        let val = cap.get(2).or_else(|| cap.get(3)).map(|m| m.as_str()).unwrap_or("");
        let kind = if prop.contains("video") || prop.contains("stream") {
            "video"
        } else {
            "image"
        };
        push_cand(val, Some(kind), "Meta Media", "Page Meta");
    }

    let vid_re = Regex::new(
        r#"(?is)<(?:video|source)[^>]+(?:src|data-src)=["']([^"']+)["']"#,
    )
    .unwrap();
    for cap in vid_re.captures_iter(html) {
        push_cand(&cap[1], Some("video"), "Embedded Video", "HTML Video");
    }

    let srcset_re = Regex::new(r#"(?is)srcset=["']([^"']+)["']"#).unwrap();
    for cap in srcset_re.captures_iter(html) {
        let mut best_u = "";
        let mut best_w = 0u32;
        for part in cap[1].split(',') {
            let mut toks = part.trim().split_whitespace();
            let Some(u) = toks.next() else { continue };
            let w = toks
                .next()
                .and_then(|d| d.trim_end_matches(['w', 'x']).parse::<u32>().ok())
                .unwrap_or(1);
            if w >= best_w {
                best_w = w;
                best_u = u;
            }
        }
        if !best_u.is_empty() {
            push_cand(best_u, Some("image"), "Image Srcset", "HTML Srcset");
        }
    }

    let img_re = Regex::new(
        r#"(?is)<img[^>]+(?:data-original|data-lazy-src|data-src|src)=["']([^"']+)["']"#,
    )
    .unwrap();
    for cap in img_re.captures_iter(html) {
        let raw = &cap[1];
        if infer_kind_from_url_or_mime(raw, None).is_some() || !raw.contains(".php") {
            push_cand(raw, Some("image"), "Page Image", "HTML Img");
        }
    }

    let direct_re = Regex::new(
        r#"(?is)(https?:(?://|\\?/\\?/)[^\s"'<>\\]+?\.(?:jpg|jpeg|png|webp|gif|avif|mp4|webm|mov|m4v|mkv)(?:\?[^\s"'<>]*)?)"#,
    )
    .unwrap();
    for cap in direct_re.captures_iter(html) {
        let unesc = cap[1].replace("\\/", "/");
        if let Some(k) = infer_kind_from_url_or_mime(&unesc, None) {
            push_cand(&unesc, Some(k), "Direct Media URL", "Page Scan");
        }
    }

    out
}

pub async fn harvest_media(
    queries: &[String],
    urls: &[String],
    kind_filter: &str,
    limit: usize,
    clandestine: bool,
    privacy: &PrivacyManager,
) -> Result<MediaHarvestReport, CoreError> {
    let pcfg = privacy.config();
    let enforce_anon = clandestine || pcfg.clandestine || pcfg.block_standard_wire;
    let transport = if enforce_anon {
        Some(privacy.resolve_outbound_client(Some("media")).await?)
    } else {
        None
    };

    let client = match &transport {
        Some(t) => t.client.clone(),
        None => Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .user_agent("Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0")
            .build()?,
    };
    let route_label = transport
        .as_ref()
        .map(|t| t.route_label.clone())
        .unwrap_or_else(|| "Direct".into());
    let routed_via_tor = transport.as_ref().map(|t| t.via_tor).unwrap_or(false);
    let routed_via_proton = transport.as_ref().map(|t| t.via_proton).unwrap_or(false);

    let want_kind = kind_filter.trim().to_ascii_lowercase();
    let cap_limit = limit.clamp(4, 120);
    let mut warnings = Vec::new();
    let mut all_cands: Vec<MediaCandidate> = Vec::new();

    for q in queries.iter().take(6) {
        let q_trim = q.trim();
        if q_trim.is_empty() {
            continue;
        }
        let enc_q = encode_url_component(q_trim);
        let bing_img_url = format!("https://www.bing.com/images/search?q={enc_q}&form=HDRSC2");
        let bing_vid_url = format!("https://www.bing.com/videos/search?q={enc_q}");
        let reddit_url = format!("https://www.reddit.com/search.json?q={enc_q}&include_over_18=on&limit=25");

        let (bi_res, bv_res, rd_res) = tokio::join!(
            async {
                if want_kind == "video" {
                    return Ok(Vec::new());
                }
                let r = client
                    .get(&bing_img_url)
                    .header("Cookie", "SRCHHPGUSR=ADLT=OFF")
                    .timeout(Duration::from_secs(20))
                    .send()
                    .await?;
                let txt = r.text().await?;
                Ok::<Vec<MediaCandidate>, CoreError>(extract_media_from_bing_images_html(&txt, &bing_img_url))
            },
            async {
                if want_kind == "image" {
                    return Ok(Vec::new());
                }
                let r = client
                    .get(&bing_vid_url)
                    .header("Cookie", "SRCHHPGUSR=ADLT=OFF")
                    .timeout(Duration::from_secs(20))
                    .send()
                    .await?;
                let txt = r.text().await?;
                Ok::<Vec<MediaCandidate>, CoreError>(extract_media_from_bing_videos_html(&txt, &bing_vid_url))
            },
            async {
                let r = client
                    .get(&reddit_url)
                    .header("User-Agent", "Mozilla/5.0 (compatible; StalwartCorset/2.5)")
                    .timeout(Duration::from_secs(20))
                    .send()
                    .await?;
                if !r.status().is_success() {
                    return Ok(Vec::new());
                }
                let txt = r.text().await?;
                Ok::<Vec<MediaCandidate>, CoreError>(extract_media_from_reddit_json(&txt))
            }
        );

        match bi_res {
            Ok(v) => all_cands.extend(v),
            Err(e) => warnings.push(format!("Bing Images '{q_trim}': {e}")),
        }
        match bv_res {
            Ok(v) => all_cands.extend(v),
            Err(e) => warnings.push(format!("Bing Videos '{q_trim}': {e}")),
        }
        match rd_res {
            Ok(v) => all_cands.extend(v),
            Err(e) => warnings.push(format!("Reddit Media '{q_trim}': {e}")),
        }
    }

    for raw_url in urls.iter().take(8) {
        let u = raw_url.trim();
        if u.is_empty() {
            continue;
        }
        if let Some(k) = infer_kind_from_url_or_mime(u, None) {
            all_cands.push(MediaCandidate {
                url: u.to_string(),
                kind: k.into(),
                source: "Direct URL".into(),
                title: u.rsplit('/').next().unwrap_or("media").to_string(),
                referer: origin_referer(u).unwrap_or_default(),
                thumb_url: String::new(),
            });
            continue;
        }
        match client.get(u).timeout(Duration::from_secs(25)).send().await {
            Ok(resp) => {
                let ct = resp
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                if let Some(k) = infer_kind_from_url_or_mime(u, ct.as_deref()) {
                    all_cands.push(MediaCandidate {
                        url: u.to_string(),
                        kind: k.into(),
                        source: "Direct Media".into(),
                        title: u.rsplit('/').next().unwrap_or("media").to_string(),
                        referer: origin_referer(u).unwrap_or_default(),
                        thumb_url: String::new(),
                    });
                } else if let Ok(body) = resp.text().await {
                    if u.to_ascii_lowercase().contains(".json") {
                        all_cands.extend(extract_media_from_reddit_json(&body));
                    } else {
                        all_cands.extend(extract_media_from_page_html(&body, u));
                    }
                }
            }
            Err(e) => warnings.push(format!("Fetch '{u}': {e}")),
        }
    }

    let mut seen = HashSet::new();
    let mut filtered = Vec::new();
    for c in all_cands {
        if !want_kind.is_empty() && want_kind != "all" && c.kind != want_kind {
            continue;
        }
        if seen.insert(c.url.to_ascii_lowercase()) {
            filtered.push(c);
            if filtered.len() >= cap_limit {
                break;
            }
        }
    }

    Ok(MediaHarvestReport {
        route_label,
        routed_via_tor,
        routed_via_proton,
        candidates: filtered,
        warnings,
    })
}

fn target_subdir_for_item(organize_by: &str, kind: &str, source_url: &str, category: &str) -> String {
    match organize_by.trim().to_ascii_lowercase().as_str() {
        "flat" | "none" => String::new(),
        "domain" => {
            let host = origin_referer(source_url)
                .map(|o| o.trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/').to_string())
                .unwrap_or_else(|| "local".into());
            sanitize_filename_stem(&host, "local")
        }
        _ => {
            let type_dir = if kind == "video" { "videos" } else { "images" };
            let cat = category.trim();
            if cat.is_empty() || cat.eq_ignore_ascii_case("general") {
                type_dir.into()
            } else {
                format!("{}/{}", sanitize_filename_stem(cat, "misc"), type_dir)
            }
        }
    }
}

fn sha256_file_hex(path: &Path) -> Result<(String, Vec<u8>), CoreError> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut head = Vec::with_capacity(65536);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if head.len() < 65536 {
            let need = 65536 - head.len();
            head.extend_from_slice(&buf[..n.min(need)]);
        }
        hasher.update(&buf[..n]);
    }
    Ok((hex::encode(hasher.finalize()), head))
}

async fn inspect_local_media_file(
    abs: &Path,
    dest_dir: &Path,
    work_dir: &Path,
    sha_hex: String,
    head_bytes: &[u8],
    size_bytes: u64,
    media_kind: &str,
    mime: &str,
    ext: &str,
    category: &str,
    source_url: &str,
) -> MediaItem {
    let mut width = 0u32;
    let mut height = 0u32;
    let mut duration_secs = 0.0;
    let mut codec = String::new();
    let file_disp = display_path_for_ui(abs, work_dir);
    let raw_url = format!("/api/corset/file/raw?path={}", encode_url_component(&file_disp));

    let mut thumb_path_str = String::new();
    let mut thumb_url = raw_url.clone();

    if media_kind == "image" {
        if let Some((w, h)) = read_image_dimensions(head_bytes) {
            width = w;
            height = h;
        }
    } else if media_kind == "video" {
        let (pw, ph, dur, cd) = probe_video_with_ffprobe(abs).await;
        width = pw;
        height = ph;
        duration_secs = dur;
        codec = cd;
        let thumb_file = dest_dir
            .join(".thumbs")
            .join(format!("{}.jpg", &sha_hex[..sha_hex.len().min(12)]));
        if generate_video_poster(abs, &thumb_file).await {
            let td = display_path_for_ui(&thumb_file, work_dir);
            thumb_url = format!("/api/corset/file/raw?path={}", encode_url_component(&td));
            thumb_path_str = td;
        } else {
            thumb_url = String::new();
        }
    }

    let modified = fs::metadata(abs)
        .ok()
        .and_then(|m| m.modified().ok())
        .map(|t| {
            let dt: DateTime<Local> = t.into();
            dt.format("%Y-%m-%d %H:%M:%S").to_string()
        })
        .unwrap_or_default();
    let title = abs
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("media")
        .to_string();

    MediaItem {
        id: sha_hex[..sha_hex.len().min(16)].to_string(),
        title,
        file_path: file_disp,
        raw_url,
        thumb_path: thumb_path_str,
        thumb_url,
        media_kind: media_kind.to_string(),
        mime: mime.to_string(),
        ext: ext.to_string(),
        size_bytes,
        width,
        height,
        duration_secs,
        codec,
        sha256: sha_hex,
        category: category.to_string(),
        source_url: source_url.to_string(),
        modified,
    }
}

fn write_manifest(dest_dir: &Path, items: &[MediaItem], dupes: usize, rejected: usize) -> PathBuf {
    let manifest_path = dest_dir.join("manifest.json");
    let img_c = items.iter().filter(|i| i.media_kind == "image").count();
    let vid_c = items.iter().filter(|i| i.media_kind == "video").count();
    let payload = json!({
        "updated_at": Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "total_items": items.len(),
        "total_images": img_c,
        "total_videos": vid_c,
        "duplicates_skipped": dupes,
        "rejected_non_media": rejected,
        "items": items,
    });
    let _ = fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()),
    );
    manifest_path
}

fn collect_existing_hashes(dest_dir: &Path, existing_hashes: &mut HashSet<String>) {
    let manifest = dest_dir.join("manifest.json");
    if let Ok(txt) = fs::read_to_string(&manifest) {
        if let Ok(v) = serde_json::from_str::<Value>(&txt) {
            if let Some(arr) = v.get("items").and_then(|x| x.as_array()) {
                for it in arr {
                    if let Some(h) = it.get("sha256").and_then(|x| x.as_str()) {
                        if !h.is_empty() {
                            existing_hashes.insert(h.to_string());
                        }
                    }
                }
            }
        }
    }
}

pub async fn download_media_batch(
    urls: &[String],
    dest_dir: &Path,
    work_dir: &Path,
    organize_by: &str,
    category: Option<&str>,
    max_concurrency: usize,
    max_bytes_per_file: u64,
    clandestine: bool,
    privacy: &PrivacyManager,
) -> Result<MediaDownloadReport, CoreError> {
    fs::create_dir_all(dest_dir)?;
    let pcfg = privacy.config();
    let enforce_anon = clandestine || pcfg.clandestine || pcfg.block_standard_wire;
    let transport = if enforce_anon {
        Some(privacy.resolve_outbound_client(Some("media-dl")).await?)
    } else {
        None
    };
    let client = match &transport {
        Some(t) => t.client.clone(),
        None => Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(180))
            .user_agent("Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0")
            .build()?,
    };
    let route_label = transport
        .as_ref()
        .map(|t| t.route_label.clone())
        .unwrap_or_else(|| "Direct".into());

    let mut seen_hashes = HashSet::new();
    collect_existing_hashes(dest_dir, &mut seen_hashes);

    let conc = max_concurrency.clamp(1, 8);
    let max_bytes = max_bytes_per_file.clamp(64 * 1024, 250 * 1024 * 1024);
    let cat_str = category.unwrap_or("").trim().to_string();

    enum DlOutcome {
        Saved(MediaItem),
        Rejected(String),
        Failed(String),
    }

    let sem = Arc::new(tokio::sync::Semaphore::new(conc));
    let mut set = JoinSet::new();
    let mut unique_urls = HashSet::new();

    for (idx, raw_u) in urls.iter().enumerate() {
        let u = raw_u.trim().to_string();
        if u.is_empty() || !u.starts_with("http") || !unique_urls.insert(u.to_ascii_lowercase()) {
            continue;
        }
        let permit_sem = Arc::clone(&sem);
        let c = client.clone();
        let dest = dest_dir.to_path_buf();
        let wd = work_dir.to_path_buf();
        let org = organize_by.to_string();
        let cat = cat_str.clone();

        set.spawn(async move {
            let Ok(_permit) = permit_sem.acquire().await else {
                return DlOutcome::Failed(format!("{u}: semaphore closed"));
            };
            let mut req = c
                .get(&u)
                .timeout(Duration::from_secs(180))
                .header("Accept", "image/avif,image/webp,image/*,video/*,*/*;q=0.8");
            if let Some(ref_u) = origin_referer(&u) {
                req = req.header("Referer", ref_u);
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => return DlOutcome::Failed(format!("{u}: {e}")),
            };
            if !resp.status().is_success() {
                return DlOutcome::Failed(format!("{u}: HTTP {}", resp.status()));
            }
            let ct = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            if let Some(cl) = resp.content_length() {
                if cl > max_bytes {
                    return DlOutcome::Rejected(format!("{u}: size {cl} exceeds limit"));
                }
            }

            let mut buf = Vec::new();
            let mut stream = resp.bytes_stream();
            while let Some(chunk) = stream.next().await {
                match chunk {
                    Ok(b) => {
                        if (buf.len() + b.len()) as u64 > max_bytes {
                            return DlOutcome::Rejected(format!("{u}: streamed payload exceeds limit"));
                        }
                        buf.extend_from_slice(&b);
                    }
                    Err(e) => return DlOutcome::Failed(format!("{u}: stream read error {e}")),
                }
            }

            if buf.len() < 256 {
                return DlOutcome::Rejected(format!("{u}: payload too small ({} bytes)", buf.len()));
            }
            let Some((kind, mime, ext)) = sniff_media_kind_and_ext(&buf, ct.as_deref(), Some(&u)) else {
                return DlOutcome::Rejected(format!("{u}: not a valid binary image/video"));
            };

            let mut hasher = Sha256::new();
            hasher.update(&buf);
            let sha_hex = hex::encode(hasher.finalize());
            let sub = target_subdir_for_item(&org, kind, &u, &cat);
            let out_dir = if sub.is_empty() {
                dest.clone()
            } else {
                dest.join(&sub)
            };
            let _ = fs::create_dir_all(&out_dir);

            let url_base = u
                .split(['?', '#'])
                .next()
                .unwrap_or(&u)
                .rsplit('/')
                .next()
                .unwrap_or("media");
            let raw_stem = url_base.rsplit_once('.').map(|(s, _)| s).unwrap_or(url_base);
            let stem = sanitize_filename_stem(raw_stem, kind);
            let fname = format!("{stem}_{}.{ext}", &sha_hex[..8]);
            let file_path = out_dir.join(&fname);
            if let Err(e) = fs::write(&file_path, &buf) {
                return DlOutcome::Failed(format!("{u}: write error {e}"));
            }

            let head = &buf[..buf.len().min(65536)];
            let item = inspect_local_media_file(
                &file_path,
                &dest,
                &wd,
                sha_hex,
                head,
                buf.len() as u64,
                kind,
                mime,
                ext,
                if cat.is_empty() { sub.as_str() } else { cat.as_str() },
                &u,
            )
            .await;
            let _ = idx;
            DlOutcome::Saved(item)
        });
    }

    let mut new_items = Vec::new();
    let mut dupes = 0usize;
    let mut rejected = 0usize;
    let mut errors = Vec::new();

    while let Some(res) = set.join_next().await {
        match res {
            Ok(DlOutcome::Saved(item)) => {
                if !seen_hashes.insert(item.sha256.clone()) {
                    // Duplicate content already in vault; remove duplicate file copy
                    let clean_fp = Path::new(&item.file_path);
                    let candidate = if clean_fp.is_absolute() {
                        clean_fp.to_path_buf()
                    } else {
                        work_dir.join(clean_fp)
                    };
                    let _ = fs::remove_file(candidate);
                    dupes += 1;
                } else {
                    new_items.push(item);
                }
            }
            Ok(DlOutcome::Rejected(msg)) => {
                rejected += 1;
                if errors.len() < 12 {
                    errors.push(msg);
                }
            }
            Ok(DlOutcome::Failed(msg)) => {
                if errors.len() < 12 {
                    errors.push(msg);
                }
            }
            Err(e) => {
                if errors.len() < 12 {
                    errors.push(format!("Worker join error: {e}"));
                }
            }
        }
    }

    // Re-scan organized directory so returned report + manifest reflect the full curated vault
    let mut report = organize_media_dir(dest_dir, work_dir, organize_by, false, false).await?;
    report.route_label = route_label;
    report.duplicates_skipped += dupes;
    report.rejected_non_media += rejected;
    report.errors.extend(errors);
    if !new_items.is_empty() && report.items.is_empty() {
        report.items = new_items;
    }
    Ok(report)
}

fn walk_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 6 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        let name = ent.file_name().to_string_lossy().to_string();
        if name == ".thumbs" || name == ".git" || name == "manifest.json" {
            continue;
        }
        if p.is_dir() {
            walk_files(&p, depth + 1, out);
        } else if p.is_file() {
            out.push(p);
        }
    }
}

pub async fn organize_media_dir(
    target_dir: &Path,
    work_dir: &Path,
    organize_by: &str,
    remove_corrupt: bool,
    remove_duplicates: bool,
) -> Result<MediaDownloadReport, CoreError> {
    if !target_dir.exists() {
        fs::create_dir_all(target_dir)?;
    }

    // Preserve previous source_url/category metadata by sha256 if manifest already existed
    let mut prev_meta: HashMap<String, (String, String)> = HashMap::new();
    let old_manifest = target_dir.join("manifest.json");
    if let Ok(txt) = fs::read_to_string(&old_manifest) {
        if let Ok(v) = serde_json::from_str::<Value>(&txt) {
            if let Some(arr) = v.get("items").and_then(|x| x.as_array()) {
                for it in arr {
                    if let Some(h) = it.get("sha256").and_then(|x| x.as_str()) {
                        let su = it.get("source_url").and_then(|x| x.as_str()).unwrap_or("").to_string();
                        let cat = it.get("category").and_then(|x| x.as_str()).unwrap_or("").to_string();
                        prev_meta.insert(h.to_string(), (su, cat));
                    }
                }
            }
        }
    }

    let mut files = Vec::new();
    walk_files(target_dir, 0, &mut files);
    files.sort();

    let mut seen_hashes = HashSet::new();
    let mut items = Vec::new();
    let mut dupes = 0usize;
    let mut rejected = 0usize;
    let mut errors = Vec::new();

    for file in files {
        let size = fs::metadata(&file).map(|m| m.len()).unwrap_or(0);
        if size == 0 {
            if remove_corrupt {
                let _ = fs::remove_file(&file);
            }
            rejected += 1;
            continue;
        }
        let Ok((sha_hex, head)) = sha256_file_hex(&file) else {
            continue;
        };
        let fname_str = file.file_name().and_then(|s| s.to_str());
        let Some((kind, mime, ext)) = sniff_media_kind_and_ext(&head, None, fname_str) else {
            // Only remove files whose extension claims to be image/video if remove_corrupt is enabled
            if remove_corrupt && infer_kind_from_url_or_mime(fname_str.unwrap_or(""), None).is_some() {
                let _ = fs::remove_file(&file);
                rejected += 1;
            }
            continue;
        };

        if remove_duplicates && !seen_hashes.insert(sha_hex.clone()) {
            let _ = fs::remove_file(&file);
            dupes += 1;
            continue;
        }

        let (prev_src, prev_cat) = prev_meta.get(&sha_hex).cloned().unwrap_or_default();
        let cat_hint = if !prev_cat.is_empty() {
            prev_cat.clone()
        } else {
            kind.to_string()
        };

        let mut cur_path = file.clone();
        if !organize_by.eq_ignore_ascii_case("keep") {
            let sub = target_subdir_for_item(organize_by, kind, &prev_src, "");
            let dest_sub = if sub.is_empty() {
                target_dir.to_path_buf()
            } else {
                target_dir.join(&sub)
            };
            let _ = fs::create_dir_all(&dest_sub);
            let cur_parent = cur_path.parent().unwrap_or(target_dir);
            if cur_parent != dest_sub {
                let raw_name = cur_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("media");
                let fixed_name = format!("{}.{}", sanitize_filename_stem(raw_name, kind), ext);
                let mut target_file = dest_sub.join(&fixed_name);
                if target_file.exists() && target_file != cur_path {
                    target_file = dest_sub.join(format!(
                        "{}_{}.{ext}",
                        sanitize_filename_stem(raw_name, kind),
                        &sha_hex[..6]
                    ));
                }
                if fs::rename(&cur_path, &target_file).is_ok() {
                    cur_path = target_file;
                } else if let Err(e) = fs::copy(&cur_path, &target_file).and_then(|_| fs::remove_file(&cur_path)) {
                    errors.push(format!("Move failed {}: {e}", cur_path.display()));
                } else {
                    cur_path = target_file;
                }
            }
        }

        let item = inspect_local_media_file(
            &cur_path,
            target_dir,
            work_dir,
            sha_hex,
            &head,
            size,
            kind,
            mime,
            ext,
            &cat_hint,
            &prev_src,
        )
        .await;
        items.push(item);
    }

    let manifest_path = write_manifest(target_dir, &items, dupes, rejected);
    let total_images = items.iter().filter(|i| i.media_kind == "image").count();
    let total_videos = items.iter().filter(|i| i.media_kind == "video").count();

    Ok(MediaDownloadReport {
        dest_dir: display_path_for_ui(target_dir, work_dir),
        route_label: "LOCAL WORKSTATION".into(),
        items,
        manifest_path: display_path_for_ui(&manifest_path, work_dir),
        total_images,
        total_videos,
        duplicates_skipped: dupes,
        rejected_non_media: rejected,
        errors,
    })
}

/// Builds an `update_workspace_pane`-compatible JSON patch containing a `kind: "media"` visual gallery section.
pub fn build_media_workspace_patch(
    dest_dir: &Path,
    work_dir: &Path,
    report: &MediaDownloadReport,
) -> Value {
    let dir_label = display_path_for_ui(dest_dir, work_dir);
    let ws_items: Vec<Value> = report
        .items
        .iter()
        .take(60)
        .map(|it| {
            let dims = if it.width > 0 && it.height > 0 {
                format!("{}x{}", it.width, it.height)
            } else {
                String::new()
            };
            let dur = if it.duration_secs > 0.0 {
                let s = it.duration_secs.round() as u64;
                format!(" · {}:{:02}", s / 60, s % 60)
            } else {
                String::new()
            };
            let size_kb = (it.size_bytes as f64) / 1024.0;
            let size_txt = if size_kb >= 1024.0 {
                format!("{:.1} MB", size_kb / 1024.0)
            } else {
                format!("{:.0} KB", size_kb.max(1.0))
            };
            json!({
                "id": format!("media-{}", it.id),
                "title": it.title,
                "detail": format!("{}{}{} · {}", it.ext.to_uppercase(), if dims.is_empty() { String::new() } else { format!(" · {dims}") }, dur, size_txt),
                "file_path": it.file_path,
                "raw_url": it.raw_url,
                "thumb_url": it.thumb_url,
                "media_kind": it.media_kind,
                "width": it.width,
                "height": it.height,
                "duration_secs": it.duration_secs,
                "size_bytes": it.size_bytes,
                "category": it.category,
                "source_url": it.source_url,
                "usefulness": "verified",
                "badge": if it.media_kind == "video" { "VIDEO" } else { "IMAGE" },
            })
        })
        .collect();

    let total = report.total_images + report.total_videos;
    json!({
        "mode": "merge",
        "domain": "Media Vault & Vision",
        "title": format!("Media Vault ({total} files)"),
        "subtitle": format!("{} · {} images · {} videos", dir_label, report.total_images, report.total_videos),
        "updated_at": Local::now().format("%H:%M:%S").to_string(),
        "gauge": {
            "label": "Vault Curated",
            "percent": if total > 0 { 100 } else { 25 },
            "status": if total > 0 { "READY" } else { "EMPTY" },
            "tone": if total > 0 { "ok" } else { "info" },
            "submetrics": [
                { "label": "Images", "value": report.total_images.to_string(), "percent": if total > 0 { (report.total_images * 100) / total } else { 0 }, "tone": "ok" },
                { "label": "Videos", "value": report.total_videos.to_string(), "percent": if total > 0 { (report.total_videos * 100) / total } else { 0 }, "tone": "info" },
                { "label": "Deduped", "value": report.duplicates_skipped.to_string(), "percent": if report.duplicates_skipped > 0 { 100 } else { 0 }, "tone": "high" }
            ]
        },
        "sections": [
            {
                "id": "media-vault",
                "title": format!("Curated Pictures & Videos ({total})"),
                "kind": "media",
                "media_dir": dir_label,
                "items": ws_items,
            }
        ],
        "controls": [
            { "label": "Inspect Gallery Vision", "kind": "prompt", "tone": "ok", "prompt": format!("Inspect the downloaded pictures and videos in '{}' using inspect_media, tag them accurately, and update the Media Vault pane.", dir_label) },
            { "label": "Re-Organize & Dedupe", "kind": "prompt", "tone": "high", "prompt": format!("Run media_organize on '{}' with remove_duplicates=true and remove_corrupt=true, then refresh the gallery.", dir_label) }
        ]
    })
}

/// Converts local image or video files into vision-ready base64 JPEG/PNG/WebP payloads so the
/// local multimodal model can literally inspect pictures and 2x2 video storyboards itself.
pub async fn prepare_vision_inspection(paths: &[PathBuf]) -> Result<VisionFrameReport, CoreError> {
    let mut items = Vec::new();
    let mut images_b64 = Vec::new();
    let temp_root = std::env::temp_dir().join(format!("stalwart_vis_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_root);

    for (idx, p) in paths.iter().take(4).enumerate() {
        if !p.is_file() {
            continue;
        }
        let size_bytes = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        let (sha_hex, head) = sha256_file_hex(p)?;
        let fname = p.file_name().and_then(|s| s.to_str());
        let Some((kind, _mime, ext)) = sniff_media_kind_and_ext(&head, None, fname) else {
            return Err(CoreError::InvalidInput(format!(
                "{} is not a recognized valid image or video file",
                p.display()
            )));
        };

        if kind == "image" {
            let (w, h) = read_image_dimensions(&head).unwrap_or((0, 0));
            let small_supported = matches!(ext, "jpg" | "png" | "webp") && size_bytes <= 1_500_000;
            let (b64, note) = if small_supported {
                let raw = fs::read(p)?;
                (BASE64_STD.encode(&raw), "Direct native image bytes attached for multimodal vision".to_string())
            } else {
                let tmp_out = temp_root.join(format!("img_{idx}.jpg"));
                let ps = p.to_string_lossy().to_string();
                let os = tmp_out.to_string_lossy().to_string();
                let _ = run_hidden_command(
                    "ffmpeg",
                    &["-y", "-i", &ps, "-frames:v", "1", "-vf", "scale='min(1280,iw)':-2", "-q:v", "4", &os],
                    None,
                    Duration::from_secs(20),
                )
                .await;
                let encoded = fs::read(&tmp_out)
                    .map(|b| BASE64_STD.encode(&b))
                    .unwrap_or_default();
                let _ = fs::remove_file(&tmp_out);
                if encoded.is_empty() {
                    return Err(CoreError::Upstream(format!("Failed to normalize {} via ffmpeg", p.display())));
                }
                (encoded, "Rescaled to <=1280px JPEG frame for multimodal vision".to_string())
            };
            images_b64.push(b64);
            items.push(VisionFrameItem {
                path: clean_path_str(p),
                media_kind: "image".into(),
                width: w,
                height: h,
                duration_secs: 0.0,
                codec: ext.into(),
                size_bytes,
                sha256: sha_hex,
                preview_note: note,
            });
        } else {
            let (w, h, dur, codec) = probe_video_with_ffprobe(p).await;
            let tmp_grid = temp_root.join(format!("vid_{idx}.jpg"));
            let ps = p.to_string_lossy().to_string();
            let gs = tmp_grid.to_string_lossy().to_string();
            // Extract a 2x2 storyboard grid evenly sampled across the clip
            let vf = if dur > 2.0 {
                let fps_val = 4.0 / dur.max(2.0);
                format!("fps={fps_val:.4},scale=640:-2,tile=2x2")
            } else {
                "select=gte(n\\,0),scale=640:-2,tile=2x2".to_string()
            };
            let _ = run_hidden_command(
                "ffmpeg",
                &["-y", "-i", &ps, "-frames:v", "1", "-vf", &vf, "-q:v", "4", &gs],
                None,
                Duration::from_secs(30),
            )
            .await;
            if !tmp_grid.is_file() {
                let _ = run_hidden_command(
                    "ffmpeg",
                    &["-y", "-ss", "00:00:00", "-i", &ps, "-frames:v", "1", "-vf", "scale=640:-2", "-q:v", "4", &gs],
                    None,
                    Duration::from_secs(20),
                )
                .await;
            }
            let encoded = fs::read(&tmp_grid)
                .map(|b| BASE64_STD.encode(&b))
                .unwrap_or_default();
            let _ = fs::remove_file(&tmp_grid);
            if encoded.is_empty() {
                return Err(CoreError::Upstream(format!("Failed to extract video frames from {}", p.display())));
            }
            images_b64.push(encoded);
            items.push(VisionFrameItem {
                path: clean_path_str(p),
                media_kind: "video".into(),
                width: w,
                height: h,
                duration_secs: dur,
                codec,
                size_bytes,
                sha256: sha_hex,
                preview_note: "Extracted 2x2 4-frame video storyboard contact sheet for multimodal vision".into(),
            });
        }
    }

    let _ = fs::remove_dir_all(&temp_root);
    Ok(VisionFrameReport { items, images_b64 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sniff_media_kind_and_reject_html_disguise() {
        let fake_jpg = b"<!DOCTYPE html><html><title>403 Forbidden</title></html>";
        assert!(sniff_media_kind_and_ext(fake_jpg, Some("image/jpeg"), Some("pic.jpg")).is_none());

        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>";
        assert!(sniff_media_kind_and_ext(svg, Some("image/svg+xml"), Some("icon.svg")).is_none());

        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R'];
        png.extend_from_slice(&640u32.to_be_bytes());
        png.extend_from_slice(&360u32.to_be_bytes());
        assert_eq!(
            sniff_media_kind_and_ext(&png, None, None),
            Some(("image", "image/png", "png"))
        );
        assert_eq!(read_image_dimensions(&png), Some((640, 360)));

        let mut mp4 = vec![0, 0, 0, 20];
        mp4.extend_from_slice(b"ftypisom");
        mp4.extend_from_slice(&[0, 0, 2, 0]);
        assert_eq!(
            sniff_media_kind_and_ext(&mp4, None, None),
            Some(("video", "video/mp4", "mp4"))
        );
    }

    #[test]
    fn test_extract_media_from_bing_and_html() {
        let bing_html = r#"<a class="iusc" m="{&quot;murl&quot;:&quot;https://cdn.example.com/photo1.jpg&quot;,&quot;turl&quot;:&quot;https://tse1.mm.bing.net/th?id=1&quot;,&quot;t&quot;:&quot;Test Photo&quot;,&quot;purl&quot;:&quot;https://example.com/post&quot;}"></a>"#;
        let bc = extract_media_from_bing_images_html(bing_html, "https://www.bing.com/");
        assert_eq!(bc.len(), 1);
        assert_eq!(bc[0].url, "https://cdn.example.com/photo1.jpg");
        assert_eq!(bc[0].kind, "image");
        assert_eq!(bc[0].title, "Test Photo");

        let page_html = r#"
            <html><head>
              <meta property="og:video" content="https://v.example.com/clip.mp4">
            </head><body>
              <img src="/thumb.jpg" srcset="/small.jpg 400w, /large.webp 1200w">
              <video><source src="https://v.example.com/alt.webm"></video>
              <img src="/favicon.ico">
            </body></html>"#;
        let pc = extract_media_from_page_html(page_html, "https://site.example/gallery/page");
        let urls: Vec<&str> = pc.iter().map(|c| c.url.as_str()).collect();
        assert!(urls.contains(&"https://v.example.com/clip.mp4"));
        assert!(urls.contains(&"https://site.example/large.webp"));
        assert!(urls.contains(&"https://v.example.com/alt.webm"));
        assert!(!urls.iter().any(|u| u.contains("favicon")));
    }

    #[tokio::test]
    async fn test_organize_media_dir_dedupe_and_clean() {
        let root = std::env::temp_dir().join("stalwart_media_org_unit_test");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R'];
        png.extend_from_slice(&320u32.to_be_bytes());
        png.extend_from_slice(&240u32.to_be_bytes());
        png.extend_from_slice(&[8, 2, 0, 0, 0]);
        fs::write(root.join("one.jpg"), &png).unwrap(); // mislabeled png
        fs::write(root.join("dupe.png"), &png).unwrap(); // exact duplicate
        fs::write(root.join("bad.jpg"), b"<!DOCTYPE html><html>Denied</html>").unwrap();

        let rep = organize_media_dir(&root, &root, "type", true, true)
            .await
            .unwrap();
        assert_eq!(rep.total_images, 1);
        assert_eq!(rep.duplicates_skipped, 1);
        assert_eq!(rep.rejected_non_media, 1);
        assert_eq!(rep.items[0].ext, "png");
        assert_eq!(rep.items[0].width, 320);
        assert_eq!(rep.items[0].height, 240);
        assert!(root.join("manifest.json").is_file());
        let _ = fs::remove_dir_all(&root);
    }
}
