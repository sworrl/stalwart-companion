use crate::error::CoreError;
use crate::process::run_hidden_command;
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorsetTreeItem {
    pub name: String,
    pub path: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorsetTreeGroup {
    pub folder: String,
    pub open: bool,
    pub items: Vec<CorsetTreeItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorsetFileEntry {
    pub path: String,
    pub lang: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub status: String,
    pub content: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub diff: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorsetWorkspace {
    pub id: String,
    pub name: String,
    pub path: String,
    pub branch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorsetSkill {
    pub id: String,
    pub name: String,
    pub summary: String,
    pub path: String,
    pub tools: Vec<String>,
    pub enabled: bool,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub origin_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SkillImportReport {
    pub imported: usize,
    pub updated: usize,
    pub skipped: usize,
    pub total: usize,
    pub sources_scanned: Vec<String>,
    pub imported_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorsetProblem {
    pub sev: String,
    pub msg: String,
    pub file: String,
    pub line: usize,
}

pub fn expand_user(raw: &str) -> String {
    let mut s = raw.trim().trim_matches('"').trim_matches('\'').to_string();
    if s.is_empty() {
        return s;
    }
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".to_string());
    if s == "~" {
        return home;
    } else if s.starts_with("~/") || s.starts_with("~\\") {
        s = PathBuf::from(&home)
            .join(&s[2..])
            .to_string_lossy()
            .into_owned();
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

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

/// Resolves `raw_path` safely inside `root`, rejecting any `..` escape or symlink escape.
pub fn resolve_safe_path(root: &Path, raw_path: &str) -> Result<PathBuf, CoreError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidInput("empty path".into()));
    }
    let root_canon = fs::canonicalize(root).unwrap_or_else(|_| normalize_lexical(root));
    let candidate = Path::new(trimmed);
    let joined = if candidate.is_absolute() {
        normalize_lexical(candidate)
    } else {
        normalize_lexical(&root_canon.join(candidate))
    };

    if let Ok(canon) = fs::canonicalize(&joined) {
        if !canon.starts_with(&root_canon) {
            return Err(CoreError::Security(format!(
                "path escapes workspace root: {trimmed}"
            )));
        }
        return Ok(canon);
    }

    if !joined.starts_with(&root_canon) {
        return Err(CoreError::Security(format!(
            "path escapes workspace root: {trimmed}"
        )));
    }
    Ok(joined)
}

/// Resolves a file path for read-only viewing in the Rich File Viewer.
/// Prefers `resolve_safe_path` inside the workspace root, and also allows
/// viewing existing absolute local files (or `~`-expanded paths) explicitly requested by the operator.
pub fn resolve_viewable_path(root: &Path, raw_path: &str) -> Result<PathBuf, CoreError> {
    if let Ok(inside) = resolve_safe_path(root, raw_path) {
        return Ok(inside);
    }
    let expanded = expand_user(raw_path);
    let candidate = Path::new(&expanded);
    if candidate.is_absolute() && candidate.is_file() {
        return Ok(fs::canonicalize(candidate).unwrap_or_else(|_| normalize_lexical(candidate)));
    }
    Err(CoreError::NotFound(format!(
        "viewable file not found: {}",
        raw_path.trim()
    )))
}

pub fn detect_file_lang(path: &str) -> &'static str {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "rs" => "rs",
        "go" => "go",
        "ts" | "tsx" => "ts",
        "js" | "jsx" | "mjs" | "cjs" => "js",
        "json" | "jsonl" | "ndjson" => "json",
        "md" | "mdx" | "markdown" => "md",
        "css" | "scss" => "css",
        "html" | "htm" => "html",
        "py" => "py",
        "ps1" | "sh" | "bat" | "cmd" => "sh",
        "toml" => "toml",
        "yaml" | "yml" => "yaml",
        "xml" | "svg" => "xml",
        "csv" | "tsv" => "csv",
        "sql" => "sql",
        "c" | "h" | "cpp" | "hpp" => "cpp",
        "java" => "java",
        "cs" => "cs",
        "rb" => "rb",
        "php" => "php",
        "pdf" => "pdf",
        "zip" => "zip",
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "ico" | "bmp" | "avif" => "image",
        "mp4" | "webm" | "mov" | "mkv" | "ogv" | "m4v" | "avi" => "video",
        "mp3" | "wav" | "flac" | "ogg" | "m4a" | "aac" | "opus" => "audio",
        _ => "txt",
    }
}

pub fn classify_viewer_and_mime(path: &Path) -> (&'static str, &'static str) {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "md" | "mdx" | "markdown" => ("markdown", "text/markdown; charset=utf-8"),
        "png" => ("image", "image/png"),
        "jpg" | "jpeg" => ("image", "image/jpeg"),
        "gif" => ("image", "image/gif"),
        "webp" => ("image", "image/webp"),
        "svg" => ("image", "image/svg+xml"),
        "ico" => ("image", "image/x-icon"),
        "bmp" => ("image", "image/bmp"),
        "avif" => ("image", "image/avif"),
        "mp4" | "m4v" => ("video", "video/mp4"),
        "webm" => ("video", "video/webm"),
        "mov" => ("video", "video/quicktime"),
        "mkv" => ("video", "video/x-matroska"),
        "ogv" => ("video", "video/ogg"),
        "avi" => ("video", "video/x-msvideo"),
        "mp3" => ("audio", "audio/mpeg"),
        "wav" => ("audio", "audio/wav"),
        "flac" => ("audio", "audio/flac"),
        "ogg" | "opus" => ("audio", "audio/ogg"),
        "m4a" => ("audio", "audio/mp4"),
        "aac" => ("audio", "audio/aac"),
        "pdf" => ("pdf", "application/pdf"),
        "html" | "htm" => ("html", "text/html; charset=utf-8"),
        "csv" => ("table", "text/csv; charset=utf-8"),
        "tsv" => ("table", "text/tab-separated-values; charset=utf-8"),
        "json" => ("json", "application/json; charset=utf-8"),
        "jsonl" | "ndjson" => ("json", "application/x-ndjson; charset=utf-8"),
        "zip" => ("archive", "application/zip"),
        "txt" | "log" | "rs" | "go" | "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx"
        | "css" | "scss" | "py" | "ps1" | "sh" | "bat" | "cmd" | "toml" | "yaml"
        | "yml" | "xml" | "ini" | "conf" | "cfg" | "env" | "gitignore" | "sql"
        | "c" | "h" | "cpp" | "hpp" | "java" | "cs" | "rb" | "php" | "lock" => {
            ("code", "text/plain; charset=utf-8")
        }
        "exe" | "dll" | "sys" | "bin" | "gguf" | "pt" | "pth" | "onnx" | "db"
        | "sqlite" | "sqlite3" | "lnk" | "msi" | "cab" | "7z" | "rar" | "tar"
        | "gz" | "xz" | "wasm" | "so" | "dylib" | "pdb" | "lib" | "obj" => {
            ("binary", "application/octet-stream")
        }
        _ => ("code", "application/octet-stream"),
    }
}

fn encode_url_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            _ => {
                out.push_str(&format!("%{:02X}", b));
            }
        }
    }
    out
}

pub fn format_hex_dump(bytes: &[u8]) -> String {
    let mut lines = Vec::new();
    for (idx, chunk) in bytes.chunks(16).enumerate() {
        let off = idx * 16;
        let mut hex_part = String::with_capacity(48);
        let mut ascii_part = String::with_capacity(16);
        for (i, b) in chunk.iter().enumerate() {
            if i == 8 {
                hex_part.push(' ');
            }
            hex_part.push_str(&format!("{b:02x} "));
            ascii_part.push(if b.is_ascii_graphic() || *b == b' ' {
                *b as char
            } else {
                '.'
            });
        }
        while chunk.len() + ((hex_part.len() < 49) as usize) > 0 && hex_part.len() < 49 {
            hex_part.push(' ');
        }
        lines.push(format!("{off:08x}  {hex_part} |{ascii_part}|"));
    }
    lines.join("\n")
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn list_zip_entries_limited(path: &Path, max_entries: usize) -> Vec<Value> {
    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = f.metadata() else {
        return Vec::new();
    };
    let file_len = meta.len();
    if file_len < 22 {
        return Vec::new();
    }
    let tail_len = file_len.min(66 * 1024) as usize;
    let tail_start = file_len - tail_len as u64;
    if f.seek(SeekFrom::Start(tail_start)).is_err() {
        return Vec::new();
    }
    let mut tail = vec![0u8; tail_len];
    if f.read_exact(&mut tail).is_err() {
        return Vec::new();
    }
    // Locate End of Central Directory (PK\x05\x06) from the back
    let mut eocd_off = None;
    for i in (0..=tail_len.saturating_sub(22)).rev() {
        if tail[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd_off = Some(i);
            break;
        }
    }
    let Some(eo) = eocd_off else {
        return Vec::new();
    };
    let cd_size = read_u32_le(&tail, eo + 12) as u64;
    let cd_offset = read_u32_le(&tail, eo + 16) as u64;
    if cd_offset >= file_len || cd_size == 0 {
        return Vec::new();
    }
    let read_len = cd_size.min(file_len - cd_offset).min(2 * 1024 * 1024) as usize;
    if f.seek(SeekFrom::Start(cd_offset)).is_err() {
        return Vec::new();
    }
    let mut cd = vec![0u8; read_len];
    if f.read_exact(&mut cd).is_err() {
        return Vec::new();
    }

    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos + 46 <= cd.len() && entries.len() < max_entries {
        if cd[pos..pos + 4] != [0x50, 0x4b, 0x01, 0x02] {
            break;
        }
        let comp_size = read_u32_le(&cd, pos + 20) as u64;
        let uncomp_size = read_u32_le(&cd, pos + 24) as u64;
        let name_len = read_u16_le(&cd, pos + 28) as usize;
        let extra_len = read_u16_le(&cd, pos + 30) as usize;
        let comment_len = read_u16_le(&cd, pos + 32) as usize;
        let name_start = pos + 46;
        let name_end = name_start + name_len;
        if name_end > cd.len() {
            break;
        }
        let name = String::from_utf8_lossy(&cd[name_start..name_end]).into_owned();
        let is_dir = name.ends_with('/');
        entries.push(json!({
            "name": name,
            "size": uncomp_size,
            "compressed_size": comp_size,
            "is_dir": is_dir,
        }));
        pos = name_end + extra_len + comment_len;
    }
    entries
}

pub fn read_rich_file_sync(
    work_dir: &Path,
    raw_path: &str,
    status_badge: &str,
) -> Result<Value, CoreError> {
    let abs = resolve_viewable_path(work_dir, raw_path)?;
    let meta = fs::metadata(&abs)?;
    if meta.is_dir() {
        return Err(CoreError::InvalidInput("path is a directory".into()));
    }
    let size_bytes = meta.len();
    let modified = meta
        .modified()
        .ok()
        .map(|t| {
            let dt: DateTime<Local> = t.into();
            dt.format("%Y-%m-%d %H:%M:%S").to_string()
        })
        .unwrap_or_default();

    let (mut viewer_kind, mime) = classify_viewer_and_mime(&abs);
    let root_canon = fs::canonicalize(work_dir).unwrap_or_else(|_| normalize_lexical(work_dir));
    let display_path = abs
        .strip_prefix(&root_canon)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| clean_ws_path(&abs).replace('\\', "/"));
    let abs_clean = clean_ws_path(&abs);
    let name = abs
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&display_path)
        .to_string();
    let ext = abs
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let raw_url = format!(
        "/api/corset/file/raw?path={}",
        encode_url_component(&display_path)
    );

    const MAX_TEXT_PREVIEW: u64 = 1_048_576;
    const HEX_PREVIEW_BYTES: usize = 4096;

    let mut head_buf = vec![0u8; (size_bytes.min(HEX_PREVIEW_BYTES as u64)) as usize];
    if !head_buf.is_empty() {
        let mut f = File::open(&abs)?;
        f.read_exact(&mut head_buf)?;
    }

    // Auto-detect unknown extensions as binary if NUL byte or heavy non-UTF8 sequences appear
    if mime == "application/octet-stream" && viewer_kind == "code" {
        let looks_bin = head_buf.contains(&0) || std::str::from_utf8(&head_buf).is_err();
        if looks_bin {
            viewer_kind = "binary";
        }
    }

    let is_svg = ext == "svg";
    let treat_as_binary = !is_svg
        && matches!(
            viewer_kind,
            "image" | "video" | "audio" | "pdf" | "archive" | "binary"
        );

    let magic_hex: String = head_buf
        .iter()
        .take(16)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    let hex_preview = if treat_as_binary || size_bytes > MAX_TEXT_PREVIEW {
        format_hex_dump(&head_buf)
    } else {
        String::new()
    };

    let zip_entries = if viewer_kind == "archive" && ext == "zip" {
        list_zip_entries_limited(&abs, 300)
    } else {
        Vec::new()
    };

    let (content, truncated, is_binary) = if treat_as_binary {
        (String::new(), false, true)
    } else {
        let read_cap = size_bytes.min(MAX_TEXT_PREVIEW) as usize;
        let mut buf = vec![0u8; read_cap];
        if read_cap > 0 {
            let mut f = File::open(&abs)?;
            f.read_exact(&mut buf)?;
        }
        if !is_svg && (buf.contains(&0) || std::str::from_utf8(&buf).is_err() && viewer_kind == "code" && mime == "application/octet-stream") {
            viewer_kind = "binary";
            (String::new(), size_bytes > MAX_TEXT_PREVIEW, true)
        } else {
            (
                String::from_utf8_lossy(&buf).into_owned(),
                size_bytes > MAX_TEXT_PREVIEW,
                false,
            )
        }
    };

    Ok(json!({
        "path": display_path,
        "abs_path": abs_clean,
        "name": name,
        "ext": ext,
        "lang": detect_file_lang(&display_path),
        "viewer_kind": viewer_kind,
        "mime": mime,
        "size_bytes": size_bytes,
        "modified": modified,
        "status": status_badge,
        "binary": is_binary,
        "truncated": truncated,
        "content": content,
        "diff": "",
        "raw_url": raw_url,
        "magic_hex": magic_hex,
        "hex_preview": hex_preview,
        "zip_entries": zip_entries,
    }))
}

struct GitStatusCache {
    at: Instant,
    data: HashMap<String, String>,
}

fn git_status_cache() -> &'static Mutex<HashMap<PathBuf, GitStatusCache>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, GitStatusCache>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn invalidate_git_status_cache(work_dir: &Path) {
    let clean = normalize_lexical(work_dir);
    let mut guard = git_status_cache().lock().expect("git cache mutex");
    guard.remove(&clean);
}

pub async fn git_status_map(work_dir: &Path) -> HashMap<String, String> {
    let clean = normalize_lexical(work_dir);
    if !clean.join(".git").exists() {
        return HashMap::new();
    }

    {
        let guard = git_status_cache().lock().expect("git cache mutex");
        if let Some(ent) = guard.get(&clean) {
            if ent.at.elapsed() < Duration::from_secs(60) {
                return ent.data.clone();
            }
        }
    }

    let mut res = HashMap::new();
    let dir_str = clean.to_string_lossy().into_owned();
    if let Ok((true, out)) = run_hidden_command(
        "git",
        &["-C", &dir_str, "status", "--porcelain"],
        None,
        Duration::from_secs(3),
    )
    .await
    {
        for ln in out.lines() {
            if ln.len() < 4 {
                continue;
            }
            let xy = ln[..2].trim();
            let mut file = ln[3..].trim();
            if let Some(idx) = file.find(" -> ") {
                file = file[idx + 4..].trim();
            }
            let clean_file = file.trim_matches('"').replace('\\', "/");
            let badge = if xy.contains('?') {
                "U"
            } else if xy.contains('A') {
                "A"
            } else if xy.contains('D') {
                "D"
            } else {
                "M"
            };
            res.insert(clean_file, badge.to_string());
        }
    }

    let mut guard = git_status_cache().lock().expect("git cache mutex");
    guard.insert(
        clean,
        GitStatusCache {
            at: Instant::now(),
            data: res.clone(),
        },
    );
    res
}

fn should_ignore_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "node_modules"
            | "__pycache__"
            | "dist"
            | "build"
            | ".next"
            | "vendor"
            | "target"
            | ".venv"
    )
}

fn walk_group_files(
    work_dir: &Path,
    group_name: &str,
    dir: &Path,
    status_map: &HashMap<String, String>,
    items: &mut Vec<CorsetTreeItem>,
) {
    if items.len() >= 45 {
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    for p in paths {
        if items.len() >= 45 {
            break;
        }
        let fname = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        if p.is_dir() {
            if should_ignore_dir(&fname) || fname.starts_with('.') {
                continue;
            }
            walk_group_files(work_dir, group_name, &p, status_map, items);
        } else if p.is_file() {
            if let Ok(rel) = p.strip_prefix(work_dir) {
                let rel_slash = rel.to_string_lossy().replace('\\', "/");
                let prefix = format!("{group_name}/");
                let short = rel_slash
                    .strip_prefix(&prefix)
                    .unwrap_or(&rel_slash)
                    .to_string();
                let status = status_map.get(&rel_slash).cloned().unwrap_or_default();
                items.push(CorsetTreeItem {
                    name: short,
                    path: rel_slash,
                    status,
                });
            }
        }
    }
}

pub async fn build_workspace_tree(work_dir: &Path) -> (Vec<CorsetTreeGroup>, HashMap<String, String>) {
    let status_map = git_status_map(work_dir).await;
    let entries = match fs::read_dir(work_dir) {
        Ok(e) => e,
        Err(_) => return (Vec::new(), status_map),
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    let mut groups = Vec::new();
    let mut root_items = Vec::new();

    for p in paths {
        let name = match p.file_name().and_then(|n| n.to_str()) {
            Some(n) => n.to_string(),
            None => continue,
        };
        if name.starts_with('.') && name != ".gitignore" && name != ".env.example" {
            continue;
        }
        if p.is_dir() {
            if should_ignore_dir(&name) {
                continue;
            }
            let mut items = Vec::new();
            walk_group_files(work_dir, &name, &p, &status_map, &mut items);
            if !items.is_empty() {
                let open_default = matches!(
                    name.as_str(),
                    "internal" | "cmd" | "corset-ui" | "src" | "docs" | "stalwart-rust" | "crates"
                );
                groups.push(CorsetTreeGroup {
                    folder: name,
                    open: open_default,
                    items,
                });
            }
        } else if p.is_file() {
            let status = status_map.get(&name).cloned().unwrap_or_default();
            root_items.push(CorsetTreeItem {
                name: name.clone(),
                path: name,
                status,
            });
        }
    }

    if !root_items.is_empty() {
        groups.push(CorsetTreeGroup {
            folder: "(root)".into(),
            open: true,
            items: root_items,
        });
    }
    (groups, status_map)
}

pub fn read_workspace_file_sync(
    work_dir: &Path,
    raw_path: &str,
    status_badge: &str,
) -> Result<CorsetFileEntry, CoreError> {
    let abs = resolve_safe_path(work_dir, raw_path)?;
    let meta = fs::metadata(&abs)?;
    if meta.is_dir() {
        return Err(CoreError::InvalidInput("path is a directory".into()));
    }
    if meta.len() > 512 * 1024 {
        return Err(CoreError::InvalidInput("file exceeds 512 KB preview limit".into()));
    }
    let bytes = fs::read(&abs)?;
    let content = String::from_utf8_lossy(&bytes).into_owned();
    let root_canon = fs::canonicalize(work_dir).unwrap_or_else(|_| work_dir.to_path_buf());
    let rel_slash = abs
        .strip_prefix(&root_canon)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| raw_path.replace('\\', "/"));

    Ok(CorsetFileEntry {
        lang: detect_file_lang(&rel_slash).to_string(),
        path: rel_slash,
        status: status_badge.to_string(),
        content,
        diff: String::new(),
    })
}

pub fn write_workspace_file_sync(
    work_dir: &Path,
    raw_path: &str,
    content: &str,
) -> Result<CorsetFileEntry, CoreError> {
    let abs = resolve_safe_path(work_dir, raw_path)?;
    if let Some(parent) = abs.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&abs, content.as_bytes())?;
    invalidate_git_status_cache(work_dir);
    read_workspace_file_sync(work_dir, raw_path, "M")
}

pub fn preload_workspace_files(
    work_dir: &Path,
    status_map: &HashMap<String, String>,
) -> HashMap<String, CorsetFileEntry> {
    let mut files = HashMap::new();
    let mut candidates: Vec<String> = vec![
        "README.md".into(),
        "ARCHITECTURE.md".into(),
        "go.mod".into(),
        "stalwart-rust/Cargo.toml".into(),
        "stalwart-rust/README.md".into(),
        "corset-ui/index.html".into(),
        "corset-ui/app.js".into(),
        "corset-ui/styles.css".into(),
    ];
    for rel in status_map.keys() {
        if candidates.len() >= 25 {
            break;
        }
        candidates.push(rel.clone());
    }

    let mut seen = HashSet::new();
    for rel in candidates {
        let norm = rel.replace('\\', "/");
        if !seen.insert(norm.clone()) {
            continue;
        }
        let badge = status_map.get(&norm).map(|s| s.as_str()).unwrap_or("");
        if let Ok(entry) = read_workspace_file_sync(work_dir, &norm, badge) {
            if let Some(base) = Path::new(&norm).file_name().and_then(|s| s.to_str()) {
                files.insert(base.to_string(), entry.clone());
            }
            files.insert(norm, entry);
        }
    }
    files
}

fn collect_refs_recursive(base: &Path, dir: &Path, seen: &mut HashSet<String>, out: &mut Vec<String>) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if p.is_dir() {
            collect_refs_recursive(base, &p, seen, out);
        } else if p.is_file() {
            if let Ok(rel) = p.strip_prefix(base) {
                let b = rel.to_string_lossy().replace('\\', "/");
                if !b.is_empty() && seen.insert(b.clone()) {
                    out.push(b);
                }
            }
        }
    }
}

/// Reads `.git/HEAD`, `.git/refs/heads`, and `.git/packed-refs` in pure Rust (zero subprocesses).
pub fn list_git_branches(work_dir: &Path) -> (Vec<String>, String) {
    let git_dir = work_dir.join(".git");
    if !git_dir.is_dir() {
        return (vec!["main".into()], "main".into());
    }

    let mut current = "main".to_string();
    if let Ok(head_raw) = fs::read_to_string(git_dir.join("HEAD")) {
        let head = head_raw.trim();
        if let Some(branch) = head.strip_prefix("ref: refs/heads/") {
            current = branch.trim().to_string();
        } else if head.len() >= 7 {
            current = head[..7].to_string();
        }
    }

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    if !current.is_empty() && seen.insert(current.clone()) {
        out.push(current.clone());
    }

    let heads_dir = git_dir.join("refs").join("heads");
    if heads_dir.is_dir() {
        collect_refs_recursive(&heads_dir, &heads_dir, &mut seen, &mut out);
    }

    if let Ok(packed) = fs::read_to_string(git_dir.join("packed-refs")) {
        for ln in packed.lines() {
            let trimmed = ln.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('^') {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 2 {
                if let Some(b) = parts[1].strip_prefix("refs/heads/") {
                    if !b.is_empty() && seen.insert(b.to_string()) {
                        out.push(b.to_string());
                    }
                }
            }
        }
    }

    if out.is_empty() {
        out.push("main".into());
    }
    (out, current)
}

fn clean_ws_path(p: &Path) -> String {
    let raw = normalize_lexical(p).to_string_lossy().into_owned();
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw
    }
}

fn ws_dedup_key(p: &Path) -> String {
    let clean = clean_ws_path(p);
    #[cfg(windows)]
    {
        clean.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        clean
    }
}

pub fn discover_workspaces(
    work_dir: &Path,
    repo_dir: &Path,
    saved: &[CorsetWorkspace],
) -> Vec<CorsetWorkspace> {
    let (_, cur_branch) = list_git_branches(work_dir);
    let active_clean = clean_ws_path(work_dir);
    let mut out = vec![CorsetWorkspace {
        id: "ws-active".into(),
        name: Path::new(&active_clean)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("workspace")
            .to_string(),
        path: active_clean,
        branch: cur_branch,
    }];
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert(ws_dedup_key(work_dir));

    let repo_key = ws_dedup_key(repo_dir);
    if !seen.contains(&repo_key) {
        let (_, b) = list_git_branches(repo_dir);
        let repo_clean = clean_ws_path(repo_dir);
        out.push(CorsetWorkspace {
            id: "ws-repo".into(),
            name: Path::new(&repo_clean)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("repo")
                .to_string(),
            path: repo_clean,
            branch: b,
        });
        seen.insert(repo_key);
    }

    for w in saved {
        let p = PathBuf::from(&w.path);
        let key = ws_dedup_key(&p);
        if !seen.contains(&key) && p.is_dir() {
            seen.insert(key);
            let (_, b) = list_git_branches(&p);
            out.push(CorsetWorkspace {
                id: w.id.clone(),
                name: w.name.clone(),
                path: clean_ws_path(&p),
                branch: b,
            });
        }
    }
    out
}

fn parse_skill_markdown(fallback_id: &str, content: &str) -> (String, String) {
    let mut title = fallback_id.to_string();
    let mut summary = "Local skill module".to_string();
    let mut in_frontmatter = false;

    for (i, ln) in content.lines().enumerate() {
        let s = ln.trim();
        if i == 0 && s == "---" {
            in_frontmatter = true;
            continue;
        }
        if in_frontmatter {
            if s == "---" {
                in_frontmatter = false;
                continue;
            }
            if s.to_ascii_lowercase().starts_with("description:") {
                let desc = s["description:".len()..]
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'');
                if !desc.is_empty() {
                    summary = desc.chars().take(140).collect();
                }
            }
            continue;
        }
        if let Some(h) = s.strip_prefix("# ") {
            if title == fallback_id {
                title = h.trim().to_string();
                continue;
            }
        }
        if summary == "Local skill module" && !s.is_empty() && !s.starts_with('#') {
            summary = s.chars().take(140).collect();
            break;
        }
    }
    (title, summary)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct SkillMetaFile {
    #[serde(default)]
    source: String,
    #[serde(default)]
    origin_path: String,
    #[serde(default)]
    imported_at: String,
}

fn clean_display_path(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    s.strip_prefix("//?/").unwrap_or(&s).to_string()
}

pub fn discover_skills(repo_dir: &Path, disabled: &HashMap<String, bool>) -> Vec<CorsetSkill> {
    let mut out = Vec::new();
    let skills_dir = repo_dir.join("skills");
    let entries = match fs::read_dir(&skills_dir) {
        Ok(e) => e,
        Err(_) => return out,
    };

    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    for p in paths {
        let (id, full, meta_file) = if p.is_dir() {
            let cand = p.join("SKILL.md");
            if cand.is_file() {
                let id = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_string();
                (id, cand, Some(p.join(".stalwart-skill.json")))
            } else {
                continue;
            }
        } else if p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("md"))
            .unwrap_or(false)
        {
            let id = p
                .file_stem()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
            (id, p, None)
        } else {
            continue;
        };

        if id.is_empty() {
            continue;
        }
        if let Ok(content) = fs::read_to_string(&full) {
            let (title, summary) = parse_skill_markdown(&id, &content);
            let rel = full
                .strip_prefix(repo_dir)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| clean_display_path(&full));
            let meta: SkillMetaFile = meta_file
                .and_then(|mf| fs::read_to_string(mf).ok())
                .and_then(|raw| serde_json::from_str(&raw).ok())
                .unwrap_or_default();
            let source = if meta.source.trim().is_empty() {
                "stalwart".to_string()
            } else {
                meta.source
            };
            out.push(CorsetSkill {
                enabled: !disabled.get(&id).copied().unwrap_or(false),
                id,
                name: title,
                summary,
                path: rel,
                tools: vec!["read_skill".into(), "search_skills".into()],
                source,
                origin_path: meta.origin_path,
            });
        }
    }
    out
}

fn validate_skill_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('/') || trimmed.contains('\\') {
        return Err("Invalid skill id".into());
    }
    let slug: String = trimmed
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .collect();
    let cleaned = slug.trim_matches('-').to_string();
    if cleaned.is_empty() {
        return Err("Skill id produced empty slug".into());
    }
    Ok(cleaned)
}

fn slugify_skill_id(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_dash = false;
        } else if (ch == '-' || ch == '_' || ch == ' ' || ch == '.') && !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_string()
}

fn should_skip_skill_walk_dir(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        ".git" | "node_modules" | ".venv" | "venv" | "__pycache__" | "cache" | "target" | "dist"
    )
}

fn should_skip_asset_file(path: &Path) -> bool {
    if let Ok(meta) = path.metadata() {
        if meta.len() > 2 * 1024 * 1024 {
            return true;
        }
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "pt" | "pth" | "bin" | "gguf" | "safetensors" | "onnx" | "db" | "sqlite" | "sqlite3"
            | "exe" | "dll" | "so" | "dylib" | "zip" | "tar" | "gz" | "7z"
    )
}

fn collect_skill_md_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 8 || out.len() >= 500 || !dir.is_dir() {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if out.len() >= 500 {
            break;
        }
        if p.is_dir() {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !should_skip_skill_walk_dir(name) {
                collect_skill_md_files(&p, depth + 1, out);
            }
        } else if p
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case("SKILL.md"))
            .unwrap_or(false)
        {
            out.push(p);
        }
    }
}

fn copy_skill_dir_contents(src_dir: &Path, dst_dir: &Path, depth: usize) -> Result<(), String> {
    if depth > 5 {
        return Ok(());
    }
    fs::create_dir_all(dst_dir).map_err(|e| format!("Failed creating {}: {e}", dst_dir.display()))?;
    let rd = fs::read_dir(src_dir).map_err(|e| format!("Failed reading {}: {e}", src_dir.display()))?;
    for ent in rd.flatten() {
        let sp = ent.path();
        let name = sp.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == ".stalwart-skill.json" {
            continue;
        }
        let dp = dst_dir.join(name);
        if sp.is_dir() {
            if !should_skip_skill_walk_dir(name) {
                copy_skill_dir_contents(&sp, &dp, depth + 1)?;
            }
        } else if sp.is_file() && !should_skip_asset_file(&sp) {
            let _ = fs::copy(&sp, &dp);
        }
    }
    Ok(())
}

fn resolve_import_skill_id(skill_dir: &Path, seen_ids: &HashSet<String>) -> String {
    let raw_name = skill_dir.file_name().and_then(|n| n.to_str()).unwrap_or("skill");
    let mut base = slugify_skill_id(raw_name);
    if base.is_empty() {
        base = "skill".into();
    }
    let generic = matches!(
        base.as_str(),
        "access" | "configure" | "skill" | "example-command" | "example-skill" | "setup" | "install"
    );
    let plugin_parent = skill_dir
        .parent()
        .filter(|p| p.file_name().and_then(|n| n.to_str()).map(|n| n.eq_ignore_ascii_case("skills")).unwrap_or(false))
        .and_then(|p| p.parent())
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .map(slugify_skill_id)
        .filter(|s| !s.is_empty() && !matches!(s.as_str(), "plugins" | "builtin" | "antigravity"));

    if (generic || seen_ids.contains(&base)) && plugin_parent.is_some() {
        let pfx = plugin_parent.unwrap();
        if pfx != base {
            let candidate = format!("{pfx}-{base}");
            if !seen_ids.contains(&candidate) {
                return candidate;
            }
        }
    }
    if !seen_ids.contains(&base) {
        return base;
    }
    for i in 2..=99 {
        let cand = format!("{base}-{i}");
        if !seen_ids.contains(&cand) {
            return cand;
        }
    }
    base
}

pub fn import_external_skills_from_roots(
    dest_skills_dir: &Path,
    roots: &[(String, PathBuf)],
) -> Result<SkillImportReport, String> {
    fs::create_dir_all(dest_skills_dir)
        .map_err(|e| format!("Failed creating {}: {e}", dest_skills_dir.display()))?;

    let mut report = SkillImportReport::default();
    let mut seen_ids = HashSet::new();
    let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

    for (source_label, root) in roots {
        if !root.is_dir() {
            continue;
        }
        report.sources_scanned.push(clean_display_path(root));
        let mut found = Vec::new();
        collect_skill_md_files(root, 0, &mut found);
        for skill_md in found {
            let Some(src_dir) = skill_md.parent() else {
                report.skipped += 1;
                continue;
            };
            let id = resolve_import_skill_id(src_dir, &seen_ids);
            seen_ids.insert(id.clone());

            let dst_dir = dest_skills_dir.join(&id);
            let existed = dst_dir.join("SKILL.md").is_file();
            if copy_skill_dir_contents(src_dir, &dst_dir, 0).is_err() {
                report.skipped += 1;
                continue;
            }
            let meta = SkillMetaFile {
                source: source_label.clone(),
                origin_path: clean_display_path(&skill_md),
                imported_at: ts.clone(),
            };
            if let Ok(raw_meta) = serde_json::to_string_pretty(&meta) {
                let _ = fs::write(dst_dir.join(".stalwart-skill.json"), raw_meta);
            }
            if existed {
                report.updated += 1;
            } else {
                report.imported += 1;
            }
            report.imported_ids.push(id);
        }
    }

    report.total = report.imported + report.updated;
    Ok(report)
}

pub fn import_external_skills(
    dest_skills_dir: &Path,
    sources: &[String],
    custom_dir: Option<&Path>,
) -> Result<SkillImportReport, String> {
    let home = PathBuf::from(expand_user("~"));
    let active: HashSet<String> = if sources.is_empty() && custom_dir.is_none() {
        ["claude", "antigravity", "plugins"]
            .into_iter()
            .map(String::from)
            .collect()
    } else {
        sources.iter().map(|s| s.trim().to_ascii_lowercase()).collect()
    };

    let mut roots: Vec<(String, PathBuf)> = Vec::new();
    if active.contains("claude") || active.contains("all") {
        roots.push(("claude".into(), home.join(".claude").join("skills")));
        roots.push(("claude".into(), home.join(".claude").join("plugins")));
    }
    if active.contains("antigravity") || active.contains("all") {
        roots.push(("antigravity".into(), home.join(".gemini").join("antigravity").join("skills")));
        roots.push((
            "antigravity".into(),
            home.join(".gemini").join("antigravity").join("builtin").join("skills"),
        ));
    }
    if active.contains("plugins") || active.contains("all") {
        roots.push(("antigravity-plugin".into(), home.join(".gemini").join("config").join("plugins")));
    }
    if let Some(cdir) = custom_dir {
        roots.push(("custom".into(), cdir.to_path_buf()));
    }

    import_external_skills_from_roots(dest_skills_dir, &roots)
}

pub fn read_skill_markdown(repo_dir: &Path, skill_id: &str) -> Result<String, String> {
    let clean = validate_skill_id(skill_id)?;
    let dir_md = repo_dir.join("skills").join(&clean).join("SKILL.md");
    if dir_md.is_file() {
        return fs::read_to_string(&dir_md).map_err(|e| format!("Failed reading skill: {e}"));
    }
    let flat_md = repo_dir.join("skills").join(format!("{clean}.md"));
    if flat_md.is_file() {
        return fs::read_to_string(&flat_md).map_err(|e| format!("Failed reading skill: {e}"));
    }
    Err(format!("Skill '{skill_id}' not found"))
}

pub fn save_managed_skill(
    repo_dir: &Path,
    id: &str,
    name: &str,
    description: &str,
    body: &str,
) -> Result<CorsetSkill, String> {
    let seed = if id.trim().is_empty() { name } else { id };
    let clean_id = validate_skill_id(seed)?;
    let display_name = if name.trim().is_empty() {
        clean_id.as_str()
    } else {
        name.trim()
    };
    let desc = if description.trim().is_empty() {
        "Custom Stalwart skill".to_string()
    } else {
        description.trim().to_string()
    };

    let dst_dir = repo_dir.join("skills").join(&clean_id);
    fs::create_dir_all(&dst_dir).map_err(|e| format!("Failed creating skill dir: {e}"))?;
    let trimmed_body = body.trim();
    let full_md = if trimmed_body.starts_with("---") {
        format!("{trimmed_body}\n")
    } else {
        format!(
            "---\nname: {clean_id}\ndescription: {desc}\n---\n\n# {display_name}\n\n{trimmed_body}\n"
        )
    };
    let skill_md = dst_dir.join("SKILL.md");
    fs::write(&skill_md, &full_md).map_err(|e| format!("Failed writing SKILL.md: {e}"))?;
    let meta = SkillMetaFile {
        source: "custom".into(),
        origin_path: clean_display_path(&skill_md),
        imported_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    };
    if let Ok(raw_meta) = serde_json::to_string_pretty(&meta) {
        let _ = fs::write(dst_dir.join(".stalwart-skill.json"), raw_meta);
    }
    Ok(CorsetSkill {
        id: clean_id.clone(),
        name: display_name.to_string(),
        summary: desc.chars().take(140).collect(),
        path: format!("skills/{clean_id}/SKILL.md"),
        tools: vec!["read_skill".into(), "search_skills".into()],
        enabled: true,
        source: "custom".into(),
        origin_path: meta.origin_path,
    })
}

pub fn delete_managed_skill(repo_dir: &Path, skill_id: &str) -> Result<bool, String> {
    let clean = validate_skill_id(skill_id)?;
    let dir_path = repo_dir.join("skills").join(&clean);
    if dir_path.is_dir() {
        fs::remove_dir_all(&dir_path).map_err(|e| format!("Failed deleting skill: {e}"))?;
        return Ok(true);
    }
    let flat_md = repo_dir.join("skills").join(format!("{clean}.md"));
    if flat_md.is_file() {
        fs::remove_file(&flat_md).map_err(|e| format!("Failed deleting skill: {e}"))?;
        return Ok(true);
    }
    Ok(false)
}

pub fn scan_workspace_problems(work_dir: &Path) -> Vec<CorsetProblem> {
    let mut problems = Vec::new();
    let mut checked = 0usize;
    let mut stack = vec![work_dir.to_path_buf()];

    while let Some(dir) = stack.pop() {
        if checked >= 220 {
            break;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for ent in entries.flatten() {
            if checked >= 220 {
                break;
            }
            let p = ent.path();
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if p.is_dir() {
                if should_ignore_dir(name)
                    || matches!(name, "bin" | "state" | "backups" | "capture" | "exports")
                    || name.starts_with('.')
                {
                    continue;
                }
                stack.push(p);
            } else if p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("json"))
                    .unwrap_or(false)
            {
                if let Ok(meta) = p.metadata() {
                    if meta.len() > 512 * 1024 {
                        continue;
                    }
                }
                checked += 1;
                if let Ok(raw) = fs::read_to_string(&p) {
                    if !raw.trim().is_empty() {
                        if let Err(err) = serde_json::from_str::<serde_json::Value>(&raw) {
                            let rel = p
                                .strip_prefix(work_dir)
                                .map(|r| r.to_string_lossy().replace('\\', "/"))
                                .unwrap_or_else(|_| p.to_string_lossy().into_owned());
                            problems.push(CorsetProblem {
                                sev: "err".into(),
                                file: rel,
                                line: err.line(),
                                msg: format!("JSON syntax error: {err}"),
                            });
                        }
                    }
                }
            }
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_resolve_safe_path_blocks_traversal() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("stalwart_ws_test_{nanos}"));
        fs::create_dir_all(&root).unwrap();

        let ok_file = resolve_safe_path(&root, "sub/hello.txt").unwrap();
        assert!(ok_file.ends_with("hello.txt"));

        let escaped = resolve_safe_path(&root, "../../etc/passwd");
        assert!(escaped.is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_import_external_skills_and_read() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("stalwart_skill_import_test_{nanos}"));
        let claude_root = root.join("claude_plugins");
        let antigravity_root = root.join("antigravity_skills");
        let repo_root = root.join("repo");
        let _ = fs::remove_dir_all(&root);

        // Plugin 1: discord -> access
        let p1 = claude_root.join("discord").join("skills").join("access");
        fs::create_dir_all(p1.join(".venv")).unwrap();
        fs::write(p1.join("SKILL.md"), "---\ndescription: Discord access skill\n---\n# Discord Access\nBody\n").unwrap();
        fs::write(p1.join(".venv").join("ignored.txt"), b"skip").unwrap();
        fs::write(p1.join("weights.pt"), b"skip").unwrap();

        // Plugin 2: telegram -> access (should disambiguate to telegram-access)
        let p2 = claude_root.join("telegram").join("skills").join("access");
        fs::create_dir_all(&p2).unwrap();
        fs::write(p2.join("SKILL.md"), "# Telegram Access\nBody\n").unwrap();

        // Antigravity skill
        let ag = antigravity_root.join("run-workflow");
        fs::create_dir_all(&ag).unwrap();
        fs::write(ag.join("SKILL.md"), "---\ndescription: Workflow runner\n---\n# Run Workflow\nDetails\n").unwrap();

        let rep = import_external_skills_from_roots(
            &repo_root.join("skills"),
            &[
                ("claude".into(), claude_root.clone()),
                ("antigravity".into(), antigravity_root.clone()),
            ],
        )
        .unwrap();
        assert_eq!(rep.imported, 3);
        assert_eq!(rep.total, 3);

        let discovered = discover_skills(&repo_root, &HashMap::new());
        assert_eq!(discovered.len(), 3);
        let disc = discovered.iter().find(|s| s.id == "discord-access").unwrap();
        assert_eq!(disc.source, "claude");
        assert!(discovered.iter().any(|s| s.id == "telegram-access"));
        assert!(!repo_root.join("skills").join("discord-access").join(".venv").exists());
        assert!(!repo_root.join("skills").join("discord-access").join("weights.pt").exists());

        let md = read_skill_markdown(&repo_root, "run-workflow").unwrap();
        assert!(md.contains("Workflow runner"));

        let saved = save_managed_skill(&repo_root, "my-test", "My Test", "Custom test skill", "Instructions here").unwrap();
        assert_eq!(saved.id, "my-test");
        assert!(delete_managed_skill(&repo_root, "my-test").unwrap());
        assert!(read_skill_markdown(&repo_root, "my-test").is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_classify_viewer_and_mime_all_types() {
        assert_eq!(classify_viewer_and_mime(Path::new("report.md")), ("markdown", "text/markdown; charset=utf-8"));
        assert_eq!(classify_viewer_and_mime(Path::new("clip.mp4")), ("video", "video/mp4"));
        assert_eq!(classify_viewer_and_mime(Path::new("clip.webm")), ("video", "video/webm"));
        assert_eq!(classify_viewer_and_mime(Path::new("track.mp3")), ("audio", "audio/mpeg"));
        assert_eq!(classify_viewer_and_mime(Path::new("shot.png")), ("image", "image/png"));
        assert_eq!(classify_viewer_and_mime(Path::new("icon.svg")), ("image", "image/svg+xml"));
        assert_eq!(classify_viewer_and_mime(Path::new("doc.pdf")), ("pdf", "application/pdf"));
        assert_eq!(classify_viewer_and_mime(Path::new("data.csv")), ("table", "text/csv; charset=utf-8"));
        assert_eq!(classify_viewer_and_mime(Path::new("cfg.json")), ("json", "application/json; charset=utf-8"));
        assert_eq!(classify_viewer_and_mime(Path::new("bundle.zip")), ("archive", "application/zip"));
        assert_eq!(classify_viewer_and_mime(Path::new("main.rs")), ("code", "text/plain; charset=utf-8"));
        assert_eq!(classify_viewer_and_mime(Path::new("app.exe")), ("binary", "application/octet-stream"));
    }

    #[test]
    fn test_read_rich_file_sync_binary_hex_and_text() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("stalwart_rich_viewer_test_{nanos}"));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        fs::write(root.join("report.md"), "# Report\n\n- done\n").unwrap();
        fs::write(root.join("payload.bin"), b"\x4d\x5a\x90\x00HELLO\x00").unwrap();

        let md = read_rich_file_sync(&root, "report.md", "").unwrap();
        assert_eq!(md["viewer_kind"], "markdown");
        assert_eq!(md["binary"], false);
        assert!(md["content"].as_str().unwrap().contains("# Report"));

        let bin = read_rich_file_sync(&root, "payload.bin", "").unwrap();
        assert_eq!(bin["viewer_kind"], "binary");
        assert_eq!(bin["binary"], true);
        assert!(bin["hex_preview"].as_str().unwrap().contains("4d 5a 90 00"));
        assert!(bin["hex_preview"].as_str().unwrap().contains("|MZ..HELLO.|"));

        let _ = fs::remove_dir_all(&root);
    }
}
