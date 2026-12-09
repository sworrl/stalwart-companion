use crate::error::CoreError;
use chrono::{Duration as ChronoDuration, Utc};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;
use std::time::Duration;

pub const CISA_KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
pub const NVD_API_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
pub const CIRCL_LAST_URL: &str = "https://cve.circl.lu/api/last/100";
pub const FIRST_EPSS_URL: &str = "https://api.first.org/data/v1/epss";
pub const OSV_VULN_URL: &str = "https://api.osv.dev/v1/vulns";

/// Sync interval: every 2 hours (12 updates per day).
pub const CVE_SYNC_INTERVAL_SECS: u64 = 7200;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CveRecord {
    pub id: String,
    #[serde(default)]
    pub published: String,
    #[serde(default)]
    pub last_modified: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub cvss_score: Option<f64>,
    #[serde(default)]
    pub cvss_severity: String,
    #[serde(default)]
    pub cwes: Vec<String>,
    #[serde(default)]
    pub vendors: Vec<String>,
    #[serde(default)]
    pub products: Vec<String>,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub in_kev: bool,
    #[serde(default)]
    pub kev_date_added: String,
    #[serde(default)]
    pub kev_due_date: String,
    #[serde(default)]
    pub kev_ransomware: String,
    #[serde(default)]
    pub epss_score: Option<f64>,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CveSyncMeta {
    pub last_sync_at: String,
    pub last_status: String,
    pub sync_interval_secs: u64,
    pub syncs_per_day: u32,
    pub feed_counts: HashMap<String, usize>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveStats {
    pub ok: bool,
    pub total_cves: usize,
    pub kev_count: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub index_terms: usize,
    pub trigram_keys: usize,
    pub syncing: bool,
    pub sync_interval_secs: u64,
    pub syncs_per_day: u32,
    pub last_sync_at: String,
    pub last_status: String,
    pub feed_counts: HashMap<String, usize>,
    pub warnings: Vec<String>,
    pub db_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveSearchResponse {
    pub results: Vec<CveRecord>,
    pub total_matches: usize,
    pub candidates_evaluated: usize,
    pub total_indexed: usize,
    pub query_time_us: u64,
    pub expanded_terms: Vec<String>,
    pub applied_filters: Vec<String>,
    pub live_enriched: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveSyncResult {
    pub ok: bool,
    pub total_cves: usize,
    pub kev_count: usize,
    pub added_or_updated: usize,
    pub feed_counts: HashMap<String, usize>,
    pub warnings: Vec<String>,
    pub synced_at: String,
}

const FIELD_ID: u8 = 1;
const FIELD_VENDOR: u8 = 2;
const FIELD_PRODUCT: u8 = 4;
const FIELD_CWE: u8 = 8;
const FIELD_DESC: u8 = 16;

#[derive(Debug, Clone, Copy)]
struct Posting {
    doc_idx: u32,
    tf: u16,
    field_mask: u8,
}

#[derive(Debug, Clone)]
struct DocNorm {
    id_low: String,
    vp_low: String,
    desc_low: String,
    cwe_low: String,
    sev_low: String,
    year: u16,
    doc_len: u32,
    cvss: f64,
    in_kev: bool,
    ransomware: bool,
    epss: f64,
}

#[derive(Default)]
struct CveIndex {
    records: HashMap<String, CveRecord>,
    docs: Vec<CveRecord>,
    norms: Vec<DocNorm>,
    id_to_idx: HashMap<String, u32>,
    inverted: HashMap<String, Vec<Posting>>,
    trigrams: HashMap<[u8; 3], Vec<u32>>,
    recent_sorted: Vec<u32>,
    kev_sorted: Vec<u32>,
    avg_doc_len: f64,
    kev_count: usize,
    critical_count: usize,
    high_count: usize,
}

impl CveIndex {
    fn rebuild_from_map(map: HashMap<String, CveRecord>) -> Self {
        let mut docs: Vec<CveRecord> = map.values().cloned().collect();
        docs.sort_by(|a, b| a.id.cmp(&b.id));

        let n_docs = docs.len();
        let mut norms = Vec::with_capacity(n_docs);
        let mut id_to_idx = HashMap::with_capacity(n_docs);
        let mut inverted: HashMap<String, Vec<Posting>> = HashMap::with_capacity(n_docs * 8);
        let mut trigrams: HashMap<[u8; 3], Vec<u32>> = HashMap::with_capacity(n_docs * 12);

        let mut kev_count = 0usize;
        let mut critical_count = 0usize;
        let mut high_count = 0usize;
        let mut total_len = 0u64;

        for (i, rec) in docs.iter().enumerate() {
            let idx = i as u32;
            let id_upper = rec.id.to_ascii_uppercase();
            id_to_idx.insert(id_upper, idx);

            if rec.in_kev {
                kev_count += 1;
            }
            let sev_low = rec.cvss_severity.to_ascii_lowercase();
            let cvss = rec.cvss_score.unwrap_or(0.0);
            if sev_low == "critical" || cvss >= 9.0 {
                critical_count += 1;
            } else if sev_low == "high" || cvss >= 7.0 {
                high_count += 1;
            }

            let id_low = rec.id.to_ascii_lowercase();
            let vp_low = format!("{} {}", rec.vendors.join(" "), rec.products.join(" ")).to_ascii_lowercase();
            let cwe_low = rec.cwes.join(" ").to_ascii_lowercase();
            let desc_low = rec.description.to_ascii_lowercase();
            let year = extract_cve_year(&rec.id, &rec.published);

            let mut term_acc: HashMap<String, (u16, u8)> = HashMap::new();
            let mut doc_tokens = 0u32;

            for (field_txt, mask) in [
                (id_low.as_str(), FIELD_ID),
                (rec.vendors.join(" ").to_ascii_lowercase().as_str(), FIELD_VENDOR),
                (rec.products.join(" ").to_ascii_lowercase().as_str(), FIELD_PRODUCT),
                (cwe_low.as_str(), FIELD_CWE),
                (desc_low.as_str(), FIELD_DESC),
            ] {
                for tok in tokenize_index_text(field_txt) {
                    doc_tokens += 1;
                    let ent = term_acc.entry(tok).or_insert((0, 0));
                    ent.0 = ent.0.saturating_add(1);
                    ent.1 |= mask;
                }
            }

            // Index character trigrams for ID + vendors + products + key description tokens for fast substring recall
            let mut seen_tri: HashSet<[u8; 3]> = HashSet::new();
            for tri_src in [id_low.as_str(), vp_low.as_str(), cwe_low.as_str()] {
                push_trigrams(tri_src.as_bytes(), &mut seen_tri);
            }
            for tok in term_acc.keys() {
                if tok.len() >= 4 {
                    push_trigrams(tok.as_bytes(), &mut seen_tri);
                }
            }
            for tri in seen_tri {
                trigrams.entry(tri).or_default().push(idx);
            }

            for (tok, (tf, mask)) in term_acc {
                inverted.entry(tok).or_default().push(Posting {
                    doc_idx: idx,
                    tf,
                    field_mask: mask,
                });
            }

            total_len += doc_tokens as u64;
            norms.push(DocNorm {
                id_low,
                vp_low,
                desc_low,
                cwe_low,
                sev_low,
                year,
                doc_len: doc_tokens.max(1),
                cvss,
                in_kev: rec.in_kev,
                ransomware: rec.kev_ransomware.eq_ignore_ascii_case("known"),
                epss: rec.epss_score.unwrap_or(0.0),
            });
        }

        let mut recent_sorted: Vec<u32> = (0..n_docs as u32).collect();
        recent_sorted.sort_by(|&a, &b| {
            let da = &docs[a as usize];
            let db = &docs[b as usize];
            db.in_kev
                .cmp(&da.in_kev)
                .then_with(|| db.last_modified.cmp(&da.last_modified))
                .then_with(|| db.published.cmp(&da.published))
                .then_with(|| {
                    db.cvss_score
                        .unwrap_or(0.0)
                        .partial_cmp(&da.cvss_score.unwrap_or(0.0))
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        });
        let kev_sorted: Vec<u32> = recent_sorted
            .iter()
            .copied()
            .filter(|&i| docs[i as usize].in_kev)
            .collect();

        let avg_doc_len = if n_docs > 0 {
            (total_len as f64) / (n_docs as f64)
        } else {
            16.0
        };

        Self {
            records: map,
            docs,
            norms,
            id_to_idx,
            inverted,
            trigrams,
            recent_sorted,
            kev_sorted,
            avg_doc_len: avg_doc_len.max(1.0),
            kev_count,
            critical_count,
            high_count,
        }
    }
}

pub struct CveDatabase {
    db_dir: PathBuf,
    records_path: PathBuf,
    meta_path: PathBuf,
    http: Client,
    index: RwLock<CveIndex>,
    meta: RwLock<CveSyncMeta>,
    syncing: AtomicBool,
}

impl CveDatabase {
    pub fn new(repo_dir: &Path) -> Self {
        let db_dir = repo_dir.join("state").join("cve_db");
        let _ = fs::create_dir_all(&db_dir);
        let records_path = db_dir.join("cve_records.ndjson");
        let meta_path = db_dir.join("sync_meta.json");

        let http = Client::builder()
            .user_agent("Stalwart-Corset-CVE-Engine/2.0")
            .connect_timeout(Duration::from_secs(6))
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| Client::new());

        let db = Self {
            db_dir,
            records_path,
            meta_path,
            http,
            index: RwLock::new(CveIndex::default()),
            meta: RwLock::new(CveSyncMeta {
                sync_interval_secs: CVE_SYNC_INTERVAL_SECS,
                syncs_per_day: 12,
                ..Default::default()
            }),
            syncing: AtomicBool::new(false),
        };
        let _ = db.load_from_disk();
        db
    }

    pub fn db_dir(&self) -> &Path {
        &self.db_dir
    }

    pub fn load_from_disk(&self) -> Result<usize, CoreError> {
        let mut loaded = HashMap::new();
        if self.records_path.is_file() {
            let file = File::open(&self.records_path)?;
            let reader = BufReader::new(file);
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(rec) = serde_json::from_str::<CveRecord>(trimmed) {
                    if !rec.id.is_empty() {
                        loaded.insert(rec.id.to_ascii_uppercase(), rec);
                    }
                }
            }
        }
        let count = loaded.len();
        let built = CveIndex::rebuild_from_map(loaded);
        *self.index.write().expect("cve index write lock") = built;

        if self.meta_path.is_file() {
            if let Ok(raw) = fs::read_to_string(&self.meta_path) {
                if let Ok(mut meta) = serde_json::from_str::<CveSyncMeta>(&raw) {
                    meta.sync_interval_secs = CVE_SYNC_INTERVAL_SECS;
                    meta.syncs_per_day = 12;
                    *self.meta.write().expect("cve meta write lock") = meta;
                }
            }
        }
        Ok(count)
    }

    fn persist_to_disk(&self) -> Result<(), CoreError> {
        fs::create_dir_all(&self.db_dir)?;
        let tmp_path = self.db_dir.join("cve_records.ndjson.tmp");
        {
            let guard = self.index.read().expect("cve index read lock");
            let file = File::create(&tmp_path)?;
            let mut writer = BufWriter::new(file);
            for rec in guard.records.values() {
                serde_json::to_writer(&mut writer, rec)?;
                writer.write_all(b"\n")?;
            }
            writer.flush()?;
        }
        if self.records_path.exists() {
            let _ = fs::remove_file(&self.records_path);
        }
        fs::rename(&tmp_path, &self.records_path)?;

        let meta_json = {
            let guard = self.meta.read().expect("cve meta read lock");
            serde_json::to_string_pretty(&*guard)?
        };
        fs::write(&self.meta_path, meta_json)?;
        Ok(())
    }

    pub fn stats(&self) -> CveStats {
        let guard = self.index.read().expect("cve index read lock");
        let meta = self.meta.read().expect("cve meta read lock").clone();
        CveStats {
            ok: true,
            total_cves: guard.docs.len(),
            kev_count: guard.kev_count,
            critical_count: guard.critical_count,
            high_count: guard.high_count,
            index_terms: guard.inverted.len(),
            trigram_keys: guard.trigrams.len(),
            syncing: self.syncing.load(Ordering::Relaxed),
            sync_interval_secs: CVE_SYNC_INTERVAL_SECS,
            syncs_per_day: 12,
            last_sync_at: meta.last_sync_at,
            last_status: meta.last_status,
            feed_counts: meta.feed_counts,
            warnings: meta.warnings,
            db_path: self.records_path.to_string_lossy().to_string(),
        }
    }

    pub fn get(&self, cve_id: &str) -> Option<CveRecord> {
        let key = cve_id.trim().to_ascii_uppercase();
        let guard = self.index.read().expect("cve index read lock");
        guard
            .id_to_idx
            .get(&key)
            .and_then(|&idx| guard.docs.get(idx as usize))
            .cloned()
    }

    pub fn upsert_many(&self, incoming: Vec<CveRecord>) -> usize {
        if incoming.is_empty() {
            return 0;
        }
        let mut map = {
            let guard = self.index.read().expect("cve index read lock");
            guard.records.clone()
        };
        let mut touched = 0usize;
        for inc in incoming {
            if inc.id.trim().is_empty() {
                continue;
            }
            let key = inc.id.trim().to_ascii_uppercase();
            let entry = map.entry(key.clone()).or_insert_with(|| CveRecord {
                id: key,
                ..Default::default()
            });
            merge_cve_record(entry, inc);
            touched += 1;
        }
        let rebuilt = CveIndex::rebuild_from_map(map);
        *self.index.write().expect("cve index write lock") = rebuilt;
        touched
    }

    pub fn search(&self, query: &str, limit: usize) -> Vec<CveRecord> {
        self.search_fast(query, limit).results
    }

    /// Ultra-fast BM25 + field-bitmask + 3-gram + alias-expanded + filtered local search.
    pub fn search_fast(&self, query: &str, limit: usize) -> CveSearchResponse {
        let t0 = std::time::Instant::now();
        let max_items = limit.clamp(1, 100);
        let parsed = parse_cve_query(query);
        let guard = self.index.read().expect("cve index read lock");
        let n_docs = guard.docs.len();

        if n_docs == 0 {
            return CveSearchResponse {
                results: vec![],
                total_matches: 0,
                candidates_evaluated: 0,
                total_indexed: 0,
                query_time_us: t0.elapsed().as_micros() as u64,
                expanded_terms: parsed.expanded_terms,
                applied_filters: parsed.applied_filters,
                live_enriched: false,
            };
        }

        // Fast path: empty / recent / kev-only queries
        if parsed.search_terms.is_empty() && parsed.raw_lower.is_empty() {
            let src = if parsed.kev_only == Some(true) {
                &guard.kev_sorted
            } else {
                &guard.recent_sorted
            };
            let mut results = Vec::with_capacity(max_items);
            let mut total_matches = 0usize;
            for &idx in src {
                if !matches_cve_filters(&guard.norms[idx as usize], &parsed) {
                    continue;
                }
                total_matches += 1;
                if results.len() < max_items {
                    results.push(guard.docs[idx as usize].clone());
                }
            }
            return CveSearchResponse {
                results,
                total_matches,
                candidates_evaluated: n_docs.min(total_matches.max(max_items)),
                total_indexed: n_docs,
                query_time_us: t0.elapsed().as_micros() as u64,
                expanded_terms: parsed.expanded_terms,
                applied_filters: parsed.applied_filters,
                live_enriched: false,
            };
        }

        // Exact O(1) CVE ID fast path when query is a single CVE identifier
        if parsed.exact_cve_ids.len() == 1 && parsed.search_terms.len() <= 3 && !parsed.has_filters() {
            if let Some(&idx) = guard.id_to_idx.get(&parsed.exact_cve_ids[0]) {
                return CveSearchResponse {
                    results: vec![guard.docs[idx as usize].clone()],
                    total_matches: 1,
                    candidates_evaluated: 1,
                    total_indexed: n_docs,
                    query_time_us: t0.elapsed().as_micros() as u64,
                    expanded_terms: parsed.expanded_terms,
                    applied_filters: parsed.applied_filters,
                    live_enriched: false,
                };
            }
        }

        // Accumulate BM25 + field scores from inverted index posting lists
        let mut score_map: HashMap<u32, (f64, u16)> = HashMap::new();
        for cve_id in &parsed.exact_cve_ids {
            if let Some(&idx) = guard.id_to_idx.get(cve_id) {
                let ent = score_map.entry(idx).or_insert((0.0, 0));
                ent.0 += 2000.0;
                ent.1 += 10;
            }
        }

        let total_docs_f = n_docs as f64;
        for (term_i, term) in parsed.search_terms.iter().enumerate() {
            let is_alias = term_i >= parsed.primary_term_count;
            let term_weight = if is_alias { 0.72 } else { 1.0 };

            if let Some(postings) = guard.inverted.get(term) {
                let df = postings.len() as f64;
                let idf = ((total_docs_f - df + 0.5) / (df + 0.5) + 1.0).ln().max(0.2);
                for p in postings {
                    let norm = &guard.norms[p.doc_idx as usize];
                    if !matches_cve_filters(norm, &parsed) {
                        continue;
                    }
                    let tf = p.tf as f64;
                    let k1 = 1.4;
                    let b = 0.55;
                    let denom = tf + k1 * (1.0 - b + b * (norm.doc_len as f64) / guard.avg_doc_len);
                    let bm25 = idf * (tf * (k1 + 1.0)) / denom;

                    let mut field_mult = 1.0;
                    if (p.field_mask & FIELD_ID) != 0 {
                        field_mult += 3.5;
                    }
                    if (p.field_mask & FIELD_PRODUCT) != 0 {
                        field_mult += 2.2;
                    }
                    if (p.field_mask & FIELD_VENDOR) != 0 {
                        field_mult += 1.6;
                    }
                    if (p.field_mask & FIELD_CWE) != 0 {
                        field_mult += 1.1;
                    }
                    let ent = score_map.entry(p.doc_idx).or_insert((0.0, 0));
                    ent.0 += bm25 * field_mult * term_weight * 18.0;
                    if !is_alias {
                        ent.1 += 1;
                    }
                }
            }

            // Substring / prefix trigram recall when inverted hit set is thin or term >= 4 chars
            if !is_alias && term.len() >= 4 {
                if let Some(tri_cands) = query_trigrams(&guard.trigrams, term.as_bytes()) {
                    for idx in tri_cands.into_iter().take(600) {
                        let norm = &guard.norms[idx as usize];
                        if !matches_cve_filters(norm, &parsed) {
                            continue;
                        }
                        if norm.id_low.contains(term)
                            || norm.vp_low.contains(term)
                            || norm.cwe_low.contains(term)
                            || norm.desc_low.contains(term)
                        {
                            let ent = score_map.entry(idx).or_insert((0.0, 0));
                            let exact_vp = norm.vp_low.contains(term) || norm.id_low.contains(term);
                            ent.0 += if exact_vp { 28.0 } else { 14.0 };
                            ent.1 += 1;
                        }
                    }
                }
            }
        }

        // Exact phrase bonus and multi-term coordination + threat posture boosts
        let mut ranked: Vec<(f64, u32)> = Vec::with_capacity(score_map.len());
        let candidates_evaluated = score_map.len();
        for (idx, (mut sc, primary_hits)) in score_map {
            let norm = &guard.norms[idx as usize];
            if !parsed.phrase.is_empty()
                && (norm.vp_low.contains(&parsed.phrase) || norm.desc_low.contains(&parsed.phrase))
            {
                sc += 65.0;
            }
            if parsed.primary_term_count > 1 && (primary_hits as usize) >= parsed.primary_term_count {
                sc += 48.0;
            }
            if norm.in_kev {
                sc += 36.0;
            }
            if norm.ransomware {
                sc += 18.0;
            }
            sc += norm.cvss * 2.2 + norm.epss * 24.0;
            ranked.push((sc, idx));
        }

        let total_matches = ranked.len();
        if ranked.len() > max_items {
            ranked.select_nth_unstable_by(max_items - 1, |a, b| {
                b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal)
            });
            ranked.truncate(max_items);
        }
        ranked.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));

        let results = ranked
            .into_iter()
            .map(|(_, idx)| guard.docs[idx as usize].clone())
            .collect();

        CveSearchResponse {
            results,
            total_matches,
            candidates_evaluated,
            total_indexed: n_docs,
            query_time_us: t0.elapsed().as_micros() as u64,
            expanded_terms: parsed.expanded_terms,
            applied_filters: parsed.applied_filters,
            live_enriched: false,
        }
    }

    /// Runs `search_fast` first, then concurrently enriches from NVD v2.0 + OSV + FIRST EPSS
    /// when an explicit CVE ID is missing or fewer than 3 high-confidence local matches exist.
    pub async fn search_thorough(
        &self,
        query: &str,
        limit: usize,
        client_override: Option<&Client>,
        allow_remote: bool,
    ) -> CveSearchResponse {
        let t0 = std::time::Instant::now();
        let mut resp = self.search_fast(query, limit);
        if !allow_remote {
            resp.query_time_us = t0.elapsed().as_micros() as u64;
            return resp;
        }

        let trimmed = query.trim();
        let cve_upper = trimmed.to_ascii_uppercase();
        let has_explicit_cve = cve_upper.starts_with("CVE-")
            && resp.results.iter().any(|r| r.id.eq_ignore_ascii_case(&cve_upper));

        let needs_remote = (cve_upper.starts_with("CVE-") && !has_explicit_cve)
            || (resp.results.len() < 3 && trimmed.len() >= 3);

        if needs_remote {
            let http = client_override.unwrap_or(&self.http);
            let mut enriched = false;
            if cve_upper.starts_with("CVE-") {
                if let Some(_) = self.lookup_or_fetch_with_client(&cve_upper, http).await {
                    enriched = true;
                }
            } else {
                let enc = crate::search::percent_encode(trimmed);
                let kw_url = format!("{NVD_API_URL}?keywordSearch={enc}&resultsPerPage=12");
                if let Ok(r) = http.get(&kw_url).send().await {
                    if r.status().is_success() {
                        if let Ok(val) = r.json::<Value>().await {
                            let mut batch = Vec::new();
                            for item in val
                                .get("vulnerabilities")
                                .and_then(|x| x.as_array())
                                .cloned()
                                .unwrap_or_default()
                            {
                                if let Some(rec) = parse_nvd_item(&item) {
                                    batch.push(rec);
                                }
                            }
                            if !batch.is_empty() {
                                self.upsert_many(batch);
                                let _ = self.persist_to_disk();
                                enriched = true;
                            }
                        }
                    }
                }
            }

            if enriched {
                resp = self.search_fast(query, limit);
                resp.live_enriched = true;
            }
        }
        resp.query_time_us = t0.elapsed().as_micros() as u64;
        resp
    }

    /// Synchronizes CISA KEV + recent NVD v2.0 + CIRCL CVE feeds and persists locally.
    pub async fn sync_now(&self) -> Result<CveSyncResult, CoreError> {
        self.sync_now_with_client(&self.http).await
    }

    pub async fn sync_now_with_client(&self, client: &Client) -> Result<CveSyncResult, CoreError> {
        if self.syncing.swap(true, Ordering::SeqCst) {
            let st = self.stats();
            return Ok(CveSyncResult {
                ok: true,
                total_cves: st.total_cves,
                kev_count: st.kev_count,
                added_or_updated: 0,
                feed_counts: st.feed_counts,
                warnings: vec!["CVE sync already in progress".into()],
                synced_at: st.last_sync_at,
            });
        }

        let res = self.run_sync_inner_with_client(client).await;
        self.syncing.store(false, Ordering::SeqCst);
        res
    }

    async fn run_sync_inner_with_client(&self, client: &Client) -> Result<CveSyncResult, CoreError> {
        let mut feed_counts = HashMap::new();
        let mut warnings = Vec::new();
        let mut added_or_updated = 0usize;

        match self.fetch_cisa_kev(client).await {
            Ok(kev_recs) => {
                feed_counts.insert("cisa_kev".into(), kev_recs.len());
                added_or_updated += self.upsert_many(kev_recs);
            }
            Err(e) => warnings.push(format!("CISA KEV sync warning: {e}")),
        }

        match self.fetch_nvd_recent(client).await {
            Ok(nvd_recs) => {
                feed_counts.insert("nvd_recent".into(), nvd_recs.len());
                added_or_updated += self.upsert_many(nvd_recs);
            }
            Err(e) => warnings.push(format!("NVD API v2.0 sync warning: {e}")),
        }

        match self.fetch_circl_recent(client).await {
            Ok(circl_recs) => {
                feed_counts.insert("circl_last".into(), circl_recs.len());
                added_or_updated += self.upsert_many(circl_recs);
            }
            Err(e) => warnings.push(format!("CIRCL CVE sync warning: {e}")),
        }

        let now_str = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        {
            let mut meta = self.meta.write().expect("cve meta write lock");
            meta.last_sync_at = now_str.clone();
            meta.last_status = if warnings.is_empty() {
                "ok".into()
            } else if added_or_updated > 0 {
                "partial".into()
            } else {
                "error".into()
            };
            meta.sync_interval_secs = CVE_SYNC_INTERVAL_SECS;
            meta.syncs_per_day = 12;
            meta.feed_counts = feed_counts.clone();
            meta.warnings = warnings.clone();
        }

        if let Err(e) = self.persist_to_disk() {
            warnings.push(format!("Persist CVE DB failed: {e}"));
        }

        let stats = self.stats();
        Ok(CveSyncResult {
            ok: added_or_updated > 0 || stats.total_cves > 0,
            total_cves: stats.total_cves,
            kev_count: stats.kev_count,
            added_or_updated,
            feed_counts,
            warnings,
            synced_at: now_str,
        })
    }

    async fn fetch_cisa_kev(&self, client: &Client) -> Result<Vec<CveRecord>, CoreError> {
        let resp = client.get(CISA_KEV_URL).send().await?;
        if !resp.status().is_success() {
            return Err(CoreError::Upstream(format!("CISA KEV HTTP {}", resp.status())));
        }
        let val: Value = resp.json().await?;
        let vulns = val
            .get("vulnerabilities")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let mut out = Vec::with_capacity(vulns.len());
        for v in vulns {
            let id = v
                .get("cveID")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase();
            if id.is_empty() {
                continue;
            }
            let vendor = v
                .get("vendorProject")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let product = v
                .get("product")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let vuln_name = v
                .get("vulnerabilityName")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim();
            let short_desc = v
                .get("shortDescription")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim();
            let req_action = v
                .get("requiredAction")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim();
            let cwes = v
                .get("cwes")
                .and_then(|x| x.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|c| c.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();

            let desc = if !vuln_name.is_empty() && !short_desc.is_empty() {
                format!("{vuln_name}: {short_desc} [Action: {req_action}]")
            } else {
                short_desc.to_string()
            };

            out.push(CveRecord {
                id,
                published: v
                    .get("dateAdded")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
                last_modified: v
                    .get("dateAdded")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
                description: desc,
                cvss_score: None,
                cvss_severity: "HIGH".into(),
                cwes,
                vendors: if vendor.is_empty() { vec![] } else { vec![vendor] },
                products: if product.is_empty() { vec![] } else { vec![product] },
                references: Vec::new(),
                in_kev: true,
                kev_date_added: v
                    .get("dateAdded")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
                kev_due_date: v
                    .get("dueDate")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
                kev_ransomware: v
                    .get("knownRansomwareCampaignUse")
                    .and_then(|x| x.as_str())
                    .unwrap_or("Unknown")
                    .to_string(),
                epss_score: None,
                source: "cisa_kev".into(),
            });
        }
        Ok(out)
    }

    async fn fetch_nvd_recent(&self, client: &Client) -> Result<Vec<CveRecord>, CoreError> {
        let end = Utc::now();
        let start = end - ChronoDuration::days(7);
        let start_s = start.format("%Y-%m-%dT%H:%M:%S.000").to_string();
        let end_s = end.format("%Y-%m-%dT%H:%M:%S.000").to_string();

        let url = format!(
            "{NVD_API_URL}?lastModStartDate={start_s}&lastModEndDate={end_s}&resultsPerPage=2000&startIndex=0"
        );
        self.fetch_nvd_url(client, &url).await
    }

    async fn fetch_nvd_url(&self, client: &Client, url: &str) -> Result<Vec<CveRecord>, CoreError> {
        let resp = client.get(url).send().await?;
        if !resp.status().is_success() {
            return Err(CoreError::Upstream(format!("NVD API HTTP {}", resp.status())));
        }
        let val: Value = resp.json().await?;
        let items = val
            .get("vulnerabilities")
            .and_then(|x| x.as_array())
            .cloned()
            .unwrap_or_default();

        let mut out = Vec::with_capacity(items.len());
        for item in items {
            if let Some(rec) = parse_nvd_item(&item) {
                out.push(rec);
            }
        }
        Ok(out)
    }

    async fn fetch_circl_recent(&self, client: &Client) -> Result<Vec<CveRecord>, CoreError> {
        let resp = client.get(CIRCL_LAST_URL).send().await?;
        if !resp.status().is_success() {
            return Err(CoreError::Upstream(format!("CIRCL HTTP {}", resp.status())));
        }
        let items: Vec<Value> = resp.json().await?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            // CIRCL returns either legacy `{id, summary, cvss}` or CVE 5.x `{cveMetadata, containers}`
            if let Some(meta) = item.get("cveMetadata") {
                let id = meta
                    .get("cveId")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_uppercase();
                if id.is_empty() {
                    continue;
                }
                let cna = item.pointer("/containers/cna");
                let desc = cna
                    .and_then(|c| c.get("descriptions"))
                    .and_then(|d| d.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|d| d.get("value"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string();
                let published = meta
                    .get("datePublished")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                let updated = meta
                    .get("dateUpdated")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                out.push(CveRecord {
                    id,
                    published,
                    last_modified: updated,
                    description: desc,
                    source: "circl".into(),
                    ..Default::default()
                });
            } else if let Some(id_raw) = item.get("id").and_then(|x| x.as_str()) {
                let id = id_raw.trim().to_ascii_uppercase();
                if !id.starts_with("CVE-") {
                    continue;
                }
                let summary = item
                    .get("summary")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                let cvss = item.get("cvss").and_then(|x| x.as_f64());
                out.push(CveRecord {
                    id,
                    published: item
                        .get("Published")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    last_modified: item
                        .get("Modified")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    description: summary,
                    cvss_score: cvss,
                    cvss_severity: cvss.map(score_to_severity).unwrap_or_default(),
                    source: "circl".into(),
                    ..Default::default()
                });
            }
        }
        Ok(out)
    }

    /// Checks local DB first; if missing (or lacking CVSS/EPSS), enriches from NVD/EPSS/OSV and persists.
    pub async fn lookup_or_fetch(&self, cve_id: &str) -> Option<CveRecord> {
        self.lookup_or_fetch_with_client(cve_id, &self.http).await
    }

    pub async fn lookup_or_fetch_with_client(&self, cve_id: &str, http: &Client) -> Option<CveRecord> {
        let key = cve_id.trim().to_ascii_uppercase();
        if !key.starts_with("CVE-") {
            return None;
        }
        let existing = self.get(&key);
        let needs_remote = match &existing {
            None => true,
            Some(r) => r.description.is_empty() || r.cvss_score.is_none(),
        };
        if !needs_remote {
            return existing;
        }

        let nvd_url = format!("{NVD_API_URL}?cveId={key}");
        let epss_url = format!("{FIRST_EPSS_URL}?cve={key}");
        let osv_url = format!("{OSV_VULN_URL}/{key}");

        let (nvd_res, epss_res, osv_res) = tokio::join!(
            async { http.get(&nvd_url).send().await },
            async { http.get(&epss_url).send().await },
            async { http.get(&osv_url).send().await },
        );

        let mut incoming = Vec::new();
        if let Ok(resp) = nvd_res {
            if resp.status().is_success() {
                if let Ok(val) = resp.json::<Value>().await {
                    for item in val
                        .get("vulnerabilities")
                        .and_then(|x| x.as_array())
                        .cloned()
                        .unwrap_or_default()
                    {
                        if let Some(rec) = parse_nvd_item(&item) {
                            incoming.push(rec);
                        }
                    }
                }
            }
        }
        if let Ok(resp) = epss_res {
            if resp.status().is_success() {
                if let Ok(val) = resp.json::<Value>().await {
                    if let Some(epss_str) = val.pointer("/data/0/epss").and_then(|v| v.as_str()) {
                        if let Ok(epss) = epss_str.parse::<f64>() {
                            incoming.push(CveRecord {
                                id: key.clone(),
                                epss_score: Some(epss),
                                source: "first_epss".into(),
                                ..Default::default()
                            });
                        }
                    }
                }
            }
        }
        if let Ok(resp) = osv_res {
            if resp.status().is_success() {
                if let Ok(val) = resp.json::<Value>().await {
                    let summary = val
                        .get("summary")
                        .or_else(|| val.get("details"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if !summary.is_empty() {
                        incoming.push(CveRecord {
                            id: key.clone(),
                            published: val.get("published").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                            last_modified: val.get("modified").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                            description: summary,
                            source: "osv".into(),
                            ..Default::default()
                        });
                    }
                }
            }
        }

        if !incoming.is_empty() {
            self.upsert_many(incoming);
            let _ = self.persist_to_disk();
        }
        self.get(&key)
    }
}

struct ParsedCveQuery {
    raw_lower: String,
    phrase: String,
    search_terms: Vec<String>,
    primary_term_count: usize,
    expanded_terms: Vec<String>,
    applied_filters: Vec<String>,
    exact_cve_ids: Vec<String>,
    kev_only: Option<bool>,
    severity_filter: Option<String>,
    min_cvss: Option<f64>,
    year_filter: Option<u16>,
    cwe_filter: Option<String>,
}

impl ParsedCveQuery {
    fn has_filters(&self) -> bool {
        self.kev_only.is_some()
            || self.severity_filter.is_some()
            || self.min_cvss.is_some()
            || self.year_filter.is_some()
            || self.cwe_filter.is_some()
    }
}

fn cve_alias_expansions(tok: &str) -> &'static [&'static str] {
    match tok {
        "log4shell" => &["log4j", "jndi", "2021-44228"],
        "eternalblue" => &["smb", "smbv1", "ms17-010", "2017-0144"],
        "heartbleed" => &["openssl", "tls", "2014-0160"],
        "shellshock" => &["bash", "environment", "2014-6271"],
        "proxylogon" => &["exchange", "ssrf", "2021-26855"],
        "proxyshell" => &["exchange", "2021-34473"],
        "xz" => &["liblzma", "2024-3094"],
        "k8s" => &["kubernetes"],
        "rce" => &["remote", "code", "execution"],
        "sqli" => &["sql", "injection"],
        "xss" => &["cross-site", "scripting", "cwe-79"],
        "lpe" => &["privilege", "escalation"],
        "ssrf" => &["server-side", "request", "forgery", "cwe-918"],
        "ad" => &["active", "directory", "kerberos", "ldap"],
        "fortigate" => &["fortinet", "fortios"],
        "esxi" => &["vmware"],
        "mssql" => &["sql server", "microsoft"],
        _ => &[],
    }
}

fn parse_cve_query(raw: &str) -> ParsedCveQuery {
    let clean = raw.trim().to_ascii_lowercase();
    let mut kev_only = None;
    let mut severity_filter = None;
    let mut min_cvss = None;
    let mut year_filter = None;
    let mut cwe_filter = None;
    let mut applied_filters = Vec::new();
    let mut exact_cve_ids = Vec::new();
    let mut primary = Vec::new();
    let mut phrase_parts = Vec::new();

    if clean == "recent" || clean == "latest" {
        return ParsedCveQuery {
            raw_lower: String::new(),
            phrase: String::new(),
            search_terms: vec![],
            primary_term_count: 0,
            expanded_terms: vec![],
            applied_filters: vec!["sort:recent".into()],
            exact_cve_ids: vec![],
            kev_only: None,
            severity_filter: None,
            min_cvss: None,
            year_filter: None,
            cwe_filter: None,
        };
    }

    for word in clean.split_whitespace() {
        if word == "kev:true" || word == "kev:yes" || word == "is:kev" {
            kev_only = Some(true);
            applied_filters.push("kev:true".into());
            continue;
        }
        if let Some(sev) = word.strip_prefix("severity:").or_else(|| word.strip_prefix("sev:")) {
            if !sev.is_empty() {
                severity_filter = Some(sev.to_string());
                applied_filters.push(format!("severity:{sev}"));
                continue;
            }
        }
        if let Some(val) = word.strip_prefix("cvss>=").or_else(|| word.strip_prefix("cvss:")) {
            if let Ok(v) = val.parse::<f64>() {
                min_cvss = Some(v);
                applied_filters.push(format!("cvss>={v}"));
                continue;
            }
        }
        if let Some(yr) = word.strip_prefix("year:") {
            if let Ok(y) = yr.parse::<u16>() {
                year_filter = Some(y);
                applied_filters.push(format!("year:{y}"));
                continue;
            }
        }
        if let Some(cwe) = word.strip_prefix("cwe:") {
            if !cwe.is_empty() {
                let norm = if cwe.starts_with("cwe-") {
                    cwe.to_string()
                } else {
                    format!("cwe-{cwe}")
                };
                cwe_filter = Some(norm.clone());
                applied_filters.push(format!("cwe:{norm}"));
                continue;
            }
        }

        if word.starts_with("cve-") && word.len() >= 13 {
            exact_cve_ids.push(word.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-').to_ascii_uppercase());
        }
        phrase_parts.push(word);
        for tok in tokenize_index_text(word) {
            if !matches!(tok.as_str(), "cve" | "vulnerability" | "exploit" | "check" | "the" | "and" | "for") {
                if !primary.contains(&tok) {
                    primary.push(tok);
                }
            }
        }
    }

    let primary_term_count = primary.len();
    let mut expanded_terms = Vec::new();
    let mut search_terms = primary.clone();
    for p in &primary {
        for &alias in cve_alias_expansions(p) {
            for t in tokenize_index_text(alias) {
                if !search_terms.contains(&t) {
                    search_terms.push(t.clone());
                    expanded_terms.push(t);
                }
            }
        }
    }

    let phrase = if phrase_parts.len() >= 2 {
        phrase_parts.join(" ")
    } else {
        String::new()
    };

    ParsedCveQuery {
        raw_lower: if phrase_parts.is_empty() && applied_filters.is_empty() { clean } else { phrase_parts.join(" ") },
        phrase,
        search_terms,
        primary_term_count,
        expanded_terms,
        applied_filters,
        exact_cve_ids,
        kev_only,
        severity_filter,
        min_cvss,
        year_filter,
        cwe_filter,
    }
}

fn matches_cve_filters(norm: &DocNorm, q: &ParsedCveQuery) -> bool {
    if q.kev_only == Some(true) && !norm.in_kev {
        return false;
    }
    if let Some(ref sev) = q.severity_filter {
        let matches_sev = norm.sev_low == *sev
            || (sev == "critical" && norm.cvss >= 9.0)
            || (sev == "high" && norm.cvss >= 7.0 && norm.cvss < 9.0);
        if !matches_sev {
            return false;
        }
    }
    if let Some(min_c) = q.min_cvss {
        if norm.cvss < min_c {
            return false;
        }
    }
    if let Some(yr) = q.year_filter {
        if norm.year != yr {
            return false;
        }
    }
    if let Some(ref cwe) = q.cwe_filter {
        if !norm.cwe_low.contains(cwe.as_str()) {
            return false;
        }
    }
    true
}

fn extract_cve_year(id: &str, published: &str) -> u16 {
    if let Some(rest) = id.strip_prefix("CVE-").or_else(|| id.strip_prefix("cve-")) {
        if let Some(y_str) = rest.split('-').next() {
            if let Ok(y) = y_str.parse::<u16>() {
                return y;
            }
        }
    }
    if published.len() >= 4 {
        if let Ok(y) = published[..4].parse::<u16>() {
            return y;
        }
    }
    0
}

fn tokenize_index_text(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            cur.push(ch.to_ascii_lowercase());
        } else if !cur.is_empty() {
            if cur.contains('-') {
                for sub in cur.split('-').filter(|s| !s.is_empty()) {
                    out.push(sub.to_string());
                }
            }
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        if cur.contains('-') {
            for sub in cur.split('-').filter(|s| !s.is_empty()) {
                out.push(sub.to_string());
            }
        }
        out.push(cur);
    }
    out
}

fn push_trigrams(bytes: &[u8], out: &mut HashSet<[u8; 3]>) {
    if bytes.len() < 3 {
        return;
    }
    for w in bytes.windows(3) {
        if w.iter().all(|b| b.is_ascii_graphic()) {
            out.insert([w[0], w[1], w[2]]);
        }
    }
}

fn query_trigrams(trigrams: &HashMap<[u8; 3], Vec<u32>>, bytes: &[u8]) -> Option<Vec<u32>> {
    if bytes.len() < 3 {
        return None;
    }
    let mut lists: Vec<&Vec<u32>> = Vec::new();
    for w in bytes.windows(3) {
        let key = [w[0], w[1], w[2]];
        let list = trigrams.get(&key)?;
        lists.push(list);
    }
    if lists.is_empty() {
        return None;
    }
    lists.sort_by_key(|l| l.len());
    let mut cur = lists[0].clone();
    for other in &lists[1..] {
        let other_set: HashSet<u32> = other.iter().copied().collect();
        cur.retain(|id| other_set.contains(id));
        if cur.is_empty() {
            return Some(Vec::new());
        }
    }
    Some(cur)
}

fn score_to_severity(score: f64) -> String {
    if score >= 9.0 {
        "CRITICAL".into()
    } else if score >= 7.0 {
        "HIGH".into()
    } else if score >= 4.0 {
        "MEDIUM".into()
    } else if score > 0.0 {
        "LOW".into()
    } else {
        "NONE".into()
    }
}

fn parse_nvd_item(item: &Value) -> Option<CveRecord> {
    let cve = item.get("cve")?;
    let id = cve.get("id")?.as_str()?.trim().to_ascii_uppercase();
    if id.is_empty() {
        return None;
    }

    let description = cve
        .get("descriptions")
        .and_then(|d| d.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|x| x.get("lang").and_then(|l| l.as_str()) == Some("en"))
                .or_else(|| arr.first())
        })
        .and_then(|d| d.get("value"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let mut cvss_score: Option<f64> = None;
    let mut cvss_severity = String::new();
    for ptr in [
        "/metrics/cvssMetricV31/0/cvssData",
        "/metrics/cvssMetricV40/0/cvssData",
        "/metrics/cvssMetricV30/0/cvssData",
        "/metrics/cvssMetricV2/0/cvssData",
    ] {
        if let Some(data) = cve.pointer(ptr) {
            if let Some(score) = data.get("baseScore").and_then(|x| x.as_f64()) {
                cvss_score = Some(score);
                cvss_severity = data
                    .get("baseSeverity")
                    .and_then(|x| x.as_str())
                    .map(|s| s.to_ascii_uppercase())
                    .unwrap_or_else(|| score_to_severity(score));
                break;
            }
        }
    }

    let mut cwes = Vec::new();
    if let Some(weaknesses) = cve.get("weaknesses").and_then(|w| w.as_array()) {
        for w in weaknesses {
            if let Some(descs) = w.get("description").and_then(|d| d.as_array()) {
                for d in descs {
                    if let Some(val) = d.get("value").and_then(|v| v.as_str()) {
                        if val.starts_with("CWE-") && !cwes.contains(&val.to_string()) {
                            cwes.push(val.to_string());
                        }
                    }
                }
            }
        }
    }

    let mut vendors = HashSet::new();
    let mut products = HashSet::new();
    if let Some(configs) = cve.get("configurations").and_then(|c| c.as_array()) {
        for cfg in configs {
            if let Some(nodes) = cfg.get("nodes").and_then(|n| n.as_array()) {
                for node in nodes {
                    if let Some(matches) = node.get("cpeMatch").and_then(|m| m.as_array()) {
                        for m in matches {
                            if let Some(crit) = m.get("criteria").and_then(|s| s.as_str()) {
                                let parts: Vec<&str> = crit.split(':').collect();
                                if parts.len() >= 5 {
                                    if !parts[3].is_empty() && parts[3] != "*" {
                                        vendors.insert(parts[3].to_string());
                                    }
                                    if !parts[4].is_empty() && parts[4] != "*" {
                                        products.insert(parts[4].to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let references = cve
        .get("references")
        .and_then(|r| r.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.get("url").and_then(|u| u.as_str()).map(|s| s.to_string()))
                .take(8)
                .collect()
        })
        .unwrap_or_default();

    Some(CveRecord {
        id,
        published: cve
            .get("published")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        last_modified: cve
            .get("lastModified")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        description,
        cvss_score,
        cvss_severity,
        cwes,
        vendors: vendors.into_iter().take(6).collect(),
        products: products.into_iter().take(8).collect(),
        references,
        in_kev: false,
        kev_date_added: String::new(),
        kev_due_date: String::new(),
        kev_ransomware: String::new(),
        epss_score: None,
        source: "nvd".into(),
    })
}

fn merge_cve_record(dst: &mut CveRecord, inc: CveRecord) {
    if !inc.published.is_empty() && dst.published.is_empty() {
        dst.published = inc.published;
    }
    if !inc.last_modified.is_empty() && inc.last_modified >= dst.last_modified {
        dst.last_modified = inc.last_modified;
    }
    if inc.description.len() > dst.description.len() {
        dst.description = inc.description;
    }
    if let Some(sc) = inc.cvss_score {
        dst.cvss_score = Some(sc);
        if !inc.cvss_severity.is_empty() {
            dst.cvss_severity = inc.cvss_severity;
        }
    } else if dst.cvss_severity.is_empty() && !inc.cvss_severity.is_empty() {
        dst.cvss_severity = inc.cvss_severity;
    }
    for cwe in inc.cwes {
        if !dst.cwes.contains(&cwe) {
            dst.cwes.push(cwe);
        }
    }
    for v in inc.vendors {
        if !dst.vendors.contains(&v) {
            dst.vendors.push(v);
        }
    }
    for p in inc.products {
        if !dst.products.contains(&p) {
            dst.products.push(p);
        }
    }
    for r in inc.references {
        if !dst.references.contains(&r) && dst.references.len() < 12 {
            dst.references.push(r);
        }
    }
    if inc.in_kev {
        dst.in_kev = true;
        if !inc.kev_date_added.is_empty() {
            dst.kev_date_added = inc.kev_date_added;
        }
        if !inc.kev_due_date.is_empty() {
            dst.kev_due_date = inc.kev_due_date;
        }
        if !inc.kev_ransomware.is_empty() {
            dst.kev_ransomware = inc.kev_ransomware;
        }
    }
    if inc.epss_score.is_some() {
        dst.epss_score = inc.epss_score;
    }
    if !inc.source.is_empty() {
        if dst.source.is_empty() {
            dst.source = inc.source;
        } else if !dst.source.contains(&inc.source) {
            dst.source = format!("{},{}", dst.source, inc.source);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_repo(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("stalwart_{name}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_cve_db_merge_persist_and_search() {
        let dir = temp_repo("cve_test");
        {
            let db = CveDatabase::new(&dir);
            db.upsert_many(vec![
                CveRecord {
                    id: "CVE-2021-44228".into(),
                    description: "Apache Log4j2 JNDI RCE vulnerability".into(),
                    cvss_score: Some(10.0),
                    cvss_severity: "CRITICAL".into(),
                    vendors: vec!["apache".into()],
                    products: vec!["log4j".into()],
                    source: "nvd".into(),
                    ..Default::default()
                },
                CveRecord {
                    id: "CVE-2021-44228".into(),
                    in_kev: true,
                    kev_date_added: "2021-12-10".into(),
                    source: "cisa_kev".into(),
                    ..Default::default()
                },
                CveRecord {
                    id: "CVE-2024-3094".into(),
                    description: "XZ Utils backdoor in liblzma".into(),
                    cvss_score: Some(10.0),
                    cvss_severity: "CRITICAL".into(),
                    vendors: vec!["tukaani".into()],
                    products: vec!["xz".into()],
                    source: "nvd".into(),
                    ..Default::default()
                },
            ]);
            db.persist_to_disk().unwrap();
        }

        let db2 = CveDatabase::new(&dir);
        assert_eq!(db2.stats().total_cves, 2);
        assert_eq!(db2.stats().kev_count, 1);

        let hits = db2.search("log4j", 5);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "CVE-2021-44228");
        assert!(hits[0].in_kev);
        assert_eq!(hits[0].cvss_score, Some(10.0));

        // Alias + trigram + structured filter verification
        let alias_hits = db2.search_fast("log4shell", 5);
        assert_eq!(alias_hits.results[0].id, "CVE-2021-44228");
        assert!(!alias_hits.expanded_terms.is_empty());

        let tri_hits = db2.search_fast("liblzm", 5);
        assert_eq!(tri_hits.results[0].id, "CVE-2024-3094");

        let filt_hits = db2.search_fast("kev:true cvss>=9", 5);
        assert_eq!(filt_hits.results.len(), 1);
        assert_eq!(filt_hits.results[0].id, "CVE-2021-44228");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cve_indexed_search_benchmark_5000() {
        let dir = temp_repo("cve_bench");
        let db = CveDatabase::new(&dir);
        let mut batch = Vec::with_capacity(5000);
        for i in 0..5000 {
            batch.push(CveRecord {
                id: format!("CVE-2024-{:05}", 10000 + i),
                description: if i == 4321 {
                    "Fortinet FortiOS SSL-VPN heap buffer overflow RCE".into()
                } else {
                    format!("Sample package-{i} memory corruption issue in component-{}", i % 37)
                },
                vendors: vec![if i == 4321 { "fortinet".into() } else { format!("vendor-{}", i % 50) }],
                products: vec![if i == 4321 { "fortios".into() } else { format!("prod-{}", i % 90) }],
                cvss_score: Some(if i % 10 == 0 { 9.8 } else { 6.5 }),
                cvss_severity: if i % 10 == 0 { "CRITICAL".into() } else { "MEDIUM".into() },
                in_kev: i == 4321 || i % 250 == 0,
                ..Default::default()
            });
        }
        db.upsert_many(batch);
        assert_eq!(db.stats().total_cves, 5000);

        let res = db.search_fast("fortigate ssl-vpn kev:true", 5);
        assert!(!res.results.is_empty());
        assert_eq!(res.results[0].id, "CVE-2024-14321");
        let _ = fs::remove_dir_all(&dir);
    }
}
