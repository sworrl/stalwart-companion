use crate::error::CoreError;
use crate::privacy::PrivacyManager;
use crate::search::{decode_html_entities, percent_encode, strip_html_tags};
use regex::Regex;
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Instant;

/// Maps provider name to a privacy-preserving DNS-over-HTTPS JSON endpoint.
pub fn doh_endpoint_url(provider: &str, domain: &str, record_type: &str) -> (&'static str, String) {
    let clean_dom = percent_encode(domain.trim().trim_end_matches('.'));
    let clean_type = percent_encode(
        if record_type.trim().is_empty() {
            "A"
        } else {
            record_type.trim()
        },
    );
    match provider.trim().to_ascii_lowercase().as_str() {
        "cloudflare" | "cf" => (
            "cloudflare",
            format!("https://cloudflare-dns.com/dns-query?name={clean_dom}&type={clean_type}"),
        ),
        "mullvad" => (
            "mullvad",
            format!("https://dns.mullvad.net/dns-query?name={clean_dom}&type={clean_type}"),
        ),
        _ => (
            "quad9",
            format!("https://dns.quad9.net:5053/dns-query?name={clean_dom}&type={clean_type}"),
        ),
    }
}

async fn query_doh_single(
    client: &Client,
    clean_domain: &str,
    rtype: &str,
    order: &[&str],
) -> Result<(&'static str, u64, Vec<Value>, Vec<Value>), CoreError> {
    let mut last_err = String::new();
    for prov in order {
        let (pname, url) = doh_endpoint_url(prov, clean_domain, rtype);
        match client
            .get(&url)
            .header("Accept", "application/dns-json")
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                let raw_text = resp.text().await.unwrap_or_default();
                if let Ok(val) = serde_json::from_str::<Value>(&raw_text) {
                    let answers = val
                        .get("Answer")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    let authority = val
                        .get("Authority")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    let status = val.get("Status").and_then(|v| v.as_u64()).unwrap_or(0);
                    return Ok((pname, status, answers, authority));
                }
                last_err = format!("{pname} returned non-JSON DoH response");
            }
            Ok(resp) => {
                last_err = format!("{pname} HTTP {}", resp.status());
            }
            Err(e) => {
                last_err = format!("{pname}: {e}");
            }
        }
    }
    Err(CoreError::Upstream(format!(
        "All DoH providers failed over anonymous transport: {last_err}"
    )))
}

/// Performs zero-trace DNS-over-HTTPS lookup strictly routed through Tor/VPN (zero OS resolver or NextDNS trace).
/// Supports specific record types (A, AAAA, TXT, MX, NS, CAA) or "ALL" / "ANY" for full multi-record sweep.
pub async fn anon_dns_lookup(
    privacy: &PrivacyManager,
    domain: &str,
    record_type: &str,
    provider_override: Option<&str>,
) -> Result<Value, CoreError> {
    let clean_domain = normalize_domain_input(domain)?;
    let rtype = if record_type.trim().is_empty() {
        "A".to_string()
    } else {
        record_type.trim().to_ascii_uppercase()
    };

    let transport = privacy.resolve_outbound_client(Some("anon_doh")).await?;
    let preferred = provider_override
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| privacy.config().doh_provider);

    let mut order = vec![preferred.as_str(), "cloudflare", "quad9", "mullvad"];
    order.dedup();

    if rtype == "ALL" || rtype == "ANY" {
        let (r_a, r_aaaa, r_mx, r_txt, r_ns, r_caa) = tokio::join!(
            query_doh_single(&transport.client, &clean_domain, "A", &order),
            query_doh_single(&transport.client, &clean_domain, "AAAA", &order),
            query_doh_single(&transport.client, &clean_domain, "MX", &order),
            query_doh_single(&transport.client, &clean_domain, "TXT", &order),
            query_doh_single(&transport.client, &clean_domain, "NS", &order),
            query_doh_single(&transport.client, &clean_domain, "CAA", &order),
        );
        let mut records_map = serde_json::Map::new();
        let mut combined_answers = Vec::new();
        let mut used_provider = preferred.clone();
        for (kind, res) in [
            ("A", r_a),
            ("AAAA", r_aaaa),
            ("MX", r_mx),
            ("TXT", r_txt),
            ("NS", r_ns),
            ("CAA", r_caa),
        ] {
            if let Ok((pname, _, ans, _)) = res {
                used_provider = pname.to_string();
                combined_answers.extend(ans.iter().cloned());
                records_map.insert(kind.into(), Value::Array(ans));
            } else {
                records_map.insert(kind.into(), Value::Array(vec![]));
            }
        }
        return Ok(json!({
            "ok": true,
            "domain": clean_domain,
            "record_type": "ALL",
            "provider": used_provider,
            "route_label": transport.route_label,
            "total_records": combined_answers.len(),
            "records": Value::Object(records_map),
            "answers": combined_answers,
        }));
    }

    let (pname, status, answers, authority) =
        query_doh_single(&transport.client, &clean_domain, &rtype, &order).await?;
    Ok(json!({
        "ok": true,
        "domain": clean_domain,
        "record_type": rtype,
        "provider": pname,
        "route_label": transport.route_label,
        "status": status,
        "answers": answers,
        "authority": authority,
    }))
}

/// Classifies an IP, ASN (e.g. AS13335), or domain into its canonical RDAP path segment.
pub fn classify_rdap_path(target: &str) -> Result<String, CoreError> {
    let t = target.trim();
    if t.is_empty() {
        return Err(CoreError::Upstream("Target IP, ASN, or domain is required".into()));
    }
    if let Ok(ip) = t.parse::<IpAddr>() {
        return Ok(format!("ip/{ip}"));
    }
    let upper = t.to_ascii_uppercase();
    if let Some(rest) = upper.strip_prefix("AS") {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return Ok(format!("autnum/{rest}"));
        }
    }
    if t.chars().all(|c| c.is_ascii_digit()) {
        return Ok(format!("autnum/{t}"));
    }
    let clean_dom = t
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or(t)
        .trim_end_matches('.');
    if !clean_dom.contains('.') {
        return Err(CoreError::Upstream(format!("Unrecognized RDAP target '{t}'")));
    }
    Ok(format!("domain/{}", percent_encode(clean_dom)))
}

/// Queries RDAP registration/ownership metadata strictly through Tor/VPN (zero local trace).
pub async fn anon_rdap_lookup(privacy: &PrivacyManager, target: &str) -> Result<Value, CoreError> {
    let path = classify_rdap_path(target)?;
    let transport = privacy.resolve_outbound_client(Some("anon_rdap")).await?;
    let url = format!("https://rdap.org/{path}");
    let resp = transport
        .client
        .get(&url)
        .header("Accept", "application/rdap+json, application/json")
        .send()
        .await?;
    let status = resp.status();
    if !status.is_success() {
        return Err(CoreError::Upstream(format!("RDAP HTTP {status} for {url}")));
    }
    let val: Value = resp.json().await?;
    let handle = val.get("handle").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let name = val
        .get("name")
        .or_else(|| val.get("ldhName"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let country = val.get("country").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let statuses = val.get("status").cloned().unwrap_or(Value::Null);
    let events = val.get("events").cloned().unwrap_or(Value::Null);
    let nameservers = val.get("nameservers").cloned().unwrap_or(Value::Null);
    let entities = val.get("entities").cloned().unwrap_or(Value::Null);
    let start_addr = val.get("startAddress").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let end_addr = val.get("endAddress").and_then(|v| v.as_str()).unwrap_or("").to_string();

    Ok(json!({
        "ok": true,
        "target": target.trim(),
        "rdap_url": url,
        "route_label": transport.route_label,
        "handle": handle,
        "name": name,
        "country": country,
        "range": if !start_addr.is_empty() { format!("{start_addr} - {end_addr}") } else { String::new() },
        "statuses": statuses,
        "nameservers": nameservers,
        "events": events,
        "entities": entities,
    }))
}

/// Fetches a `.i2p` eepsite or URL strictly through the local I2P HTTP/SOCKS5 router proxy.
pub async fn i2p_fetch(
    privacy: &PrivacyManager,
    url: &str,
    max_chars: usize,
) -> Result<Value, CoreError> {
    let target = url.trim();
    if !target.starts_with("http://") && !target.starts_with("https://") {
        return Err(CoreError::Upstream("URL must start with http:// or https://".into()));
    }
    let (client, proxy_url) = privacy.build_i2p_client().await?;
    let resp = client.get(target).send().await?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(CoreError::Upstream(format!("I2P HTTP {status} from {target}")));
    }
    let cleaned: String = strip_html_tags(&body).chars().take(max_chars.clamp(200, 16384)).collect();
    Ok(json!({
        "ok": true,
        "url": target,
        "route_label": format!("I2P PROXY ({proxy_url})"),
        "status": status.as_u16(),
        "excerpt": cleaned,
    }))
}

/// Validates a CIDv0 (`Qm...`) or CIDv1 (`baf...`) identifier without path traversal.
pub fn validate_ipfs_cid(cid: &str) -> Result<String, CoreError> {
    let c = cid.trim().trim_start_matches("ipfs://").trim_start_matches('/');
    let first = c.split('/').next().unwrap_or("");
    let valid_chars = !first.is_empty()
        && first.len() >= 16
        && first.chars().all(|ch| ch.is_ascii_alphanumeric());
    if !valid_chars || (!first.starts_with("Qm") && !first.starts_with("baf")) {
        return Err(CoreError::Upstream(format!(
            "Invalid IPFS CID '{cid}' (expected CIDv0 Qm... or CIDv1 baf...)"
        )));
    }
    Ok(first.to_string())
}

/// Fetches decentralized IPFS content strictly over Tor/VPN gateways (no local IPFS daemon required).
pub async fn ipfs_fetch(
    privacy: &PrivacyManager,
    cid: &str,
    subpath: &str,
    max_chars: usize,
) -> Result<Value, CoreError> {
    let clean_cid = validate_ipfs_cid(cid)?;
    let clean_sub = subpath.trim().trim_start_matches('/');
    if clean_sub.contains("..") {
        return Err(CoreError::Upstream("Path traversal rejected in IPFS subpath".into()));
    }
    let suffix = if clean_sub.is_empty() {
        clean_cid.clone()
    } else {
        format!("{clean_cid}/{clean_sub}")
    };

    let transport = privacy.resolve_outbound_client(Some("ipfs")).await?;
    let gateways = [
        format!("https://dweb.link/ipfs/{suffix}"),
        format!("https://ipfs.io/ipfs/{suffix}"),
    ];
    let mut last_err = String::new();
    for gw in gateways {
        match transport.client.get(&gw).send().await {
            Ok(resp) if resp.status().is_success() => {
                let ctype = resp
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("text/plain")
                    .to_string();
                let body = resp.text().await.unwrap_or_default();
                let rendered = if ctype.contains("html") {
                    strip_html_tags(&body)
                } else {
                    body
                };
                let excerpt: String = rendered.chars().take(max_chars.clamp(200, 16384)).collect();
                return Ok(json!({
                    "ok": true,
                    "cid": clean_cid,
                    "gateway_url": gw,
                    "route_label": transport.route_label,
                    "content_type": ctype,
                    "excerpt": excerpt,
                }));
            }
            Ok(resp) => last_err = format!("{gw} HTTP {}", resp.status()),
            Err(e) => last_err = format!("{gw}: {e}"),
        }
    }
    Err(CoreError::Upstream(format!("IPFS gateway fetch failed: {last_err}")))
}

pub fn normalize_domain_input(raw: &str) -> Result<String, CoreError> {
    let lower = raw.trim().to_ascii_lowercase();
    let clean = lower
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.');
    if clean.is_empty() || !clean.contains('.') || clean.contains(' ') {
        return Err(CoreError::Upstream(format!(
            "Valid domain name is required (got '{raw}')"
        )));
    }
    Ok(clean.to_string())
}

pub fn extract_html_title(html: &str) -> String {
    let re = Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap();
    re.captures(html)
        .map(|c| decode_html_entities(&strip_html_tags(&c[1])))
        .unwrap_or_default()
}

pub fn dedup_ct_rows(rows: &[Value], limit: usize) -> (Vec<String>, Vec<String>) {
    let mut subs = BTreeSet::new();
    let mut issuers = BTreeSet::new();
    for r in rows {
        if let Some(nv) = r.get("name_value").and_then(|v| v.as_str()) {
            for line in nv.lines() {
                let host = line.trim().trim_start_matches("*.").to_ascii_lowercase();
                if !host.is_empty() && host.contains('.') {
                    subs.insert(host);
                }
            }
        }
        if let Some(iss) = r.get("issuer_name").and_then(|v| v.as_str()) {
            let short: String = iss
                .split(',')
                .find(|p| p.trim_start().starts_with("O=") || p.trim_start().starts_with("CN="))
                .unwrap_or(iss)
                .trim()
                .chars()
                .take(80)
                .collect();
            if !short.is_empty() {
                issuers.insert(short);
            }
        }
    }
    let sub_list: Vec<String> = subs.into_iter().take(limit.clamp(1, 250)).collect();
    let issuer_list: Vec<String> = issuers.into_iter().take(20).collect();
    (sub_list, issuer_list)
}

/// Probes any `.onion` service or clearnet HTTP(S) endpoint over Tor/VPN, returning status, security headers,
/// `Onion-Location`, page `<title>`, latency, and a text excerpt.
pub async fn anon_onion_probe(privacy: &PrivacyManager, url: &str) -> Result<Value, CoreError> {
    let raw = url.trim();
    let target = if raw.starts_with("http://") || raw.starts_with("https://") {
        raw.to_string()
    } else if raw.contains(".onion") {
        format!("http://{raw}")
    } else if raw.contains('.') {
        format!("https://{raw}")
    } else {
        return Err(CoreError::Upstream(format!("Valid URL or .onion host required (got '{url}')")));
    };

    let transport = privacy.resolve_outbound_client(Some("onion_probe")).await?;
    let started = Instant::now();
    let resp = transport.client.get(&target).send().await?;
    let latency_ms = started.elapsed().as_millis() as u64;
    let status = resp.status();
    let final_url = resp.url().to_string();
    let hdrs = resp.headers().clone();
    let get_h = |k: &str| {
        hdrs.get(k)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    };
    let body = resp.text().await.unwrap_or_default();
    let title = extract_html_title(&body);
    let excerpt: String = strip_html_tags(&body).chars().take(500).collect();

    Ok(json!({
        "ok": true,
        "url": target,
        "final_url": final_url,
        "is_onion": target.to_ascii_lowercase().contains(".onion"),
        "route_label": transport.route_label,
        "status": status.as_u16(),
        "latency_ms": latency_ms,
        "title": title,
        "onion_location": get_h("onion-location"),
        "headers": {
            "server": get_h("server"),
            "x_powered_by": get_h("x-powered-by"),
            "hsts": get_h("strict-transport-security"),
            "csp": get_h("content-security-policy"),
            "x_frame_options": get_h("x-frame-options"),
            "x_content_type_options": get_h("x-content-type-options"),
        },
        "excerpt": excerpt,
    }))
}

/// Enumerates Certificate Transparency subdomains via crt.sh strictly over Tor/VPN (zero OS DNS trace).
pub async fn anon_ct_subdomains(
    privacy: &PrivacyManager,
    domain: &str,
    limit: usize,
) -> Result<Value, CoreError> {
    let clean_dom = normalize_domain_input(domain)?;
    let transport = privacy.resolve_outbound_client(Some("ct_sub")).await?;
    let url = format!("https://crt.sh/?q=%25.{clean_dom}&output=json");
    let resp = transport.client.get(&url).send().await?;
    if !resp.status().is_success() {
        return Err(CoreError::Upstream(format!("crt.sh HTTP {}", resp.status())));
    }
    let rows: Vec<Value> = resp.json().await.unwrap_or_default();
    let (subdomains, issuers) = dedup_ct_rows(&rows, limit);
    Ok(json!({
        "ok": true,
        "domain": clean_dom,
        "route_label": transport.route_label,
        "raw_cert_count": rows.len(),
        "total_subdomains": subdomains.len(),
        "subdomains": subdomains,
        "issuers": issuers,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_doh_endpoint_mapping() {
        let (p, u) = doh_endpoint_url("quad9", "example.com.", "TXT");
        assert_eq!(p, "quad9");
        assert_eq!(u, "https://dns.quad9.net:5053/dns-query?name=example.com&type=TXT");

        let (p2, u2) = doh_endpoint_url("mullvad", "eff.org", "AAAA");
        assert_eq!(p2, "mullvad");
        assert_eq!(u2, "https://dns.mullvad.net/dns-query?name=eff.org&type=AAAA");
    }

    #[test]
    fn test_classify_rdap_targets() {
        assert_eq!(classify_rdap_path("1.1.1.1").unwrap(), "ip/1.1.1.1");
        assert_eq!(classify_rdap_path("AS13335").unwrap(), "autnum/13335");
        assert_eq!(classify_rdap_path("https://example.org/test").unwrap(), "domain/example.org");
        assert!(classify_rdap_path("notadomain").is_err());
    }

    #[test]
    fn test_validate_ipfs_cid() {
        let c0 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
        assert_eq!(validate_ipfs_cid(c0).unwrap(), c0);
        assert!(validate_ipfs_cid("not-a-cid").is_err());
    }

    #[test]
    fn test_extract_html_title_and_clean_domain() {
        assert_eq!(normalize_domain_input("HTTPS://Dev.Example.ORG/path:443").unwrap(), "dev.example.org");
        assert_eq!(extract_html_title("<html><head><title>Tor Project &amp; Privacy</title></head></html>"), "Tor Project & Privacy");
    }

    #[test]
    fn test_dedup_ct_subdomains() {
        let rows = vec![
            json!({"name_value": "*.api.example.com\nwww.example.com", "issuer_name": "C=US, O=Let's Encrypt, CN=R3"}),
            json!({"name_value": "www.example.com\ndev.example.com", "issuer_name": "C=US, O=Let's Encrypt, CN=R3"}),
        ];
        let (subs, issuers) = dedup_ct_rows(&rows, 50);
        assert_eq!(subs, vec!["api.example.com", "dev.example.com", "www.example.com"]);
        assert_eq!(issuers, vec!["O=Let's Encrypt"]);
    }
}
