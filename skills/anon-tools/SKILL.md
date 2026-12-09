---
name: anon-tools
description: Zero-trace multi-transport online research and discovery for Stalwart Corset (Tor SOCKS5h, I2P, Lokinet, Privacy VPNs, DoH, RDAP, IPFS, Mojeek/Marginalia/SearXNG, and Usenet NNTPS/Newznab).
---

# Anon & Zero-Trace Online Discovery Tools

Use these native tools to search and inspect online targets without leaving local DNS, OS cache, or standard-wire traces.

## Available Transports & Tools

1. **Check & Rotate Anon Posture (`anon_status`)**
   - `{"verify_exit": true, "rotate": false}` checks Tor SOCKS5h (`9050/9150`), I2P (`127.0.0.1:4444` / `4447`), Lokinet, Privacy VPNs (Proton, Mullvad, IVPN, AirVPN), Custom SOCKS5h proxy, SearXNG URL, and Usenet config, then probes external exit IP strictly over Tor/VPN.
   - `{"rotate": true}` bumps the SOCKS5h stream-isolation nonce so subsequent requests establish fresh Tor circuits.

2. **Zero-Trace DNS, CT & HTTP/.onion Recon**
   - `anon_dns_lookup`: `{"domain": "example.com", "record_type": "ALL|A|AAAA|TXT|MX|NS|CAA", "provider": "quad9|cloudflare|mullvad"}` — runs DoH JSON queries (or a full concurrent `ALL` sweep across A/AAAA/MX/TXT/NS/CAA) strictly over Tor/VPN. Never run `Resolve-DnsName` or `nslookup`.
   - `anon_rdap_lookup`: `{"target": "example.com or 1.1.1.1 or AS13335"}` — queries `rdap.org` ownership, nameservers, CIDR ranges, and registrar dates over Tor/VPN.
   - `anon_ct_subdomains`: `{"domain": "example.com", "limit": 60}` — enumerates deduplicated Certificate Transparency subdomains and certificate issuers via `crt.sh` over Tor/VPN.
   - `anon_onion_probe`: `{"url": "https://example.com or http://....onion/"}` — measures HTTP status, `<title>`, security headers (HSTS/CSP/XFO/XCTO), and detects `Onion-Location` headers advertising `.onion` mirrors over Tor/VPN.

3. **Expanded Zero-Trace Web, Deep-Web & Decentralized Networks**
   - `web_search` / `deep_web_search` / `darkweb_search`: fans out over Tor/VPN across DuckDuckGo, **Mojeek**, **Marginalia**, optional **SearXNG**, Wikipedia, HackerNews, GitHub, arXiv, `crt.sh`, Wayback CDX, **Internet Archive**, Shodan InternetDB, **OSV.dev**, Ahmia `.onion`, and Ransomware.live.
   - `i2p_fetch`: `{"url": "http://....i2p/"}` — fetches `.i2p` eepsites or clearnet via local I2P HTTP/SOCKS5 proxy (`127.0.0.1:4444`/`4447`).
   - `ipfs_fetch`: `{"cid": "Qm... or baf...", "path": "optional/file"}` — fetches content-addressed IPFS objects through Tor/VPN gateways (`dweb.link` / `ipfs.io`).

4. **Usenet / Newsgroups (`usenet_tool`)**
   - Credentials and optional Newznab API key are configured in **Privacy & Anon Hub** (Shield button) and stored locally in `state/privacy/usenet.json`. Passwords and API keys are never exposed in tool outputs or logs.
   - Direct NNTP(S) TCP connections use RFC 1928 SOCKS5h (`ATYP=0x03` remote DNS) + `rustls` TLS over Tor/VPN (`fail-closed` if clandestine mode is active and all anon transports are offline).
   - Actions:
     - `{"action": "status"}` — check masked Usenet & indexer config state.
     - `{"action": "test"}` — test NNTPS greeting, TLS handshake, and auth latency over Tor/VPN.
     - `{"action": "list_groups", "wildmat": "comp.security.*", "limit": 40}` — list matching newsgroups.
     - `{"action": "group_info", "group": "comp.risks"}` — get article watermark range (`low..high`).
     - `{"action": "search_headers", "group": "comp.risks", "query": "vulnerability", "scan_count": 300, "limit": 25}` — run `XOVER` range header search directly on your NNTP server.
     - `{"action": "read_article", "group": "comp.risks", "article_id": "<msg@id>", "headers_only": false}` — read an article or headers over NNTPS.
     - `{"action": "indexer_search", "query": "...", "limit": 25}` — query your configured Newznab API over Tor/VPN.
     - `{"action": "public_search", "query": "...", "limit": 25}` — search public Usenet header archives (NZBIndex / Binsearch) over Tor/VPN even without NNTP credentials.

## OPSEC Rules
- Never leak queries over OS DNS (`nslookup`, `Resolve-DnsName`) or unproxied `curl` / `Invoke-WebRequest`.
- Never bind or route through work/personal tunnels (`FT-*`, Tailscale, ZeroTier, Cisco, Forti).
- Update the bespoke right-side Workspace pane (`update_workspace_pane`) with organized entities, DNS/RDAP findings, Usenet matches, and exit verification state.
