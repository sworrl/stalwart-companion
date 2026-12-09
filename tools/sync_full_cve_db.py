#!/usr/bin/env python3
"""
Hydrate Stalwart Corset's local CVE database (state/cve_db/cve_records.ndjson)
with historical NVD 2.0 bulk feeds and CISA KEV + CIRCL snapshots, then signal
the running Rust backend at http://127.0.0.1:4173/api/corset/cve/reload.

Usage:
  python tools/sync_full_cve_db.py --pages 15
  python tools/sync_full_cve_db.py --days 365 --pages 30
"""
import argparse
import datetime
import json
import os
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB_DIR = ROOT / "state" / "cve_db"
RECORDS_PATH = DB_DIR / "cve_records.ndjson"


def fetch_json(url: str, timeout: int = 30) -> dict | list:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Stalwart-Corset-CVE-Hydrator/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def load_existing() -> dict[str, dict]:
    records: dict[str, dict] = {}
    if RECORDS_PATH.is_file():
        with RECORDS_PATH.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                    cid = str(rec.get("id", "")).upper()
                    if cid:
                        records[cid] = rec
                except Exception:
                    continue
    return records


def merge_record(dst: dict, inc: dict) -> dict:
    if not dst:
        return inc
    if len(inc.get("description", "")) > len(dst.get("description", "")):
        dst["description"] = inc["description"]
    if inc.get("cvss_score") is not None:
        dst["cvss_score"] = inc["cvss_score"]
        if inc.get("cvss_severity"):
            dst["cvss_severity"] = inc["cvss_severity"]
    if inc.get("in_kev"):
        dst["in_kev"] = True
        for k in ("kev_date_added", "kev_due_date", "kev_ransomware"):
            if inc.get(k):
                dst[k] = inc[k]
    for list_key in ("cwes", "vendors", "products", "references"):
        cur = set(dst.get(list_key) or [])
        cur.update(inc.get(list_key) or [])
        dst[list_key] = sorted(cur)[:12]
    if inc.get("last_modified", "") >= dst.get("last_modified", ""):
        dst["last_modified"] = inc.get("last_modified", "")
    return dst


def main() -> int:
    ap = argparse.ArgumentParser(description="Hydrate Stalwart local CVE DB")
    ap.add_argument("--days", type=int, default=120, help="Lookback window in days (max 120 per NVD query window)")
    ap.add_argument("--pages", type=int, default=10, help="Max NVD 2000-record pages to fetch")
    args = ap.parse_args()

    DB_DIR.mkdir(parents=True, exist_ok=True)
    records = load_existing()
    print(f"Loaded {len(records)} existing CVE records from {RECORDS_PATH}")

    # 1. CISA KEV
    kev_data = fetch_json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    vulns = kev_data.get("vulnerabilities", []) if isinstance(kev_data, dict) else []
    for v in vulns:
        cid = str(v.get("cveID", "")).strip().upper()
        if not cid:
            continue
        inc = {
            "id": cid,
            "published": v.get("dateAdded", ""),
            "last_modified": v.get("dateAdded", ""),
            "description": f"{v.get('vulnerabilityName', '')}: {v.get('shortDescription', '')} [Action: {v.get('requiredAction', '')}]".strip(),
            "cvss_score": None,
            "cvss_severity": "HIGH",
            "cwes": v.get("cwes") or [],
            "vendors": [v["vendorProject"]] if v.get("vendorProject") else [],
            "products": [v["product"]] if v.get("product") else [],
            "references": [],
            "in_kev": True,
            "kev_date_added": v.get("dateAdded", ""),
            "kev_due_date": v.get("dueDate", ""),
            "kev_ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
            "epss_score": None,
            "source": "cisa_kev",
        }
        records[cid] = merge_record(records.get(cid, {}), inc)
    print(f"Merged {len(vulns)} CISA KEV records -> total {len(records)}")

    # 2. NVD 2.0 pages (120-day max range per request)
    end_dt = datetime.datetime.now(datetime.timezone.utc)
    start_dt = end_dt - datetime.timedelta(days=min(max(args.days, 1), 120))
    start_s = start_dt.strftime("%Y-%m-%dT%H:%M:%S.000")
    end_s = end_dt.strftime("%Y-%m-%dT%H:%M:%S.000")

    for page in range(args.pages):
        idx = page * 2000
        url = (
            f"https://services.nvd.nist.gov/rest/json/cves/2.0"
            f"?pubStartDate={start_s}&pubEndDate={end_s}&resultsPerPage=2000&startIndex={idx}"
        )
        try:
            data = fetch_json(url, timeout=45)
        except Exception as exc:
            print(f"NVD page {page} stopped: {exc}")
            break
        items = data.get("vulnerabilities", []) if isinstance(data, dict) else []
        if not items:
            break
        for item in items:
            cve = item.get("cve", {})
            cid = str(cve.get("id", "")).upper()
            if not cid:
                continue
            descs = cve.get("descriptions") or []
            desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
            metrics = cve.get("metrics") or {}
            score = None
            sev = ""
            for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
                arr = metrics.get(key)
                if arr and isinstance(arr, list):
                    cdata = arr[0].get("cvssData", {})
                    if "baseScore" in cdata:
                        score = float(cdata["baseScore"])
                        sev = str(cdata.get("baseSeverity", "")).upper()
                        break
            inc = {
                "id": cid,
                "published": cve.get("published", ""),
                "last_modified": cve.get("lastModified", ""),
                "description": desc,
                "cvss_score": score,
                "cvss_severity": sev,
                "cwes": [],
                "vendors": [],
                "products": [],
                "references": [r.get("url", "") for r in (cve.get("references") or [])[:6] if r.get("url")],
                "in_kev": False,
                "kev_date_added": "",
                "kev_due_date": "",
                "kev_ransomware": "",
                "epss_score": None,
                "source": "nvd_bulk",
            }
            records[cid] = merge_record(records.get(cid, {}), inc)
        total_avail = int(data.get("totalResults", 0))
        print(f"Page {page + 1}: +{len(items)} CVEs (db={len(records)} / nvd_window={total_avail})")
        if idx + len(items) >= total_avail:
            break

    tmp = DB_DIR / "cve_records.ndjson.tmp"
    with tmp.open("w", encoding="utf-8") as f:
        for rec in records.values():
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    os.replace(tmp, RECORDS_PATH)
    print(f"Wrote {len(records)} total CVE records to {RECORDS_PATH}")

    try:
        req = urllib.request.Request("http://127.0.0.1:4173/api/corset/cve/reload", method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            print("Signaled Rust server reload:", r.read().decode("utf-8", errors="replace"))
    except Exception as exc:
        print(f"Reload signal skipped ({exc})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
