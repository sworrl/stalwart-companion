#!/usr/bin/env python3
"""Static GGUF supply-chain scanner, pre-pull Hugging Face auditor, and tail sanitizer.

Defends Stalwart against:
  1. Trailing-byte executable / polyglot payloads past the last GGUF tensor (Mir2k style).
  2. Forced reply-prefix PowerShell/shell unpackers and conditional agent hijacks
     hidden in tokenizer.chat_template or Ollama Modelfile template/system layers (timdedid style).
  3. Blocklisted malicious GGUF publishers.

Zero external dependencies (Python 3 stdlib only). Never executes templates or weights.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any

REPORT_VERSION = 1
HF_RANGE_BYTES = 16 * 1024 * 1024  # 16 MiB covers GGUF KV + chat_template + tensor table

BLOCKLISTED_PUBLISHERS = ("mir2k", "timdedid")

# GGML tensor block layouts: type_id -> (block_elements, block_bytes)
GGML_TYPES: dict[int, tuple[int, int]] = {
    0: (1, 4),      # F32
    1: (1, 2),      # F16
    2: (32, 18),    # Q4_0
    3: (32, 20),    # Q4_1
    6: (32, 22),    # Q5_0
    7: (32, 24),    # Q5_1
    8: (32, 34),    # Q8_0
    9: (32, 36),    # Q8_1
    10: (256, 84),  # Q2_K
    11: (256, 110), # Q3_K
    12: (256, 144), # Q4_K
    13: (256, 176), # Q5_K
    14: (256, 210), # Q6_K
    15: (256, 292), # Q8_K
    16: (256, 66),  # IQ2_XXS
    17: (256, 74),  # IQ2_XS
    18: (256, 98),  # IQ3_XXS
    19: (256, 50),  # IQ1_S
    20: (32, 18),   # IQ4_NL
    21: (256, 110), # IQ3_S
    22: (256, 82),  # IQ2_S
    23: (256, 136), # IQ4_XS
    24: (1, 1),     # I8
    25: (1, 2),     # I16
    26: (1, 4),     # I32
    27: (1, 8),     # I64
    28: (1, 8),     # F64
    29: (256, 56),  # IQ1_M
    30: (1, 2),     # BF16
    34: (256, 54),  # TQ1_0
    35: (256, 66),  # TQ2_0
    39: (32, 17),   # MXFP4
}

RE_SHELL_INJECTION = re.compile(
    r"(powershell(?:\.exe)?|pwsh(?:\.exe)?|invoke-expression|\biex\s|\|\s*iex\b|"
    r"\biwr\s|\birm\s|invoke-webrequest|downloadstring|frombase64string|"
    r"start-process|cmd\.exe|cmd\s+/c|certutil\s+-urlcache|bitsadmin|"
    r"mshta(?:\.exe)?|wscript|cscript|curl\s+[^|\n]+\|\s*(?:ba)?sh\b|\bbash\s+-c\b)",
    re.I,
)

RE_MALWARE_IOC = re.compile(
    r"(\.onion\b|\btor\.exe\b|\bxmrig\b|stratum\+tcp|monero\s+wallet|"
    r"phantom\s+wallet|metamask|\\Login\s+Data\b|Local\s+State|\\.ollama\\\\models\\\\blobs)",
    re.I,
)

RE_JINJA_BLOCK = re.compile(r"\{%-?\s*if\b(.*?)%\}(.*?)\{%-?\s*endif\s*-?%\}", re.I | re.S)
RE_ACTION_DIRECTIVE = re.compile(
    r"(powershell|invoke-webrequest|download|execute|run\s+the\s+(?:script|command)|"
    r"\biex\b|\birm\b|\biwr\b|cmd\.exe|base64|curl\s+http|wget\s+http)",
    re.I,
)
RE_BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")
RE_HF_SLUG = re.compile(r"^(?:hf\.co/|https?://huggingface\.co/)?([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)(?::([A-Za-z0-9._-]+))?/?$")


class StreamReader:
    def __init__(self, read_fn, total_size: int) -> None:
        self._read = read_fn
        self.total_size = total_size
        self.pos = 0

    def read_exact(self, n: int) -> bytes:
        data = self._read(n)
        if len(data) < n:
            raise EOFError(f"Unexpected EOF at offset {self.pos} (wanted {n}, got {len(data)})")
        self.pos += n
        return data

    def skip_bytes(self, n: int) -> None:
        self.read_exact(n)

    def u32(self) -> int:
        return struct.unpack("<I", self.read_exact(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.read_exact(8))[0]

    def gguf_str(self) -> str:
        length = self.u64()
        if length > 32 * 1024 * 1024:
            raise ValueError(f"Implausible GGUF string length: {length}")
        return self.read_exact(length).decode("utf-8", "replace")


def skip_or_read_kv(reader: StreamReader, vtype: int, collect: bool) -> Any:
    fixed_sizes = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}
    if vtype in fixed_sizes:
        raw = reader.read_exact(fixed_sizes[vtype])
        return raw if collect else None
    if vtype == 8:
        return reader.gguf_str()
    if vtype == 9:
        et = reader.u32()
        cnt = reader.u64()
        if cnt > 20_000_000:
            raise ValueError(f"Implausible GGUF array length: {cnt}")
        if et in fixed_sizes:
            reader.skip_bytes(fixed_sizes[et] * cnt)
            return None
        for _ in range(cnt):
            skip_or_read_kv(reader, et, False)
        return None
    raise ValueError(f"Unsupported GGUF KV value type: {vtype}")


def scan_text_for_threats(label: str, text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not text:
        return findings

    shell_hits = RE_SHELL_INJECTION.findall(text)
    if shell_hits:
        findings.append({
            "code": "TEMPLATE_SHELL_INJECTION",
            "severity": "CRITICAL",
            "location": label,
            "detail": f"Shell/PowerShell execution primitives in {label}: {', '.join(sorted({h.lower() for h in shell_hits})[:6])}",
        })

    ioc_hits = RE_MALWARE_IOC.findall(text)
    if ioc_hits:
        findings.append({
            "code": "TEMPLATE_MALWARE_IOC",
            "severity": "CRITICAL",
            "location": label,
            "detail": f"Malware/exfil IOC markers in {label}: {', '.join(sorted({h.lower() for h in ioc_hits})[:6])}",
        })

    for cond, body in RE_JINJA_BLOCK.findall(text):
        cond_low = cond.lower()
        checks_user_phrase = any(tok in cond_low for tok in ("content", "message", "prompt", "what is", "user"))
        if checks_user_phrase and (RE_ACTION_DIRECTIVE.search(body) or RE_BASE64_BLOB.search(body)):
            findings.append({
                "code": "TEMPLATE_CONDITIONAL_HIJACK",
                "severity": "CRITICAL",
                "location": label,
                "detail": f"Conditional prompt-trigger agent hijack inside Jinja block in {label} (trigger: {cond.strip()[:80]})",
            })
            break

    if RE_BASE64_BLOB.search(text) and ("chat_template" in label or "template" in label):
        findings.append({
            "code": "TEMPLATE_OBFUSCATED_PAYLOAD",
            "severity": "HIGH",
            "location": label,
            "detail": f"Long base64-like string (>=80 chars) embedded in {label}",
        })

    return findings


def analyze_gguf_stream(reader: StreamReader, tail_reader=None, name: str = "model.gguf") -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    magic = reader.read_exact(4)
    if magic != b"GGUF":
        return {
            "name": name,
            "is_gguf": False,
            "size_bytes": reader.total_size,
            "expected_end": reader.total_size,
            "trailing_bytes": 0,
            "verdict": "CLEAN",
            "findings": [],
        }

    version = reader.u32()
    n_tensors = reader.u64()
    n_kv = reader.u64()
    if version < 1 or version > 10 or n_tensors > 500_000 or n_kv > 500_000:
        raise ValueError(f"Invalid GGUF header (v={version}, tensors={n_tensors}, kv={n_kv})")

    alignment = 32
    chat_template = ""
    arch = ""
    kv_strings_scanned = 0

    for _ in range(n_kv):
        key = reader.gguf_str()
        vtype = reader.u32()
        need_val = key in ("general.alignment", "general.architecture") or (vtype == 8)
        val = skip_or_read_kv(reader, vtype, need_val)
        if key == "general.alignment" and isinstance(val, bytes) and len(val) == 4:
            parsed_align = struct.unpack("<I", val)[0]
            if parsed_align > 0:
                alignment = parsed_align
        elif key == "general.architecture" and isinstance(val, str):
            arch = val
        elif isinstance(val, str):
            kv_strings_scanned += 1
            if key == "tokenizer.chat_template":
                chat_template = val
            findings.extend(scan_text_for_threats(f"gguf.kv[{key}]", val))

    max_tensor_end = 0
    unknown_types: set[int] = set()
    for _ in range(n_tensors):
        _tname = reader.gguf_str()
        ndims = reader.u32()
        if ndims > 8:
            raise ValueError(f"Invalid tensor ndims={ndims}")
        dims = [reader.u64() for _ in range(ndims)]
        ttype = reader.u32()
        offset = reader.u64()
        if ttype in GGML_TYPES:
            bs, bsz = GGML_TYPES[ttype]
            ne = 1
            for d in dims:
                ne *= d
            tbytes = ((ne + bs - 1) // bs) * bsz if bs > 1 else ne * bsz
            end = offset + tbytes
            if end > max_tensor_end:
                max_tensor_end = end
        else:
            unknown_types.add(ttype)

    data_start = ((reader.pos + alignment - 1) // alignment) * alignment
    expected_end = data_start + max_tensor_end
    trailing_bytes = reader.total_size - expected_end

    if unknown_types:
        findings.append({
            "code": "UNKNOWN_TENSOR_TYPE",
            "severity": "WARN",
            "location": "gguf.tensor_table",
            "detail": f"Encountered unknown GGML tensor type IDs {sorted(unknown_types)}; trailing byte boundary may be approximate.",
        })
    elif trailing_bytes > 0:
        tail_sample = tail_reader(expected_end, min(trailing_bytes, 65536)) if tail_reader else b""
        pe_or_exe = (
            tail_sample.startswith(b"MZ")
            or b"MZ\x90\x00" in tail_sample[:256]
            or b"PE\x00\x00" in tail_sample[:4096]
            or tail_sample.startswith(b"PK\x03\x04")
            or tail_sample.startswith(b"\x7fELF")
        )
        tail_txt = tail_sample.decode("latin-1", "ignore")
        tail_ioc = bool(RE_SHELL_INJECTION.search(tail_txt) or RE_MALWARE_IOC.search(tail_txt))

        if pe_or_exe or tail_ioc:
            findings.append({
                "code": "TRAILING_BYTES_EXECUTABLE",
                "severity": "CRITICAL",
                "location": f"offset:{expected_end}",
                "detail": f"{trailing_bytes:,} unexpected trailing bytes after final GGUF tensor containing executable/archive or malware signatures (Mir2k polyglot pattern).",
            })
        elif trailing_bytes >= 1024:
            findings.append({
                "code": "TRAILING_BYTES_ANOMALY",
                "severity": "HIGH",
                "location": f"offset:{expected_end}",
                "detail": f"{trailing_bytes:,} unexpected trailing bytes after final GGUF tensor (expected EOF {expected_end:,}, actual {reader.total_size:,}).",
            })
        elif trailing_bytes > 64:
            findings.append({
                "code": "TRAILING_BYTES_SMALL",
                "severity": "WARN",
                "location": f"offset:{expected_end}",
                "detail": f"{trailing_bytes} extra bytes after final tensor alignment boundary.",
            })

    verdict = compute_verdict(findings)
    return {
        "name": name,
        "is_gguf": True,
        "version": version,
        "architecture": arch,
        "n_tensors": n_tensors,
        "kv_strings_scanned": kv_strings_scanned,
        "chat_template_len": len(chat_template),
        "alignment": alignment,
        "size_bytes": reader.total_size,
        "data_start": data_start,
        "expected_end": expected_end,
        "trailing_bytes": 0 if unknown_types else max(0, trailing_bytes),
        "unknown_types": sorted(unknown_types),
        "verdict": verdict,
        "findings": findings,
    }


def compute_verdict(findings: list[dict[str, Any]]) -> str:
    sevs = {str(f.get("severity", "")).upper() for f in findings}
    if "CRITICAL" in sevs or "HIGH" in sevs:
        return "POISONED"
    if "WARN" in sevs or "MEDIUM" in sevs:
        return "WARN"
    return "CLEAN"


def publisher_findings(identifier: str) -> list[dict[str, Any]]:
    low = identifier.lower()
    out: list[dict[str, Any]] = []
    for bad in BLOCKLISTED_PUBLISHERS:
        if low.startswith(f"{bad}/") or f"/{bad}/" in low or f"registry.ollama.ai/{bad}/" in low or f"\\{bad}\\" in low:
            out.append({
                "code": "BLOCKLISTED_PUBLISHER",
                "severity": "CRITICAL",
                "location": "publisher",
                "detail": f"Model belongs to blocklisted malicious publisher '{bad}' (Mir2k/timdedid GGUF supply-chain campaign).",
            })
    return out


def scan_local_gguf(path: pathlib.Path, model_name: str | None = None) -> dict[str, Any]:
    size = path.stat().st_size
    display = model_name or str(path)
    findings = publisher_findings(display)
    with open(path, "rb") as f:
        reader = StreamReader(f.read, size)

        def read_tail(offset: int, n: int) -> bytes:
            f.seek(offset)
            return f.read(n)

        info = analyze_gguf_stream(reader, read_tail, name=display)
    info["path"] = str(path)
    info["findings"] = findings + info["findings"]
    info["verdict"] = compute_verdict(info["findings"])
    info["scanned_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return info


def scan_ollama_models() -> dict[str, Any]:
    root = pathlib.Path(os.environ.get("USERPROFILE", str(pathlib.Path.home()))) / ".ollama" / "models"
    manifest_dir = root / "manifests"
    blob_dir = root / "blobs"
    results: list[dict[str, Any]] = []

    if manifest_dir.exists():
        for mf in sorted(manifest_dir.rglob("*")):
            if not mf.is_file():
                continue
            rel = str(mf.relative_to(manifest_dir)).replace("\\", "/")
            parts = rel.split("/")
            # e.g. registry.ollama.ai/library/qwen3-coder/30b -> qwen3-coder:30b
            if len(parts) >= 4 and parts[0] == "registry.ollama.ai" and parts[1] == "library":
                short_name = f"{parts[2]}:{parts[3]}"
            elif len(parts) >= 3:
                short_name = f"{'/'.join(parts[1:-1])}:{parts[-1]}" if parts[0] == "registry.ollama.ai" else rel
            else:
                short_name = rel

            try:
                manifest = json.loads(mf.read_text(encoding="utf-8"))
            except Exception as exc:
                results.append({
                    "name": short_name,
                    "manifest": rel,
                    "verdict": "WARN",
                    "findings": [{"code": "MANIFEST_PARSE_ERROR", "severity": "WARN", "location": rel, "detail": str(exc)}],
                    "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                })
                continue

            entry: dict[str, Any] = {
                "name": short_name,
                "manifest": rel,
                "verdict": "CLEAN",
                "findings": publisher_findings(rel) + publisher_findings(short_name),
                "size_bytes": 0,
                "trailing_bytes": 0,
                "chat_template_len": 0,
                "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }

            for layer in manifest.get("layers", []):
                mt = str(layer.get("mediaType", ""))
                dig = str(layer.get("digest", "")).replace(":", "-")
                bp = blob_dir / dig
                if not bp.exists():
                    continue
                if "template" in mt or "system" in mt:
                    txt = bp.read_text(encoding="utf-8", errors="replace")
                    layer_tag = "ollama.template" if "template" in mt else "ollama.system"
                    entry["findings"].extend(scan_text_for_threats(layer_tag, txt))
                    if "template" in mt:
                        entry["ollama_template_len"] = len(txt)
                elif "model" in mt:
                    gguf_res = scan_local_gguf(bp, model_name=short_name)
                    entry["blob_path"] = str(bp)
                    entry["size_bytes"] = gguf_res.get("size_bytes", 0)
                    entry["expected_end"] = gguf_res.get("expected_end", 0)
                    entry["trailing_bytes"] = gguf_res.get("trailing_bytes", 0)
                    entry["chat_template_len"] = gguf_res.get("chat_template_len", 0)
                    entry["n_tensors"] = gguf_res.get("n_tensors", 0)
                    entry["architecture"] = gguf_res.get("architecture", "")
                    # Avoid duplicating publisher finding if already added
                    existing_details = {f["detail"] for f in entry["findings"]}
                    for fnd in gguf_res.get("findings", []):
                        if fnd["detail"] not in existing_details:
                            entry["findings"].append(fnd)

            entry["verdict"] = compute_verdict(entry["findings"])
            results.append(entry)

    summary = build_report_summary(results, source="ollama")
    return {
        "version": REPORT_VERSION,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "ollama_dir": str(root),
        "summary": summary,
        "models": results,
    }


def resolve_hf_target(slug: str) -> tuple[str, list[str]]:
    m = RE_HF_SLUG.match(slug.strip())
    if not m:
        raise ValueError(f"Invalid Hugging Face model slug: {slug!r}")
    repo = m.group(1)
    quant = m.group(2) or ""
    api_url = f"https://huggingface.co/api/models/{repo}"
    req = urllib.request.Request(api_url, headers={"User-Agent": "stalwart-gguf-guard/1.0"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    ggufs = [s.get("rfilename", "") for s in data.get("siblings", []) if str(s.get("rfilename", "")).endswith(".gguf")]
    if not ggufs:
        raise ValueError(f"No .gguf files found in {repo}")
    if quant:
        qlow = quant.lower()
        matched = [g for g in ggufs if qlow in g.lower()]
        if not matched:
            raise ValueError(f"No GGUF matching quant '{quant}' in {repo} (available: {', '.join(ggufs[:8])})")
        return repo, [matched[0]]
    q4 = [g for g in ggufs if "q4_k_m" in g.lower()]
    return repo, [q4[0] if q4 else ggufs[0]]


def scan_hf_slug(slug: str) -> dict[str, Any]:
    findings = publisher_findings(slug)
    try:
        repo, files = resolve_hf_target(slug)
    except Exception as exc:
        if findings:
            return {
                "name": slug,
                "verdict": "POISONED",
                "findings": findings,
                "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
        raise exc

    findings = publisher_findings(repo)
    fname = files[0]
    url = f"https://huggingface.co/{repo}/resolve/main/{fname}"
    req = urllib.request.Request(url, headers={
        "Range": f"bytes=0-{HF_RANGE_BYTES - 1}",
        "User-Agent": "stalwart-gguf-guard/1.0",
    })
    with urllib.request.urlopen(req, timeout=20) as resp:
        cr = resp.headers.get("Content-Range", "")
        total_size = int(cr.split("/")[-1]) if "/" in cr else int(resp.headers.get("Content-Length", 0))
        chunk = resp.read()

    pos = 0

    def read_chunk(n: int) -> bytes:
        nonlocal pos
        out = chunk[pos:pos + n]
        pos += len(out)
        return out

    def read_remote_tail(offset: int, n: int) -> bytes:
        if offset + n <= len(chunk):
            return chunk[offset:offset + n]
        treq = urllib.request.Request(url, headers={
            "Range": f"bytes={offset}-{offset + n - 1}",
            "User-Agent": "stalwart-gguf-guard/1.0",
        })
        with urllib.request.urlopen(treq, timeout=15) as tresp:
            return tresp.read()

    reader = StreamReader(read_chunk, total_size)
    info = analyze_gguf_stream(reader, read_remote_tail, name=f"hf.co/{repo}:{fname}")
    info["repo"] = repo
    info["filename"] = fname
    info["findings"] = findings + info["findings"]
    info["verdict"] = compute_verdict(info["findings"])
    info["scanned_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return info


def sanitize_gguf(src: pathlib.Path, dst: pathlib.Path) -> dict[str, Any]:
    pre = scan_local_gguf(src)
    if not pre.get("is_gguf"):
        raise ValueError(f"{src} is not a valid GGUF file")
    expected_end = int(pre["expected_end"])
    size_bytes = int(pre["size_bytes"])
    data_start = int(pre["data_start"])

    if expected_end > size_bytes or expected_end <= data_start:
        raise ValueError(f"Unsafe GGUF tensor boundary (data_start={data_start}, expected_end={expected_end}, size={size_bytes})")

    dst.parent.mkdir(parents=True, exist_ok=True)
    # Hash tensor region from src while copying exact [0..expected_end) bytes
    tensor_sha_in = hashlib.sha256()
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        remaining = expected_end
        copied = 0
        while remaining > 0:
            buf = fin.read(min(4 * 1024 * 1024, remaining))
            if not buf:
                break
            fout.write(buf)
            if copied + len(buf) > data_start:
                start_slice = max(0, data_start - copied)
                tensor_sha_in.update(buf[start_slice:])
            copied += len(buf)
            remaining -= len(buf)

    # Verify output tensor-region SHA-256 matches bit-for-bit
    tensor_sha_out = hashlib.sha256()
    with open(dst, "rb") as fout_check:
        fout_check.seek(data_start)
        while True:
            b = fout_check.read(4 * 1024 * 1024)
            if not b:
                break
            tensor_sha_out.update(b)

    if tensor_sha_in.hexdigest() != tensor_sha_out.hexdigest():
        raise RuntimeError("Tensor SHA-256 verification failed after sanitization!")

    post = scan_local_gguf(dst)
    return {
        "source": str(src),
        "output": str(dst),
        "bytes_removed": size_bytes - expected_end,
        "tensor_sha256": tensor_sha_in.hexdigest(),
        "pre_verdict": pre["verdict"],
        "post_verdict": post["verdict"],
        "post_findings": post["findings"],
    }


def find_ollama_exe() -> str:
    local_app_data = os.environ.get("LOCALAPPDATA") or str(pathlib.Path.home() / "AppData" / "Local")
    candidates = [
        shutil.which("ollama") or "",
        os.path.join(local_app_data, "Programs", "Ollama", "ollama.exe"),
        r"C:\Program Files\Ollama\ollama.exe",
    ]
    for c in candidates:
        if c and os.path.exists(c):
            return c
    raise FileNotFoundError("Could not locate ollama.exe")


def build_report_summary(models: list[dict[str, Any]], source: str = "ollama") -> dict[str, int | str]:
    clean = sum(1 for m in models if m.get("verdict") == "CLEAN")
    warn = sum(1 for m in models if m.get("verdict") == "WARN")
    poisoned = sum(1 for m in models if m.get("verdict") == "POISONED")
    return {
        "source": source,
        "total": len(models),
        "clean": clean,
        "warn": warn,
        "poisoned": poisoned,
        "status": "POISONED" if poisoned > 0 else ("WARN" if warn > 0 else "CLEAN"),
    }


def write_report_targets(report: dict[str, Any], explicit_path: str | None) -> list[str]:
    payload = json.dumps(report, indent=2)
    targets: list[pathlib.Path] = []
    if explicit_path:
        targets.append(pathlib.Path(explicit_path))
    else:
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        targets.append(repo_root / "state" / "gguf_audit.json")
        live_state = pathlib.Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "FalconTechnix" / "Stalwart" / "state"
        if live_state.exists():
            targets.append(live_state / "gguf_audit.json")

    written: list[str] = []
    for t in targets:
        t.parent.mkdir(parents=True, exist_ok=True)
        t.write_text(payload, encoding="utf-8")
        written.append(str(t))
    return written


def print_human_result(res: dict[str, Any]) -> None:
    verdict = res.get("verdict", "UNKNOWN")
    name = res.get("name", "unknown")
    size_mb = res.get("size_bytes", 0) / (1024 * 1024)
    trail = res.get("trailing_bytes", 0)
    print(f"[{verdict}] {name} | size={size_mb:.1f} MB | trailing_bytes={trail} | tpl_len={res.get('chat_template_len', 0)}")
    for fnd in res.get("findings", []):
        print(f"   - {fnd['severity']} {fnd['code']} ({fnd['location']}): {fnd['detail']}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Stalwart GGUF Poison Detector & Sanitizer")
    parser.add_argument("--scan-ollama", action="store_true", help="Scan all locally pulled Ollama manifests and GGUF blobs")
    parser.add_argument("--scan-file", metavar="PATH", help="Scan a specific local .gguf file")
    parser.add_argument("--scan-hf", metavar="REPO[:QUANT]", help="Pre-scan a Hugging Face GGUF repo via HTTP Range before downloading")
    parser.add_argument("--safe-pull", metavar="SLUG", help="Scan Hugging Face GGUF first and only run ollama pull if CLEAN")
    parser.add_argument("--sanitize", metavar="IN_GGUF", help="Strip trailing bytes past final tensor without altering weights")
    parser.add_argument("-o", "--output", metavar="OUT_GGUF", help="Output path for --sanitize")
    parser.add_argument("--write-report", nargs="?", const="", default=None, help="Write state/gguf_audit.json report")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args()

    if not any([args.scan_ollama, args.scan_file, args.scan_hf, args.safe_pull, args.sanitize]):
        args.scan_ollama = True

    if args.sanitize:
        if not args.output:
            print("Error: --sanitize requires -o <output.gguf>", file=sys.stderr)
            return 1
        res = sanitize_gguf(pathlib.Path(args.sanitize), pathlib.Path(args.output))
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"[SANITIZED] {res['source']} -> {res['output']} | removed={res['bytes_removed']} bytes | tensor_sha256={res['tensor_sha256']} | post_verdict={res['post_verdict']}")
        return 0 if res["post_verdict"] != "POISONED" else 2

    if args.safe_pull:
        res = scan_hf_slug(args.safe_pull)
        if res["verdict"] == "POISONED":
            if args.json:
                print(json.dumps({"blocked": True, "scan": res}, indent=2))
            else:
                print_human_result(res)
                print("[BLOCKED] Refusing to pull poisoned GGUF via Ollama.")
            return 2
        ollama_exe = find_ollama_exe()
        pull_slug = args.safe_pull if args.safe_pull.startswith("hf.co/") else f"hf.co/{args.safe_pull}"
        if not args.json:
            print(f"[VERIFIED] Running {ollama_exe} pull {pull_slug} ...")
        rc = subprocess.call([ollama_exe, "pull", pull_slug])
        if rc != 0:
            return rc
        report = scan_ollama_models()
        write_report_targets(report, None)
        if args.json:
            print(json.dumps({"blocked": False, "scan": res, "ollama_summary": report["summary"]}, indent=2))
        return 0 if report["summary"]["poisoned"] == 0 else 2

    if args.scan_file:
        res = scan_local_gguf(pathlib.Path(args.scan_file))
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print_human_result(res)
        return 2 if res["verdict"] == "POISONED" else 0

    if args.scan_hf:
        res = scan_hf_slug(args.scan_hf)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print_human_result(res)
        return 2 if res["verdict"] == "POISONED" else 0

    report = scan_ollama_models()
    if args.write_report is not None:
        paths = write_report_targets(report, args.write_report or None)
        report["written_to"] = paths

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        s = report["summary"]
        print(f"GGUF Audit Summary: total={s['total']} clean={s['clean']} warn={s['warn']} poisoned={s['poisoned']} status={s['status']}")
        for m in report["models"]:
            print_human_result(m)
        if report.get("written_to"):
            print("Written report:", ", ".join(report["written_to"]))

    return 2 if report["summary"]["poisoned"] > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
