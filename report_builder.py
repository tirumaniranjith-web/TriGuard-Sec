"""
Unified Report Parser & Word (.docx) Generator for TriGuard-Sec.

Parses tool outputs inside a scan report directory, enforces strict target-domain
scoping, groups directory findings by HTTP response status code (filtering soft-404
noise), separates API endpoints, JS secrets, WordPress/plugins, Software versions,
and embeds PNG screenshots into separate per-tool .docx reports.
"""

from __future__ import annotations

import html
import json
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import parse_xml
from docx.oxml.ns import nsdecls
from docx.shared import Inches, Pt, RGBColor

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4}
HTML_TAG_RE = re.compile(r"<[^>]+>")


def clean_text(val: Any) -> str:
    if val is None:
        return ""
    text = str(val)
    text = HTML_TAG_RE.sub(" ", text)
    return re.sub(r"\s+", " ", text).strip()


def host_matches_target(url_or_host: str, target_host: str) -> bool:
    if not target_host:
        return True
    target_host = target_host.lower().strip()
    candidate = url_or_host.strip()
    if "://" in candidate:
        host = (urlparse(candidate).hostname or "").lower()
    else:
        host = candidate.split("/")[0].split(":")[0].lower()
    if not host:
        return False
    t_base = target_host.removeprefix("www.")
    h_base = host.removeprefix("www.")
    return host == target_host or host.endswith("." + target_host) or h_base == t_base


def parse_nmap(report_dir: Path) -> dict[str, Any]:
    xml_path = report_dir / "nmap-scan.xml"
    txt_path = report_dir / "nmap-scan.txt"
    ports: list[dict[str, str]] = []
    ciphers: list[dict[str, Any]] = []
    certs: list[dict[str, str]] = []
    http_methods: list[dict[str, str]] = []
    server_headers: list[dict[str, str]] = []
    tls_warnings: list[dict[str, str]] = []
    raw_text = txt_path.read_text(encoding="utf-8", errors="replace") if txt_path.exists() else ""

    if not xml_path.exists():
        return {
            "ports": ports, "ciphers": ciphers, "certs": certs,
            "http_methods": http_methods, "server_headers": server_headers,
            "tls_warnings": tls_warnings, "raw_text": raw_text,
        }

    try:
        root = ET.parse(xml_path).getroot()
    except Exception:
        return {
            "ports": ports, "ciphers": ciphers, "certs": certs,
            "http_methods": http_methods, "server_headers": server_headers,
            "tls_warnings": tls_warnings, "raw_text": raw_text,
        }

    for port_el in root.findall(".//host/ports/port"):
        state_el = port_el.find("state")
        if state_el is None or state_el.get("state") != "open":
            continue

        port_id = port_el.get("portid", "")
        proto = port_el.get("protocol", "tcp")
        svc_el = port_el.find("service")
        svc_name = svc_el.get("name", "") if svc_el is not None else ""
        tunnel = svc_el.get("tunnel", "") if svc_el is not None else ""
        product = svc_el.get("product", "") if svc_el is not None else ""
        version = svc_el.get("version", "") if svc_el is not None else ""
        extrainfo = svc_el.get("extrainfo", "") if svc_el is not None else ""
        ver_str = " ".join(x for x in [product, version, extrainfo] if x).strip()

        ports.append({
            "port": f"{port_id}/{proto}",
            "service": f"ssl/{svc_name}" if tunnel == "ssl" else svc_name,
            "version": ver_str or "-",
        })

        for script_el in port_el.findall("script"):
            sid = script_el.get("id", "")
            if sid == "http-methods":
                http_methods.append({"port": port_id, "output": clean_text(script_el.get("output", ""))})
            elif sid in ("http-server-header", "http-title"):
                server_headers.append({"port": port_id, "script": sid, "value": clean_text(script_el.get("output", ""))})
            elif sid == "ssl-enum-ciphers":
                for proto_table in script_el.findall("table"):
                    tls_proto = proto_table.get("key", "")
                    if not (tls_proto.startswith("TLS") or tls_proto.startswith("SSL")):
                        continue
                    deprecated_proto = tls_proto in ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1")
                    for sub_table in proto_table.findall("table"):
                        skey = sub_table.get("key")
                        if skey == "warnings":
                            for w_el in sub_table.findall("elem"):
                                if w_el.text:
                                    tls_warnings.append({"port": port_id, "protocol": tls_proto, "warning": w_el.text.strip()})
                        elif skey == "ciphers":
                            for c_table in sub_table.findall("table"):
                                elems = {e.get("key"): (e.text or "") for e in c_table.findall("elem")}
                                cname = elems.get("name", "")
                                grade = elems.get("strength", "")
                                is_weak = deprecated_proto or grade in ("B", "C", "D", "E", "F") or any(
                                    w in cname.upper() for w in ("RC4", "DES", "3DES", "EXPORT", "NULL", "MD5", "ANON")
                                )
                                ciphers.append({
                                    "port": port_id,
                                    "protocol": tls_proto,
                                    "cipher": cname,
                                    "kex": elems.get("kex_info", ""),
                                    "strength": grade,
                                    "is_weak": is_weak,
                                    "classification": "WEAK / DEPRECATED" if is_weak else "GOOD / STRONG",
                                    "reason": "Deprecated TLS/SSL version" if deprecated_proto else (f"Weak cipher grade {grade}" if is_weak else f"Strong (Grade {grade})"),
                                })
            elif sid == "ssl-cert":
                subject_elems, issuer_elems, validity_elems = {}, {}, {}
                pubkey_elems = {}
                san_val = ""
                for tbl in script_el.findall("table"):
                    k = tbl.get("key", "")
                    vals = {e.get("key"): (e.text or "") for e in tbl.findall("elem")}
                    if k == "subject":
                        subject_elems = vals
                    elif k == "issuer":
                        issuer_elems = vals
                    elif k == "validity":
                        validity_elems = vals
                    elif k == "pubkey":
                        pubkey_elems = vals
                    elif k == "extensions":
                        for ext in tbl.findall("table"):
                            ev = {e.get("key"): (e.text or "") for e in ext.findall("elem")}
                            if "Subject Alternative Name" in ev.get("name", ""):
                                san_val = ev.get("value", "")
                certs.append({
                    "port": port_id,
                    "subject_cn": subject_elems.get("commonName", "-"),
                    "san": san_val or "-",
                    "issuer": issuer_elems.get("commonName", issuer_elems.get("organizationName", "-")),
                    "pubkey": f"{pubkey_elems.get('type', '-')} {pubkey_elems.get('bits', '')}".strip(),
                    "not_before": validity_elems.get("notBefore", "-"),
                    "not_after": validity_elems.get("notAfter", "-"),
                })

    return {
        "ports": ports, "ciphers": ciphers, "certs": certs,
        "http_methods": http_methods, "server_headers": server_headers,
        "tls_warnings": tls_warnings, "raw_text": raw_text,
    }


def parse_ffuf(report_dir: Path, target_host: str) -> dict[str, Any]:
    ffuf_path = report_dir / "ffuf-dirs.json"
    items: list[dict[str, Any]] = []
    if not ffuf_path.exists():
        return {"items": items, "grouped": {}, "admin_hits": [], "noise_filtered": 0, "status_counts": {}}

    try:
        data = json.loads(ffuf_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return {"items": items, "grouped": {}, "admin_hits": [], "noise_filtered": 0, "status_counts": {}}

    raw_results = data.get("results") or []
    scoped_results: list[dict[str, Any]] = []
    for r in raw_results:
        url = r.get("url", "")
        if not host_matches_target(url, target_host):
            continue
        fuzz_word = str(r.get("input", {}).get("FUZZ", "")).lstrip("/")
        scoped_results.append({
            "url": url,
            "path": "/" + fuzz_word,
            "status": int(r.get("status", 0)),
            "length": int(r.get("length", 0)),
            "words": int(r.get("words", 0)),
            "lines": int(r.get("lines", 0)),
            "redirect": r.get("redirectlocation", "") or "",
        })

    # Collapse wildcard/WAF/soft-404 clusters:
    # - any (status, length) appearing >60 times is false-positive noise
    # - any (status, length, words) appearing >20 times is soft-404 noise
    # - if >60 HTTP 403 responses exist overall (e.g. WAF block page with minor timestamp variation), filter 403 noise
    sl_counts = Counter((x["status"], x["length"]) for x in scoped_results)
    sig_counts = Counter((x["status"], x["length"], x["words"]) for x in scoped_results)
    noisy_sl = {sl for sl, cnt in sl_counts.items() if cnt > 60}
    noisy_sigs = {sig for sig, cnt in sig_counts.items() if cnt > 20}
    total_403 = sum(1 for x in scoped_results if x["status"] == 403)

    noise_filtered = 0
    seen_urls: set[str] = set()
    for item in scoped_results:
        sl = (item["status"], item["length"])
        sig = (item["status"], item["length"], item["words"])
        if sl in noisy_sl or sig in noisy_sigs or (item["status"] == 403 and total_403 > 60):
            noise_filtered += 1
            continue
        if item["url"] in seen_urls:
            continue
        seen_urls.add(item["url"])
        items.append(item)

    items.sort(key=lambda x: (x["status"], x["path"]))
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    admin_hits: list[dict[str, Any]] = []
    for item in items:
        grouped[str(item["status"])].append(item)
        low_p = item["path"].lower()
        if any(k in low_p for k in ("admin", "auth", "login", "oauth", "api", "graphql", "swagger", "actuator", "console", "dashboard", "wp-", ".env", ".git", "config", "db", "backup")):
            admin_hits.append(item)

    status_counts = {k: len(v) for k, v in sorted(grouped.items(), key=lambda kv: int(kv[0]))}
    return {
        "items": items,
        "grouped": dict(grouped),
        "admin_hits": admin_hits,
        "noise_filtered": noise_filtered,
        "status_counts": status_counts,
    }


def parse_nuclei(report_dir: Path, target_host: str) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    files = [
        ("nuclei-ssl.jsonl", "SSL/TLS"),
        ("nuclei-web.jsonl", "Web/CVE"),
        ("nuclei-wp.jsonl", "WordPress"),
        ("nuclei-api.jsonl", "OpenAPI"),
    ]
    for fname, source_category in files:
        fpath = report_dir / fname
        if not fpath.exists() or fpath.stat().st_size == 0:
            continue
        for line in fpath.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue

            matched = str(obj.get("matched-at") or obj.get("host") or "")
            if target_host and matched and not host_matches_target(matched, target_host):
                continue

            tpl_id = str(obj.get("template-id", ""))
            key = (tpl_id, matched)
            if key in seen:
                continue
            seen.add(key)

            info = obj.get("info") or {}
            extracted = obj.get("extracted-results") or []
            extracted_str = ", ".join(str(x) for x in extracted[:5]) if isinstance(extracted, list) else str(extracted)
            tags = info.get("tags") or []
            if isinstance(tags, str):
                tags = [t.strip() for t in tags.split(",")]

            findings.append({
                "category": source_category,
                "severity": str(info.get("severity", "info")).upper(),
                "template_id": tpl_id,
                "name": clean_text(info.get("name", tpl_id)),
                "matched_at": matched,
                "matcher": str(obj.get("matcher-name", "")),
                "extracted": clean_text(extracted_str),
                "tags": ", ".join(str(t) for t in tags[:8]),
                "description": clean_text(info.get("description", "")),
                "remediation": clean_text(info.get("remediation", "")),
            })

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"].lower(), 9), f["category"], f["name"]))
    return findings


def parse_zap(report_dir: Path, target_host: str) -> list[dict[str, Any]]:
    zap_path = report_dir / "zap-report.json"
    alerts: list[dict[str, Any]] = []
    if not zap_path.exists():
        return alerts

    try:
        data = json.loads(zap_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return alerts

    risk_map = {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}
    conf_map = {"3": "High", "2": "Medium", "1": "Low", "0": "False Positive"}

    for site in data.get("site") or []:
        site_name = site.get("@name", "")
        if target_host and site_name and not host_matches_target(site_name, target_host):
            continue
        for a in site.get("alerts") or []:
            risk_code = str(a.get("riskcode", "0"))
            conf_code = str(a.get("confidence", "1"))
            instances = a.get("instances") or []
            urls = []
            for inst in instances:
                u = inst.get("uri", "")
                if u and u not in urls:
                    urls.append(u)
                if len(urls) >= 5:
                    break
            conf_label = conf_map.get(conf_code, str(a.get("confidence", "")))
            risk_label = risk_map.get(risk_code, "Informational")
            alerts.append({
                "risk": risk_label,
                "risk_code": int(risk_code) if risk_code.isdigit() else 0,
                "confidence": conf_label,
                "true_positive_tier": "High-Confidence" if (risk_label in ("High", "Medium") and conf_label in ("High", "Medium")) else "Review/Low",
                "name": clean_text(a.get("alert") or a.get("name", "")),
                "count": int(a.get("count") or len(instances) or 0),
                "urls": urls,
                "description": clean_text(a.get("desc", "")),
                "solution": clean_text(a.get("solution", "")),
            })

    alerts.sort(key=lambda x: (-x["risk_code"], x["true_positive_tier"], x["name"]))
    return alerts


def parse_nikto(report_dir: Path) -> list[dict[str, str]]:
    nikto_json = report_dir / "nikto-report.json"
    findings: list[dict[str, str]] = []
    if nikto_json.exists():
        try:
            data = json.loads(nikto_json.read_text(encoding="utf-8", errors="replace"))
            items = data if isinstance(data, list) else [data]
            for entry in items:
                for v in entry.get("vulnerabilities") or []:
                    findings.append({
                        "id": str(v.get("id", "")),
                        "method": str(v.get("method", "")),
                        "url": str(v.get("url", "")),
                        "message": clean_text(v.get("msg", "")),
                    })
            return findings
        except Exception:
            pass
    nikto_txt = report_dir / "nikto-report.txt"
    if nikto_txt.exists():
        for line in nikto_txt.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("+ "):
                findings.append({"id": "-", "method": "-", "url": "-", "message": line[2:].strip()})
    return findings


def parse_wapiti(report_dir: Path) -> list[dict[str, str]]:
    wap_path = report_dir / "wapiti-report.json"
    findings: list[dict[str, str]] = []
    if not wap_path.exists():
        return findings
    try:
        data = json.loads(wap_path.read_text(encoding="utf-8", errors="replace"))
        vulns = data.get("vulnerabilities") or {}
        anom = data.get("anomalies") or {}
        sev_map = {1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}
        for bucket in (vulns, anom):
            for category, items in bucket.items():
                if not isinstance(items, list):
                    continue
                for v in items:
                    lvl = v.get("level", 1)
                    findings.append({
                        "category": category,
                        "severity": sev_map.get(lvl, "INFO") if isinstance(lvl, int) else str(lvl).upper(),
                        "method": str(v.get("method", "GET")),
                        "path": str(v.get("path", "")),
                        "parameter": str(v.get("parameter", "")),
                        "info": clean_text(v.get("info", "")),
                    })
    except Exception:
        pass
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"].lower(), 9), f["category"]))
    return findings


def parse_burp(report_dir: Path) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    burp_path = report_dir / "burp-report.xml"
    if burp_path.exists():
        try:
            root = ET.parse(burp_path).getroot()
            for iss in root.findall(".//issue"):
                findings.append({
                    "severity": clean_text(iss.findtext("severity", "Information")).upper(),
                    "confidence": clean_text(iss.findtext("confidence", "")),
                    "name": clean_text(iss.findtext("name", "")),
                    "host": clean_text(iss.findtext("host", "")),
                    "path": clean_text(iss.findtext("path", "")),
                    "remediation": clean_text(iss.findtext("remediationBackground", "") or iss.findtext("issueDetail", "")),
                })
        except Exception:
            pass

    burp_api = report_dir / "burp-api-report.json"
    if burp_api.exists():
        try:
            bdata = json.loads(burp_api.read_text(encoding="utf-8", errors="replace"))
            for iss in bdata.get("issue_events") or []:
                issue = iss.get("issue") or {}
                findings.append({
                    "severity": str(issue.get("severity", "info")).upper(),
                    "confidence": str(issue.get("confidence", "")),
                    "name": clean_text(issue.get("name", "")),
                    "host": str(issue.get("origin", "")),
                    "path": str(issue.get("path", "")),
                    "remediation": clean_text(issue.get("description", "")),
                })
        except Exception:
            pass

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"].lower(), 9), f["name"]))
    return findings


def parse_offat(report_dir: Path) -> list[dict[str, Any]]:
    offat_json = report_dir / "offat-report.json"
    if not offat_json.exists():
        return []
    try:
        data = json.loads(offat_json.read_text(encoding="utf-8", errors="replace"))
        if isinstance(data, dict):
            return data.get("results") or data.get("data") or []
        if isinstance(data, list):
            return data
    except Exception:
        pass
    return []


def parse_web_audit(report_dir: Path) -> dict[str, Any]:
    p = report_dir / "web-audit.json"
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            pass
    return {
        "server_audit": {"headers": {}, "allowed_methods": [], "findings": [], "software_hints": []},
        "wordpress": {"detected": False, "core_version": "", "plugins": [], "themes": [], "users_exposed": [], "issues": []},
        "javascript": {"js_files_scanned": [], "secrets": [], "api_endpoints": []},
        "api_endpoints": [],
        "screenshots": [],
    }


def collect_scan_data(report_dir: Path, target_host: str = "") -> dict[str, Any]:
    meta_path = report_dir / "scan-meta.json"
    meta: dict[str, Any] = {}
    if meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            meta = {}

    if not target_host:
        target_host = meta.get("target_host", "")
        if not target_host and "_" in report_dir.name:
            target_host = report_dir.name.split("_", 1)[1]

    if meta.get("scan_type") == "api" or (report_dir / "api-report.json").exists():
        api_path = report_dir / "api-report.json"
        api_data = {}
        if api_path.exists():
            try:
                api_data = json.loads(api_path.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                api_data = {}
        payload = {
            "meta": meta,
            "scan_type": "api",
            "target_host": target_host or meta.get("target_host", "api"),
            "report_dir": str(report_dir),
            "api_scan": api_data,
        }
        payload["unified_findings"] = _build_unified(payload)
        return payload

    if meta.get("scan_type") == "thickclient" or (report_dir / "thickclient-report.json").exists():
        tc_path = report_dir / "thickclient-report.json"
        tc_data = {}
        if tc_path.exists():
            try:
                tc_data = json.loads(tc_path.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                tc_data = {}
        payload = {
            "meta": meta,
            "scan_type": "thickclient",
            "target_host": target_host or meta.get("target_host", "thickclient"),
            "report_dir": str(report_dir),
            "thickclient": tc_data,
        }
        payload["unified_findings"] = _build_unified(payload)
        return payload

    if meta.get("scan_type") == "mobile" or (report_dir / "mobile-report.json").exists():
        mob_path = report_dir / "mobile-report.json"
        mob_data = {}
        if mob_path.exists():
            try:
                mob_data = json.loads(mob_path.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                mob_data = {}
        payload = {
            "meta": meta,
            "scan_type": "mobile",
            "target_host": target_host or meta.get("target_host", "mobile"),
            "report_dir": str(report_dir),
            "mobile": mob_data,
        }
        payload["unified_findings"] = _build_unified(payload)
        return payload

    nmap_data = parse_nmap(report_dir)
    ffuf_data = parse_ffuf(report_dir, target_host)
    nuclei_data = parse_nuclei(report_dir, target_host)
    zap_data = parse_zap(report_dir, target_host)
    nikto_data = parse_nikto(report_dir)
    wapiti_data = parse_wapiti(report_dir)
    burp_data = parse_burp(report_dir)
    offat_data = parse_offat(report_dir)
    web_audit = parse_web_audit(report_dir)

    def _safe_json(fname: str, default: Any) -> Any:
        p = report_dir / fname
        if not p.exists():
            return default
        try:
            return json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            return default

    raw_dalfox = _safe_json("dalfox-report.json", [])
    dalfox_data = raw_dalfox if isinstance(raw_dalfox, list) else (raw_dalfox.get("results") or [] if isinstance(raw_dalfox, dict) else [])
    arjun_raw = _safe_json("arjun-report.json", {})
    arjun_data: list[dict[str, Any]] = []
    if isinstance(arjun_raw, dict):
        for ep, info in arjun_raw.items():
            params = info.get("params") if isinstance(info, dict) else (info if isinstance(info, list) else [])
            if params:
                arjun_data.append({"url": ep, "params": params})
    gitleaks_raw = _safe_json("gitleaks-report.json", [])
    gitleaks_data = gitleaks_raw if isinstance(gitleaks_raw, list) else []
    semgrep_raw = _safe_json("semgrep-report.json", {})
    semgrep_data = (semgrep_raw.get("results") or []) if isinstance(semgrep_raw, dict) else []
    trivy_raw = _safe_json("trivy-report.json", {})
    trivy_vulns: list[dict[str, Any]] = []
    if isinstance(trivy_raw, dict):
        for res in trivy_raw.get("Results") or []:
            tgt = res.get("Target", "")
            for v in res.get("Vulnerabilities") or []:
                trivy_vulns.append({
                    "target": tgt,
                    "pkg": v.get("PkgName", ""),
                    "installed": v.get("InstalledVersion", ""),
                    "fixed": v.get("FixedVersion", ""),
                    "cve": v.get("VulnerabilityID", ""),
                    "severity": v.get("Severity", "UNKNOWN"),
                    "title": v.get("Title", ""),
                })
    idor_raw = _safe_json("idor-report.json", [])
    idor_data = idor_raw if isinstance(idor_raw, list) else []

    # Consolidate Software & Versions Inventory
    software_inventory: list[dict[str, str]] = []
    seen_sw: set[tuple[str, str]] = set()
    for p in nmap_data["ports"]:
        if p["version"] and p["version"] != "-":
            k = (f"Nmap ({p['port']})", f"{p['service']} — {p['version']}")
            if k not in seen_sw:
                seen_sw.add(k)
                software_inventory.append({"source": k[0], "software": k[1]})
    for hint in web_audit.get("server_audit", {}).get("software_hints", []):
        k = (hint["source"], hint["software"])
        if k not in seen_sw:
            seen_sw.add(k)
            software_inventory.append({"source": k[0], "software": k[1]})
    wp = web_audit.get("wordpress", {})
    if wp.get("detected"):
        software_inventory.append({"source": "WordPress Core", "software": wp.get("core_version", "Detected")})
        for pl in wp.get("plugins", []):
            software_inventory.append({"source": "WordPress Plugin", "software": f"{pl['name']} (v{pl['version']})"})
    for nf in nuclei_data:
        if "tech" in nf.get("tags", "").lower() or nf["severity"] == "INFO":
            detail = nf["name"] + (f" [{nf['extracted']}]" if nf["extracted"] else "")
            k = ("Nuclei Tech", detail)
            if k not in seen_sw:
                seen_sw.add(k)
                software_inventory.append({"source": "Nuclei Tech", "software": detail})

    payload = {
        "meta": meta,
        "scan_type": "web",
        "target_host": target_host,
        "report_dir": str(report_dir),
        "nmap": nmap_data,
        "ffuf": ffuf_data,
        "nuclei": nuclei_data,
        "zap": zap_data,
        "nikto": nikto_data,
        "wapiti": wapiti_data,
        "burp": burp_data,
        "offat": offat_data,
        "web_audit": web_audit,
        "dalfox": dalfox_data[:200],
        "arjun": arjun_data[:100],
        "gitleaks": gitleaks_data[:200],
        "semgrep": semgrep_data[:200],
        "trivy": trivy_vulns[:200],
        "idor": idor_data[:100],
        "software_inventory": software_inventory,
    }
    payload["unified_findings"] = _build_unified(payload)
    return payload


def _build_unified(payload: dict[str, Any]) -> list[dict[str, Any]]:
    try:
        base_dir = Path(__file__).resolve().parent
        if str(base_dir) not in sys.path:
            sys.path.insert(0, str(base_dir))
        from modules import vuln_kb
        return vuln_kb.build_unified_findings(payload)
    except Exception:
        return []


# ---------------- Word (.docx) Styling Helpers ----------------

def _set_cell_bg(cell, hex_color: str) -> None:
    shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{hex_color}"/>')
    cell._tc.get_or_add_tcPr().append(shading)


def _set_table_borders(table) -> None:
    tblPr = table._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        '<w:top w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        '<w:bottom w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>'
        '<w:left w:val="none"/><w:right w:val="none"/><w:insideV w:val="none"/>'
        "</w:tblBorders>"
    )
    tblPr.append(borders)


def _new_doc(title: str, subtitle: str) -> Document:
    doc = Document()
    for section in doc.sections:
        section.top_margin = Inches(0.65)
        section.bottom_margin = Inches(0.65)
        section.left_margin = Inches(0.65)
        section.right_margin = Inches(0.65)

    normal = doc.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(10)
    normal.font.color.rgb = RGBColor(0x1E, 0x29, 0x3B)

    h = doc.add_heading(title, level=0)
    h.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p = doc.add_paragraph(subtitle)
    p.runs[0].font.size = Pt(10)
    p.runs[0].font.color.rgb = RGBColor(0x47, 0x55, 0x69)
    return doc


def _add_styled_table(doc: Document, headers: list[str], rows: list[list[str]], col_widths: list[float] | None = None) -> None:
    if not rows:
        doc.add_paragraph("No findings recorded in this section.")
        return

    table = doc.add_table(rows=1, cols=len(headers))
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(table)

    hdr_cells = table.rows[0].cells
    for i, h_text in enumerate(headers):
        hdr_cells[i].text = ""
        run = hdr_cells[i].paragraphs[0].add_run(h_text)
        run.bold = True
        run.font.size = Pt(9.5)
        run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
        _set_cell_bg(hdr_cells[i], "1E293B")

    for r_idx, row_vals in enumerate(rows):
        cells = table.add_row().cells
        bg = "F8FAFC" if r_idx % 2 == 1 else "FFFFFF"
        for i, val in enumerate(row_vals):
            cells[i].text = ""
            run = cells[i].paragraphs[0].add_run(str(val))
            run.font.size = Pt(9)
            _set_cell_bg(cells[i], bg)

    if col_widths:
        for row in table.rows:
            for i, w in enumerate(col_widths):
                row.cells[i].width = Inches(w)

    doc.add_paragraph("")


def _embed_screenshots(doc: Document, report_dir: Path, items: list[dict[str, str]]) -> None:
    if not items:
        return
    doc.add_heading("Visual Evidence Screenshots", level=1)
    for sc in items:
        img_path = report_dir / sc["file"]
        if img_path.exists():
            p = doc.add_paragraph(sc["title"])
            p.runs[0].bold = True
            doc.add_picture(str(img_path), width=Inches(6.8))
            doc.add_paragraph("")


def generate_certin_docx(report_dir: Path, data: dict[str, Any] | None = None) -> str:
    """Generate a complete CERT-In VAPT Security Audit Report (.docx) across Web, API, Mobile, or Thick-Client scans."""
    if data is None:
        summary_file = report_dir / "parsed-summary.json"
        if summary_file.exists():
            try:
                data = json.loads(summary_file.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                data = collect_scan_data(report_dir)
        else:
            data = collect_scan_data(report_dir)

    if "unified_findings" not in data:
        data["unified_findings"] = _build_unified(data)

    meta = data.get("meta") or {}
    scan_type = str(
        data.get("scan_type")
        or meta.get("scan_type")
        or ("api" if data.get("api_scan") else ("mobile" if data.get("mobile") else ("thickclient" if data.get("thickclient") else "web")))
    ).lower()
    target_host = data.get("target_host") or meta.get("target_host") or report_dir.name
    scan_time = meta.get("timestamp") or report_dir.name.split("_")[0]
    unified = list(data.get("unified_findings") or [])

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    unified.sort(key=lambda u: (sev_order.get(str(u.get("severity", "INFO")).upper(), 5), str(u.get("title", ""))))

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for u in unified:
        sv = str(u.get("severity", "INFO")).upper()
        counts[sv] = counts.get(sv, 0) + 1

    if counts["CRITICAL"] > 0:
        overall_posture = "CRITICAL RISK — Immediate Remediation Required"
    elif counts["HIGH"] > 0:
        overall_posture = "HIGH RISK — Priority Remediation Required"
    elif counts["MEDIUM"] > 0:
        overall_posture = "MODERATE RISK — Planned Remediation Recommended"
    elif counts["LOW"] > 0:
        overall_posture = "LOW RISK — Hardening Recommended"
    else:
        overall_posture = "GOOD / INFORMATIONAL — No High/Medium Vulnerabilities Flagged"

    mode_labels = {
        "web": "Web Application Security Assessment (VAPT)",
        "api": "API / Postman Security Assessment (OWASP API Top 10)",
        "mobile": "Mobile Application Security Assessment (.apk / .aab / .ipa)",
        "thickclient": "Thick-Client Desktop Application Security Assessment",
    }
    doc = _new_doc(
        f"CERT-In Security Audit & VAPT Report — {target_host}",
        f"{mode_labels.get(scan_type, 'Security Assessment')}  |  Scan ID: {report_dir.name}  |  Posture: {overall_posture}",
    )

    # Document Control Block
    doc.add_heading("Document Control & Audit Scope Metadata", level=1)
    target_scope = (
        (data.get("api_scan") or {}).get("base_url")
        if scan_type == "api"
        else meta.get("base_url") or target_host
    )
    auth_mode = (
        (data.get("api_scan") or {}).get("auth_mode")
        if scan_type == "api"
        else meta.get("auth_status") or "Blackbox / Static Analysis"
    )
    _add_styled_table(
        doc,
        ["Document Field", "Audit Details"],
        [
            ["Document Reference ID", f"TRIGUARD-CERTIN-{report_dir.name}"],
            ["Report Standard", "CERT-In Security Auditing Guidelines / VAPT Observation Format"],
            ["Assessment Category", mode_labels.get(scan_type, scan_type.upper())],
            ["Target Scope / Asset", str(target_scope or target_host)],
            ["Authentication Context", str(auth_mode)],
            ["Audit Date / Scan ID", f"{scan_time} ({report_dir.name})"],
            ["Auditing Toolchain", "TriGuard-Sec Automated Security Suite"],
            ["Total Findings Reported", f"{len(unified)} (Critical: {counts['CRITICAL']}, High: {counts['HIGH']}, Medium: {counts['MEDIUM']}, Low: {counts['LOW']}, Info: {counts['INFO']})"],
            ["Overall Risk Posture", overall_posture],
            ["Confidentiality Classification", "CONFIDENTIAL — For Authorized Asset Owners Only"],
        ],
        [2.3, 4.7],
    )

    # 1. Executive Summary
    doc.add_heading("1. Executive Summary & Risk Distribution", level=1)
    doc.add_paragraph(
        f"An automated Security Assessment / Vulnerability Assessment and Penetration Testing (VAPT) engagement was "
        f"performed on '{target_host}' ({mode_labels.get(scan_type, scan_type)}). Findings have been correlated, "
        f"mapped to CWE/CVE identifiers, and structured according to CERT-In VAPT reporting guidelines with clear "
        f"risk severity, business impact, and actionable remediation."
    )
    _add_styled_table(
        doc,
        ["Severity Level", "Findings Count", "Recommended Remediation SLA (CERT-In Alignment)", "Action Priority"],
        [
            ["CRITICAL", str(counts["CRITICAL"]), "Immediate (Within 24 – 48 Hours)", "P0 — Emergency Patch / Mitigation"],
            ["HIGH", str(counts["HIGH"]), "Short Term (Within 7 Calendar Days)", "P1 — Urgent Remediation"],
            ["MEDIUM", str(counts["MEDIUM"]), "Medium Term (Within 30 Calendar Days)", "P2 — Scheduled Fix"],
            ["LOW", str(counts["LOW"]), "Standard Cycle (Within 90 Calendar Days)", "P3 — Hardening"],
            ["INFO", str(counts["INFO"]), "Defense-in-Depth / Advisory", "Best Practice Alignment"],
            ["TOTAL", str(len(unified)), "-", "-"],
        ],
        [1.1, 1.0, 2.7, 2.2],
    )

    # 2. Scope & Target Asset Details
    doc.add_heading("2. Scope, Tested Assets & Technology Inventory", level=1)
    if scan_type == "api":
        ap = data.get("api_scan") or {}
        reqs = ap.get("requests") or []
        _add_styled_table(
            doc,
            ["API Assessment Parameter", "Observed Value"],
            [
                ["Base API URL", str(ap.get("base_url", "-"))],
                ["Collection / Spec", str(ap.get("collection_name", "-"))],
                ["Auth Mode Tested", str(ap.get("auth_mode", "none"))],
                ["Total Endpoints Exercised", str(len(reqs))],
                ["API Security Score", f"{ap.get('security_score', '-')} / 100"],
                ["Exposed Specs Found", str(len(ap.get("discovered_specs", [])))],
            ],
            [2.4, 4.6],
        )
    elif scan_type == "mobile":
        mob = data.get("mobile") or {}
        info = mob.get("app_info") or {}
        _add_styled_table(
            doc,
            ["Mobile Application Property", "Observed Value"],
            [
                ["Application Name", str(info.get("app_name", "-"))],
                ["Package / Bundle ID", str(info.get("package") or info.get("package_name") or target_host)],
                ["Platform / Version", f"{info.get('platform','-')} {info.get('version_name','-')} ({info.get('version_code','-')})"],
                ["Min / Target SDK", f"{info.get('min_sdk','-')} / {info.get('target_sdk','-')}"],
                ["SHA-256 Digest", str(info.get("sha256", "-"))],
                ["Mobile Security Score", f"{mob.get('security_score', info.get('security_score', '-'))} / 100"],
                ["Permissions / Extracted URLs", f"{len(mob.get('permissions', []))} permissions, {len(mob.get('urls_endpoints', []))} endpoints"],
            ],
            [2.4, 4.6],
        )
    elif scan_type == "thickclient":
        tc = data.get("thickclient") or {}
        binfo = tc.get("binary_info") or {}
        sig = tc.get("signature") or {}
        _add_styled_table(
            doc,
            ["Thick-Client Binary Property", "Observed Value"],
            [
                ["File Name", str(binfo.get("file_name", target_host))],
                ["Binary Type & Architecture", f"{binfo.get('binary_type','-')} / {binfo.get('architecture','-')}"],
                ["SHA-256 Digest", str(binfo.get("sha256", "-"))],
                ["Authenticode Signature", f"{sig.get('status','-')} (Signer: {sig.get('signer','-')})"],
                ["Hardening Score", f"{tc.get('security_score', '-')} / 100"],
                ["Imported DLLs / Sections", f"{len(tc.get('imported_dlls', []))} DLLs, {len(tc.get('sections', []))} PE sections"],
            ],
            [2.4, 4.6],
        )
    else:
        nmap = data.get("nmap") or {}
        ports = nmap.get("ports") or []
        ciphers = nmap.get("ciphers") or []
        weak_cnt = sum(1 for c in ciphers if c.get("is_weak"))
        ffuf = data.get("ffuf") or {}
        _add_styled_table(
            doc,
            ["Web Attack Surface Metric", "Observed Result"],
            [
                ["Target Host / Base URL", f"{target_host} ({meta.get('base_url', '-')})"],
                ["Open TCP Ports (Nmap)", ", ".join(f"{p.get('port')}/{p.get('service')}" for p in ports[:20]) or "None recorded"],
                ["SSL/TLS Cipher Posture", f"{len(ciphers)} total cipher(s) ({weak_cnt} weak/deprecated)"],
                ["Clean Discovered Paths", f"{len(ffuf.get('items') or [])} valid paths ({ffuf.get('noise_filtered', 0)} false positives suppressed)"],
                ["Software Inventory Items", f"{len(data.get('software_inventory') or [])} detected software/framework components"],
            ],
            [2.4, 4.6],
        )

    # 3. CERT-In Vulnerability Summary Matrix
    doc.add_heading("3. Vulnerability Summary Matrix (CERT-In Audit Format)", level=1)
    matrix_rows: list[list[str]] = []
    for idx, u in enumerate(unified, start=1):
        vid = f"VULN-{idx:03d}"
        cwe_cve = u.get("cwe_id", "CWE")
        if u.get("cve_ids"):
            cwe_cve = f"{cwe_cve}\n{', '.join(u['cve_ids'][:3])}"
        matrix_rows.append([
            str(idx),
            vid,
            str(u.get("title", "-"))[:90],
            str(u.get("severity", "INFO")),
            cwe_cve,
            str(u.get("location", "-"))[:90],
            "Open",
        ])
    _add_styled_table(
        doc,
        ["Sl.", "Vuln ID", "Vulnerability Observation", "Severity", "CWE / CVE", "Affected Asset", "Status"],
        matrix_rows,
        [0.45, 0.8, 1.9, 0.75, 1.0, 1.45, 0.65],
    )

    # 4. Detailed Technical Findings (CERT-In Standard Observation Cards)
    doc.add_heading("4. Detailed Technical Findings & Remediation Plan", level=1)
    if not unified:
        doc.add_paragraph("No vulnerabilities were flagged in this scan execution.")
    sla_map = {
        "CRITICAL": "Immediate (24–48 Hours)",
        "HIGH": "7 Calendar Days",
        "MEDIUM": "30 Calendar Days",
        "LOW": "90 Calendar Days",
        "INFO": "Advisory / Next Release",
    }
    for idx, u in enumerate(unified, start=1):
        vid = f"VULN-{idx:03d}"
        sev = str(u.get("severity", "INFO")).upper()
        doc.add_heading(f"{vid}: {u.get('title', 'Security Observation')} [{sev}]", level=2)
        cwe_text = f"{u.get('cwe_id', 'CWE')} — {u.get('cwe_name', '')}".strip(" —")
        if u.get("cve_ids"):
            cwe_text += f" | CVEs: {', '.join(u['cve_ids'])}"
        refs_text = "\n".join(f"{r.get('label', 'Ref')}: {r.get('url', '')}" for r in (u.get("references") or [])) or "-"
        _add_styled_table(
            doc,
            ["CERT-In Observation Field", "Technical Details"],
            [
                ["Vulnerability ID & Status", f"{vid}  |  Status: Open  |  Severity: {sev} (SLA: {sla_map.get(sev, 'Best Practice')})"],
                ["CWE / CVE Classification", cwe_text],
                ["Detection Engine", str(u.get("tool", u.get("mode", "Scanner")))],
                ["Affected URL / Component", str(u.get("location", "-"))],
                ["Description & Root Cause", str(u.get("description", "-"))],
                ["Security & Business Impact", str(u.get("impact", "-"))],
                ["Recommended Mitigation", str(u.get("mitigation", "-"))],
                ["Authoritative References", refs_text],
            ],
            [2.0, 5.0],
        )

    # 5. Visual Evidence (if available)
    shots = (data.get("web_audit") or {}).get("screenshots") or (data.get("thickclient") or {}).get("screenshots") or []
    if shots:
        _embed_screenshots(doc, report_dir, shots)

    # 6. CWE Grouping & Closure Sign-Off Recommendation
    doc.add_heading("6. Weakness Category Summary & Re-Testing Sign-Off", level=1)
    cwe_counts: Counter[str] = Counter()
    for u in unified:
        key = f"{u.get('cwe_id', 'CWE')} ({u.get('cwe_name', 'Security Weakness')})"
        cwe_counts[key] += 1
    _add_styled_table(
        doc,
        ["Weakness Classification (CWE)", "Total Observations"],
        [[k, str(v)] for k, v in cwe_counts.most_common()],
        [5.4, 1.6],
    )
    _add_styled_table(
        doc,
        ["Audit Closure Phase", "Responsibility", "Verification Requirement"],
        [
            ["1. Initial VAPT Report Delivery", "Security Testing Team (TriGuard-Sec)", "Complete list of Open observations delivered with CWE & remediation guidance."],
            ["2. Patch Implementation", "Application / Infrastructure Owners", "Apply remediations according to CERT-In severity SLAs above."],
            ["3. Confirmatory Re-Testing", "Security Testing Team (TriGuard-Sec)", "Rerun TriGuard-Sec scan & verify Open observations transition to Closed."],
        ],
        [1.9, 2.0, 3.1],
    )

    out_path = report_dir / "14_CERT_IN_Security_Audit_Report.docx"
    doc.save(out_path)
    return out_path.name


def _save_unified_cve_cwe_docx(report_dir: Path, target_label: str, unified: list[dict[str, Any]]) -> str | None:
    if not unified:
        return None
    u_doc = _new_doc(
        f"Detailed Vulnerability Reference (CVE/CWE, Impact & Mitigation) — {target_label}",
        f"Total Enriched Findings: {len(unified)}",
    )
    _add_styled_table(
        u_doc,
        ["Severity", "Tool / CWE / CVE", "Title & Location", "Description, Impact, Mitigation & References"],
        [
            [
                u["severity"],
                f"{u['tool']}\n{u['cwe_id']} ({u['cwe_name']})" + (f"\nCVEs: {', '.join(u['cve_ids'])}" if u["cve_ids"] else ""),
                f"{u['title']}\nTarget: {u['location']}",
                f"Description: {u['description'][:240]}\nImpact: {u['impact']}\nMitigation: {u['mitigation']}\nRefs: " + ", ".join(r["url"] for r in u["references"][:2]),
            ]
            for u in unified[:150]
        ],
        [0.8, 1.5, 1.8, 2.9],
    )
    u_out = report_dir / "13_Detailed_CVE_CWE_Impact_Mitigation_Report.docx"
    u_doc.save(u_out)
    return u_out.name


def generate_all_docx(report_dir: Path, target_host: str = "") -> list[str]:
    if (report_dir / "api-report.json").exists():
        return generate_api_docx(report_dir)
    if (report_dir / "thickclient-report.json").exists():
        return generate_thickclient_docx(report_dir)
    if (report_dir / "mobile-report.json").exists():
        return generate_mobile_docx(report_dir)

    data = collect_scan_data(report_dir, target_host)
    host = data["target_host"] or "Target"
    meta = data["meta"]
    scan_time = meta.get("timestamp", report_dir.name)
    web_url = meta.get("base_url", "-")
    auth_status = meta.get("auth_status", "Unauthenticated (Blackbox)")
    wa = data.get("web_audit") or {}
    screenshots = wa.get("screenshots") or []
    generated: list[str] = []

    # 1. Nmap Ports, HTTP Methods, Server Versions & SSL/TLS Report (+ Live Screenshots)
    nmap_doc = _new_doc(
        f"Nmap Ports, Versions, HTTP Methods & SSL/TLS — {host}",
        f"Target: {host}  |  Scan ID: {scan_time}",
    )
    nmap_doc.add_heading("1. Open Ports, Services & Product Versions (Nmap -sV)", level=1)
    _add_styled_table(
        nmap_doc,
        ["Port / Protocol", "Service", "Product & Version"],
        [[p["port"], p["service"], p["version"]] for p in data["nmap"]["ports"]],
        [1.4, 1.6, 4.0],
    )

    nmap_doc.add_heading("2. Server & Software Version Banners", level=1)
    srv_ver_rows = [[f"Nmap {h['script']} (Port {h['port']})", h["value"]] for h in data["nmap"].get("server_headers", [])]
    for hint in wa.get("server_audit", {}).get("software_hints", []):
        srv_ver_rows.append([hint["source"], hint["software"]])
    _add_styled_table(nmap_doc, ["Detection Source", "Server / Software Version"], srv_ver_rows, [2.4, 4.6])

    nmap_doc.add_heading("3. HTTP Methods Scan (Nmap + HTTP Method Probes)", level=1)
    method_rows = [[f"Nmap Port {m['port']}", m["output"]] for m in data["nmap"].get("http_methods", [])]
    if wa.get("server_audit", {}).get("allowed_methods"):
        method_rows.append(["HTTP OPTIONS Allow Header", ", ".join(wa["server_audit"]["allowed_methods"])])
    for mp in wa.get("server_audit", {}).get("method_probes", []):
        method_rows.append([f"HTTP {mp['method']} Probe", f"HTTP Status {mp['status']}"])
    _add_styled_table(nmap_doc, ["Source / Probe", "Supported / Observed Result"], method_rows, [2.2, 4.8])

    weak_ciphers = [c for c in data["nmap"]["ciphers"] if c.get("is_weak")]
    good_ciphers = [c for c in data["nmap"]["ciphers"] if not c.get("is_weak")]

    nmap_doc.add_heading(f"4. Weak / Deprecated SSL/TLS Ciphers ({len(weak_ciphers)})", level=1)
    _add_styled_table(
        nmap_doc,
        ["Port", "Protocol", "Cipher Suite", "Key Exchange", "Grade", "Reason"],
        [[c["port"], c["protocol"], c["cipher"], c["kex"], c["strength"], c.get("reason", "Weak")] for c in weak_ciphers],
        [0.6, 0.9, 2.4, 1.1, 0.6, 1.4],
    )

    nmap_doc.add_heading(f"5. Good / Strong SSL/TLS Ciphers ({len(good_ciphers)})", level=1)
    _add_styled_table(
        nmap_doc,
        ["Port", "Protocol", "Cipher Suite", "Key Exchange", "Grade", "Status"],
        [[c["port"], c["protocol"], c["cipher"], c["kex"], c["strength"], c.get("reason", "Strong")] for c in good_ciphers],
        [0.6, 0.9, 2.4, 1.1, 0.6, 1.4],
    )

    if data["nmap"].get("tls_warnings"):
        nmap_doc.add_heading("6. Nmap SSL/TLS Warnings", level=1)
        _add_styled_table(
            nmap_doc,
            ["Port", "Protocol", "Warning"],
            [[w["port"], w["protocol"], w["warning"]] for w in data["nmap"]["tls_warnings"]],
            [0.8, 1.2, 5.0],
        )

    nmap_doc.add_heading("7. SSL/TLS Certificate Details", level=1)
    _add_styled_table(
        nmap_doc,
        ["Port", "Subject CN", "Issuer", "Key", "Valid From → Until"],
        [[c["port"], c["subject_cn"], c["issuer"], c.get("pubkey", "-"), f"{c['not_before']} → {c['not_after']}"] for c in data["nmap"]["certs"]],
        [0.5, 1.7, 1.6, 1.0, 2.2],
    )

    nmap_shots = [s for s in screenshots if "01_nmap" in s["file"] or "02_nmap" in s["file"] or "02b_nmap" in s["file"]]
    _embed_screenshots(nmap_doc, report_dir, nmap_shots)

    if data["nmap"].get("raw_text"):
        nmap_doc.add_heading("8. Raw Nmap Scan Output", level=1)
        p_raw = nmap_doc.add_paragraph()
        r_raw = p_raw.add_run(data["nmap"]["raw_text"][:12000])
        r_raw.font.name = "Consolas"
        r_raw.font.size = Pt(8.5)

    nmap_out = report_dir / "01_Nmap_Port_Service_SSL_Report.docx"
    nmap_doc.save(nmap_out)
    generated.append(nmap_out.name)

    # 2. Directory Discovery & Admin Forced-Browsing Report (Response-Wise + Screenshots)
    dir_doc = _new_doc(
        f"Directory Discovery & Admin Paths (Response-Wise) — {host}",
        f"Target URL: {web_url}  |  Unique Paths: {len(data['ffuf']['items'])}  |  Soft-404 Noise Filtered: {data['ffuf']['noise_filtered']}",
    )
    if data["ffuf"].get("admin_hits"):
        dir_doc.add_heading("Admin, Auth & Sensitive Path Highlights", level=1)
        _add_styled_table(
            dir_doc,
            ["Status", "Path", "Size", "URL"],
            [[str(i["status"]), i["path"], f"{i['length']} B", i["redirect"] or i["url"]] for i in data["ffuf"]["admin_hits"]],
            [0.7, 2.0, 0.8, 3.5],
        )

    grouped = data["ffuf"]["grouped"]
    if grouped:
        summary_rows = [[f"HTTP {code}", str(len(items))] for code, items in sorted(grouped.items(), key=lambda kv: int(kv[0]))]
        dir_doc.add_heading("HTTP Status Code Summary", level=1)
        _add_styled_table(dir_doc, ["HTTP Status Code", "Discovered Paths"], summary_rows, [3.0, 4.0])
        for code, items in sorted(grouped.items(), key=lambda kv: int(kv[0])):
            dir_doc.add_heading(f"HTTP {code} Responses ({len(items)})", level=1)
            _add_styled_table(
                dir_doc,
                ["Path", "Status", "Size (bytes)", "Words", "Redirect / Full URL"],
                [[i["path"], str(i["status"]), str(i["length"]), str(i["words"]), i["redirect"] or i["url"]] for i in items],
                [1.8, 0.7, 0.9, 0.7, 2.9],
            )
    else:
        dir_doc.add_paragraph("No unique directory/path discoveries recorded.")

    web_shots = [s for s in screenshots if "03_web" in s["file"] or "04_dir" in s["file"]]
    _embed_screenshots(dir_doc, report_dir, web_shots)
    dir_out = report_dir / "02_Directory_Discovery_Report.docx"
    dir_doc.save(dir_out)
    generated.append(dir_out.name)

    # 3. Nuclei Report
    nuc_doc = _new_doc(
        f"Nuclei Vulnerability, Tech & SSL Report — {host}",
        f"Strictly scoped to: {host}  |  Findings: {len(data['nuclei'])}",
    )
    for cat_title, cat_key in [("1. SSL/TLS Findings", "SSL/TLS"), ("2. Web, CVE & Tech Findings", "Web/CVE"), ("3. WordPress & API Findings", "OTHER")]:
        if cat_key == "OTHER":
            sub = [f for f in data["nuclei"] if f["category"] in ("WordPress", "OpenAPI")]
        else:
            sub = [f for f in data["nuclei"] if f["category"] == cat_key]
        nuc_doc.add_heading(f"{cat_title} ({len(sub)})", level=1)
        _add_styled_table(
            nuc_doc,
            ["Severity", "Finding", "Template ID", "Matched URL", "Details / Remediation"],
            [[f["severity"], f["name"], f["template_id"], f["matched_at"], (f["extracted"] or f["description"] or f["remediation"])[:200]] for f in sub],
            [0.8, 1.8, 1.3, 1.7, 1.4],
        )
    nuc_out = report_dir / "03_Nuclei_Report.docx"
    nuc_doc.save(nuc_out)
    generated.append(nuc_out.name)

    # 4. OWASP ZAP Report (True-Positive Confidence separated)
    zap_doc = _new_doc(
        f"OWASP ZAP Web & API Scan Report — {host}",
        f"Target URL: {web_url}  |  Auth: {auth_status}  |  Unique Alerts: {len(data['zap'])}",
    )
    tp_alerts = [a for a in data["zap"] if a["true_positive_tier"] == "High-Confidence"]
    other_alerts = [a for a in data["zap"] if a["true_positive_tier"] != "High-Confidence"]
    zap_doc.add_heading(f"1. High/Medium-Confidence Findings ({len(tp_alerts)})", level=1)
    _add_styled_table(
        zap_doc,
        ["Risk", "Confidence", "Alert", "Count", "Sample URL(s)", "Solution"],
        [[a["risk"], a["confidence"], a["name"], str(a["count"]), ", ".join(a["urls"][:2]), a["solution"][:220]] for a in tp_alerts],
        [0.7, 0.8, 1.5, 0.5, 1.8, 1.7],
    )
    zap_doc.add_heading(f"2. Low / Informational / Review Alerts ({len(other_alerts)})", level=1)
    _add_styled_table(
        zap_doc,
        ["Risk", "Confidence", "Alert", "Count", "Sample URL(s)", "Solution"],
        [[a["risk"], a["confidence"], a["name"], str(a["count"]), ", ".join(a["urls"][:2]), a["solution"][:220]] for a in other_alerts],
        [0.7, 0.8, 1.5, 0.5, 1.8, 1.7],
    )
    zap_out = report_dir / "04_OWASP_ZAP_Report.docx"
    zap_doc.save(zap_out)
    generated.append(zap_out.name)

    # 5. API Endpoints & JS Secrets Report
    api_js_doc = _new_doc(
        f"API Endpoints & JavaScript Secrets Report — {host}",
        f"Discovered API Endpoints: {len(wa.get('api_endpoints', []))}  |  JS Files Scanned: {len(wa.get('javascript', {}).get('js_files_scanned', []))}  |  Potential JS Exposures: {len(wa.get('javascript', {}).get('secrets', []))}",
    )
    api_js_doc.add_heading("1. Potential Secrets, API Keys & DB Strings in JS Files (Masked)", level=1)
    _add_styled_table(
        api_js_doc,
        ["Finding Type", "JS File URL", "Masked Value", "Code Context"],
        [[s["type"], s["js_url"], s["masked_value"], s["context"]] for s in wa.get("javascript", {}).get("secrets", [])],
        [1.4, 2.2, 1.2, 2.2],
    )
    api_js_doc.add_heading("2. Discovered API & Auth Endpoints", level=1)
    _add_styled_table(
        api_js_doc,
        ["#", "Endpoint URL"],
        [[str(idx), ep] for idx, ep in enumerate(wa.get("api_endpoints", []), start=1)],
        [0.6, 6.4],
    )
    api_out = report_dir / "05_API_and_JS_Secrets_Report.docx"
    api_js_doc.save(api_out)
    generated.append(api_out.name)

    # 6. WordPress Dedicated Report (if detected)
    wp = wa.get("wordpress", {})
    if wp.get("detected"):
        wp_doc = _new_doc(
            f"WordPress & Plugins Security Report — {host}",
            f"Core Version: {wp.get('core_version', 'Detected')}  |  Plugins: {len(wp.get('plugins', []))}  |  Themes: {len(wp.get('themes', []))}",
        )
        wp_doc.add_heading("1. Detected WordPress Plugins", level=1)
        _add_styled_table(wp_doc, ["Plugin Slug", "Detected Version"], [[p["name"], p["version"]] for p in wp.get("plugins", [])], [3.5, 3.5])
        wp_doc.add_heading("2. Detected WordPress Themes", level=1)
        _add_styled_table(wp_doc, ["Theme Slug", "Detected Version"], [[t["name"], t["version"]] for t in wp.get("themes", [])], [3.5, 3.5])
        wp_doc.add_heading("3. WordPress Security & Exposure Checks", level=1)
        wp_issues = [[i["severity"], i["check"], i["detail"]] for i in wp.get("issues", [])]
        for f in data["nuclei"]:
            if f["category"] == "WordPress":
                wp_issues.append([f["severity"], f["name"], f["matched_at"]])
        _add_styled_table(wp_doc, ["Severity", "Check / Finding", "Detail"], wp_issues, [1.0, 2.5, 3.5])
        wp_out = report_dir / "06_WordPress_Report.docx"
        wp_doc.save(wp_out)
        generated.append(wp_out.name)

    # 7. Web Server / Header Audit & Nikto Report
    srv_findings = [[f["severity"], f["check"], f["detail"]] for f in wa.get("server_audit", {}).get("findings", [])]
    for n in data["nikto"]:
        srv_findings.append(["NIKTO", n["method"] + " " + n["url"], n["message"]])
    srv_doc = _new_doc(
        f"Web Server Headers & Nikto Audit — {host}",
        f"Target URL: {web_url}  |  Findings: {len(srv_findings)}",
    )
    _add_styled_table(srv_doc, ["Severity / Source", "Check / Path", "Detail"], srv_findings, [1.2, 2.2, 3.6])
    srv_out = report_dir / "07_Nikto_WebServer_Report.docx"
    srv_doc.save(srv_out)
    generated.append(srv_out.name)

    # 8. Wapiti Report (whenever Wapiti ran)
    if data["wapiti"] or (report_dir / "wapiti-report.json").exists():
        wap_doc = _new_doc(
            f"Wapiti Web Application Vulnerability Report — {host}",
            f"Target URL: {web_url}  |  Findings: {len(data['wapiti'])}",
        )
        _add_styled_table(
            wap_doc,
            ["Severity", "Category", "Method", "Path", "Parameter", "Detail"],
            [[w["severity"], w["category"], w["method"], w["path"], w["parameter"], w["info"][:220]] for w in data["wapiti"]],
            [0.8, 1.3, 0.6, 1.5, 0.9, 1.9],
        )
        wap_out = report_dir / "09_Wapiti_Report.docx"
        wap_doc.save(wap_out)
        generated.append(wap_out.name)

    # 9. Burp Suite Imported Report (if burp-report.xml supplied)
    if data["burp"]:
        burp_doc = _new_doc(
            f"Burp Suite Findings Report — {host}",
            f"Imported Issues: {len(data['burp'])}",
        )
        _add_styled_table(
            burp_doc,
            ["Severity", "Confidence", "Issue Name", "Path", "Detail / Remediation"],
            [[b["severity"], b["confidence"], b["name"], b["path"], b["remediation"][:220]] for b in data["burp"]],
            [0.8, 0.9, 1.7, 1.6, 2.0],
        )
        burp_out = report_dir / "10_Burp_Suite_Report.docx"
        burp_doc.save(burp_out)
        generated.append(burp_out.name)

    # 10. OFFAT API Report
    if data["offat"]:
        off_doc = _new_doc(
            f"OWASP OFFAT API Security Report — {host}",
            f"Target URL: {web_url}  |  Test Cases: {len(data['offat'])}",
        )
        off_rows = [
            [
                str(item.get("test_name", item.get("test", "-"))),
                str(item.get("method", "-")),
                str(item.get("endpoint", item.get("url", "-"))),
                str(item.get("response_status_code", item.get("status_code", "-"))),
                str(item.get("result", item.get("success", "-"))),
            ]
            for item in data["offat"][:200] if isinstance(item, dict)
        ]
        _add_styled_table(off_doc, ["Test", "Method", "Endpoint", "Status", "Result"], off_rows, [1.8, 0.7, 2.4, 0.8, 1.3])
        off_out = report_dir / "08_OFFAT_API_Report.docx"
        off_doc.save(off_out)
        generated.append(off_out.name)

    # 0. Combined Executive Summary (+ Software & Versions + Embedded Screenshots)
    exec_doc = _new_doc(
        f"TriGuard-Sec Executive Security Summary — {host}",
        f"Target: {host}  |  Web URL: {web_url}  |  Auth: {auth_status}  |  Scan Time: {scan_time}",
    )
    exec_doc.add_heading("1. Tool-by-Tool Coverage Summary", level=1)
    overview_rows = [
        ["Nmap (Ports, Versions & SSL)", f"{len(data['nmap']['ports'])} open ports, {len(data['nmap']['ciphers'])} TLS ciphers", "01_Nmap_Port_Service_SSL_Report.docx"],
        ["Directory & Admin Paths (ffuf)", f"{len(data['ffuf']['items'])} unique paths ({len(data['ffuf'].get('admin_hits', []))} admin/auth hits)", "02_Directory_Discovery_Report.docx"],
        ["Nuclei (SSL + Target Web/CVEs)", f"{len(data['nuclei'])} findings scoped to {host}", "03_Nuclei_Report.docx"],
        ["OWASP ZAP", f"{len(tp_alerts)} High/Med-confidence, {len(other_alerts)} Low/Info alerts", "04_OWASP_ZAP_Report.docx"],
        ["API Endpoints & JS Secrets", f"{len(wa.get('api_endpoints', []))} APIs, {len(wa.get('javascript', {}).get('secrets', []))} JS secret hits", "05_API_and_JS_Secrets_Report.docx"],
        ["Web Server / Header & Nikto", f"{len(srv_findings)} header/server checks", "07_Nikto_WebServer_Report.docx"],
    ]
    if wp.get("detected"):
        overview_rows.append(["WordPress & Plugins", f"Core: {wp.get('core_version')}, {len(wp.get('plugins', []))} plugins", "06_WordPress_Report.docx"])
    if data["wapiti"]:
        overview_rows.append(["Wapiti Web Scanner", f"{len(data['wapiti'])} finding(s)", "09_Wapiti_Report.docx"])
    if data["burp"]:
        overview_rows.append(["Burp Suite (Imported XML)", f"{len(data['burp'])} issue(s)", "10_Burp_Suite_Report.docx"])
    if data["offat"]:
        overview_rows.append(["OWASP OFFAT (API)", f"{len(data['offat'])} API test results", "08_OFFAT_API_Report.docx"])
    if data.get("dalfox") or data.get("arjun"):
        overview_rows.append(["Dalfox (XSS) & Arjun (Params)", f"{len(data.get('dalfox', []))} XSS, {len(data.get('arjun', []))} param targets", "11_Dalfox_Arjun_Parameters_XSS_Report.docx"])
    if data.get("gitleaks") or data.get("semgrep") or data.get("trivy") or data.get("idor"):
        overview_rows.append(["Gitleaks / Semgrep / Trivy / IDOR", f"{len(data.get('gitleaks',[]))} secrets, {len(data.get('semgrep',[]))} SAST, {len(data.get('trivy',[]))} CVEs, {len(data.get('idor',[]))} IDOR", "12_Gitleaks_Semgrep_Trivy_SCA_Report.docx"])
    _add_styled_table(exec_doc, ["Scanner / Module", "Result Summary", "Word Report File"], overview_rows, [2.1, 2.5, 2.4])

    exec_doc.add_heading("2. Detected Software & Versions Inventory", level=1)
    _add_styled_table(
        exec_doc,
        ["Detection Source", "Software / Version"],
        [[s["source"], s["software"]] for s in data["software_inventory"][:60]],
        [2.3, 4.7],
    )

    exec_doc.add_heading("3. True-Positive Priority Highlights", level=1)
    highlights: list[list[str]] = []
    for f in data["nuclei"]:
        if f["severity"] in {"CRITICAL", "HIGH", "MEDIUM"}:
            highlights.append(["Nuclei", f["severity"], f["name"], f["matched_at"]])
    for a in tp_alerts:
        highlights.append(["OWASP ZAP", f"{a['risk'].upper()} ({a['confidence']})", a["name"], ", ".join(a["urls"][:1])])
    for w in data["wapiti"]:
        if w["severity"] in {"CRITICAL", "HIGH", "MEDIUM"}:
            highlights.append(["Wapiti", w["severity"], w["category"], w["path"]])
    for b in data["burp"]:
        if b["severity"] in {"HIGH", "MEDIUM", "CRITICAL"}:
            highlights.append(["Burp Suite", b["severity"], b["name"], b["path"]])
    for s in wa.get("javascript", {}).get("secrets", []):
        highlights.append(["JS Analyzer", "HIGH", s["type"], f"{s['js_url']} ({s['masked_value']})"])
    _add_styled_table(exec_doc, ["Tool", "Severity / Confidence", "Finding", "Target / URL"], highlights, [1.0, 1.3, 2.3, 2.4])

    exec_out = report_dir / "00_Executive_Summary.docx"
    exec_doc.save(exec_out)
    generated.insert(0, exec_out.name)

    if data.get("dalfox") or data.get("arjun"):
        dx_doc = _new_doc(
            f"Dalfox XSS & Arjun Parameter Discovery — {target_host}",
            f"Dalfox Results: {len(data.get('dalfox', []))}  |  Arjun Endpoints: {len(data.get('arjun', []))}",
        )
        dx_doc.add_heading("1. Arjun Hidden Parameter Discovery", level=1)
        _add_styled_table(
            dx_doc,
            ["Endpoint", "Discovered Parameters"],
            [[a["url"], ", ".join(map(str, a.get("params", [])))] for a in data.get("arjun", [])],
            [3.2, 3.8],
        )
        dx_doc.add_heading("2. Dalfox XSS Findings", level=1)
        _add_styled_table(
            dx_doc,
            ["Type / Severity", "Parameter", "Method / URL", "Evidence"],
            [
                [
                    str(d.get("type") or d.get("severity") or "XSS"),
                    str(d.get("param") or "-"),
                    f"{d.get('method', 'GET')} {d.get('data') or d.get('url') or '-'}",
                    str(d.get("message_str") or d.get("evidence") or "-")[:200],
                ]
                for d in data.get("dalfox", [])
            ],
            [1.1, 1.1, 2.6, 2.2],
        )
        dx_out = report_dir / "11_Dalfox_Arjun_Parameters_XSS_Report.docx"
        dx_doc.save(dx_out)
        generated.append(dx_out.name)

    if data.get("gitleaks") or data.get("semgrep") or data.get("trivy") or data.get("idor"):
        sast_doc = _new_doc(
            f"Gitleaks Secrets, Semgrep SAST, Trivy SCA & IDOR Report — {target_host}",
            f"Gitleaks: {len(data.get('gitleaks',[]))}  |  Semgrep: {len(data.get('semgrep',[]))}  |  Trivy CVEs: {len(data.get('trivy',[]))}  |  IDOR: {len(data.get('idor',[]))}",
        )
        sast_doc.add_heading("1. Gitleaks Secret Findings", level=1)
        _add_styled_table(
            sast_doc,
            ["Rule", "File", "Line", "Match Preview (Masked)"],
            [[str(g.get("RuleID", "-")), str(g.get("File", "-")), str(g.get("StartLine", "-")), str(g.get("Secret", ""))[:4] + "****"] for g in data.get("gitleaks", [])],
            [1.5, 3.0, 0.7, 1.8],
        )
        sast_doc.add_heading("2. Semgrep SAST Findings", level=1)
        _add_styled_table(
            sast_doc,
            ["Severity", "Rule ID", "Path", "Message"],
            [
                [
                    str((s.get("extra") or {}).get("severity", "WARNING")),
                    str(s.get("check_id", "-")),
                    f"{s.get('path', '-')}:{(s.get('start') or {}).get('line', '-')}",
                    str((s.get("extra") or {}).get("message", "-"))[:220],
                ]
                for s in data.get("semgrep", [])
            ],
            [0.9, 1.8, 1.8, 2.5],
        )
        sast_doc.add_heading("3. Trivy Dependency Vulnerabilities (CVEs)", level=1)
        _add_styled_table(
            sast_doc,
            ["Severity", "CVE ID", "Package", "Installed -> Fixed"],
            [[str(t["severity"]), str(t["cve"]), f"{t['pkg']} ({t['target']})", f"{t['installed']} -> {t['fixed'] or 'No fix yet'}"] for t in data.get("trivy", [])],
            [0.9, 1.3, 2.4, 2.4],
        )
        if data.get("idor"):
            sast_doc.add_heading("4. Cross-User IDOR Differential Findings", level=1)
            _add_styled_table(
                sast_doc,
                ["Severity", "URL", "Detail"],
                [[str(i["severity"]), str(i["url"]), str(i["detail"])] for i in data.get("idor", [])],
                [0.9, 2.8, 3.3],
            )
        sast_out = report_dir / "12_Gitleaks_Semgrep_Trivy_SCA_Report.docx"
        sast_doc.save(sast_out)
        generated.append(sast_out.name)

    (report_dir / "parsed-summary.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    u_name = _save_unified_cve_cwe_docx(report_dir, target_host, data.get("unified_findings") or [])
    if u_name:
        generated.append(u_name)
    cert_name = generate_certin_docx(report_dir, data)
    if cert_name:
        generated.append(cert_name)
    return generated


def generate_mobile_docx(report_dir: Path) -> list[str]:
    """Generate MobSF-style Word (.docx) reports for Android APK / iOS IPA scans."""
    mob_path = report_dir / "mobile-report.json"
    if not mob_path.exists():
        return []

    mob = json.loads(mob_path.read_text(encoding="utf-8", errors="replace"))
    info = mob.get("app_info") or {}
    app_name = info.get("app_name") or info.get("file_name") or "MobileApp"
    pkg = info.get("package") or info.get("package_name") or "-"
    score = mob.get("security_score", info.get("security_score", 0))
    platform = info.get("platform", "Android")
    generated: list[str] = []

    # 1. MobSF-Style Executive Mobile Security Report
    m_doc = _new_doc(
        f"MobSF-Style Mobile Security Report — {app_name}",
        f"Platform: {platform}  |  Package/Bundle: {pkg}  |  Version: {info.get('version_name','-')}  |  Security Score: {score}/100",
    )

    m_doc.add_heading("1. Application Metadata & Hashes", level=1)
    meta_rows = [
        ["App Name", str(info.get("app_name", "-"))],
        ["Package / Bundle ID", str(pkg)],
        ["Version / Build", f"{info.get('version_name','-')} ({info.get('version_code','-')})"],
        ["Min / Target SDK", f"{info.get('min_sdk','-')} / {info.get('target_sdk','-')}"],
        ["Security Score", f"{score} / 100"],
        ["MD5", str(info.get("md5", "-"))],
        ["SHA-256", str(info.get("sha256", "-"))],
        ["Official MobSF Server", str((mob.get("mobsf_server") or {}).get("status", "-"))],
        ["Ostorlab CLI", str((mob.get("ostorlab") or {}).get("status", "-"))],
    ]
    _add_styled_table(m_doc, ["Property", "Value"], meta_rows, [2.2, 4.8])

    m_doc.add_heading("2. Manifest / Info.plist & Configuration Findings", level=1)
    _add_styled_table(
        m_doc,
        ["Severity", "Finding", "Detail"],
        [[f.get("severity", "INFO"), f.get("title", "-"), f.get("detail") or f.get("description", "-")] for f in mob.get("manifest_findings", [])],
        [0.9, 2.5, 3.6],
    )

    m_doc.add_heading("3. Permissions Analysis", level=1)
    _add_styled_table(
        m_doc,
        ["Risk Level", "Permission"],
        [[p.get("level") or p.get("status", "-"), p.get("permission") or p.get("name", "-")] for p in mob.get("permissions", [])],
        [1.4, 5.6],
    )

    if mob.get("certificates"):
        m_doc.add_heading("4. Signing Certificates", level=1)
        _add_styled_table(
            m_doc,
            ["Subject", "Issuer", "v1 / v2 / v3"],
            [[c.get("subject", "-"), c.get("issuer", "-"), f"{c.get('v1','-')} / {c.get('v2','-')} / {c.get('v3','-')}"] for c in mob["certificates"]],
            [2.8, 2.8, 1.4],
        )

    m_doc.add_heading("5. MobSFScan Code SAST Summary", level=1)
    _add_styled_table(
        m_doc,
        ["Severity", "Rule", "MASVS / CWE", "Count", "Sample Locations"],
        [[f.get("severity", "INFO"), str(f.get("description") or f.get("title", "-"))[:140], f"{f.get('masvs','')} {f.get('cwe','')}".strip() or "-", f.get("occurrences", 1), f.get("locations") or f.get("file", "-")] for f in mob.get("mobsfscan_findings", [])],
        [0.8, 2.2, 1.3, 0.6, 2.1],
    )

    m_doc.add_heading("6. Hardcoded Secrets, Keys & API Endpoints (Masked)", level=1)
    _add_styled_table(
        m_doc,
        ["Type", "Location", "Masked Value", "Context"],
        [[s.get("type", "-"), s.get("location") or s.get("file", "-"), s.get("masked_value") or s.get("masked", "-"), s.get("context", "-")] for s in mob.get("secrets", [])],
        [1.4, 1.8, 1.4, 2.4],
    )
    out0 = report_dir / "00_Mobile_MobSF_Report.docx"
    m_doc.save(out0)
    generated.append(out0.name)

    # 2. Dedicated MobSFScan Code SAST Report
    sast_doc = _new_doc(
        f"MobSFScan Code SAST Report — {app_name}",
        f"Package: {pkg}  |  Total Rules Triggered: {len(mob.get('mobsfscan_findings', []))}",
    )
    _add_styled_table(
        sast_doc,
        ["Severity", "Rule ID", "Description", "CWE / MASVS", "Occurrences", "Locations"],
        [[f.get("severity", "INFO"), f.get("rule", "-"), f.get("description") or f.get("title", "-"), f"{f.get('cwe','')} / {f.get('masvs','')}", f.get("occurrences", 1), f.get("locations") or f.get("file", "-")] for f in mob.get("mobsfscan_findings", [])],
        [0.7, 1.2, 2.0, 1.1, 0.6, 1.4],
    )
    out1 = report_dir / "01_MobSFScan_Code_SAST_Report.docx"
    sast_doc.save(out1)
    generated.append(out1.name)

    # 3. Dedicated APKLeaks / Secrets & API Endpoints Report
    sec_doc = _new_doc(
        f"APKLeaks Secrets & Mobile API Endpoints — {app_name}",
        f"Package: {pkg}  |  Secrets Found: {len(mob.get('secrets', []))}  |  Extracted URLs/Endpoints: {len(mob.get('urls_endpoints', []))}",
    )
    sec_doc.add_heading("1. Hardcoded Secrets, Tokens & DB Strings (Masked)", level=1)
    _add_styled_table(
        sec_doc,
        ["Type", "File / Location", "Masked Value", "Context"],
        [[s.get("type", "-"), s.get("location") or s.get("file", "-"), s.get("masked_value") or s.get("masked", "-"), s.get("context", "-")] for s in mob.get("secrets", [])],
        [1.4, 1.8, 1.4, 2.4],
    )
    sec_doc.add_heading("2. Extracted URLs & API Endpoints", level=1)
    _add_styled_table(
        sec_doc,
        ["#", "URL / Endpoint"],
        [[str(i), u] for i, u in enumerate(mob.get("urls_endpoints", []), start=1)],
        [0.6, 6.4],
    )
    out2 = report_dir / "02_APKLeaks_Secrets_Endpoints_Report.docx"
    sec_doc.save(out2)
    generated.append(out2.name)

    pdf_name = _generate_mobile_mobsf_pdf(report_dir, mob)
    if pdf_name:
        generated.append(pdf_name)

    parsed_payload = collect_scan_data(report_dir, pkg)
    u_name = _save_unified_cve_cwe_docx(report_dir, f"{app_name} ({pkg})", parsed_payload.get("unified_findings") or [])
    if u_name:
        generated.append(u_name)
    cert_name = generate_certin_docx(report_dir, parsed_payload)
    if cert_name:
        generated.append(cert_name)
    (report_dir / "parsed-summary.json").write_text(json.dumps(parsed_payload, indent=2), encoding="utf-8")
    return generated


def _generate_mobile_mobsf_pdf(report_dir: Path, mob: dict[str, Any]) -> str | None:
    """Renders an official-style MobSF Static Analysis PDF report via Chrome/Edge headless."""
    browser_exe = ""
    for p in (
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    ):
        if Path(p).exists():
            browser_exe = p
            break
    if not browser_exe:
        return None

    info = mob.get("app_info") or {}
    app_name = str(info.get("app_name") or info.get("file_name") or "Mobile App")
    pkg = str(info.get("package") or "-")
    score = int(mob.get("security_score", 0) or 0)
    grade = "LOW RISK" if score >= 80 else ("MEDIUM RISK" if score >= 50 else "HIGH RISK")
    score_color = "#28a745" if score >= 80 else ("#f39c12" if score >= 50 else "#dc3545")

    def _sev_pill(sev: Any) -> str:
        s = str(sev or "INFO").upper()
        bg = "#dc3545;color:#fff" if ("CRIT" in s or "HIGH" in s or "DANGER" in s) else ("#f39c12;color:#fff" if ("MED" in s or "WARN" in s) else ("#6c757d;color:#fff" if "PRIV" in s else "#17a2b8;color:#fff"))
        return f"<span style='display:inline-block;white-space:nowrap;padding:2px 7px;border-radius:3px;font-size:9.5px;font-weight:700;background:{bg}'>{html.escape(s)}</span>"

    # Enrich manifest + SAST + secrets for CWE, Impact & Remediation right inside MobSF PDF
    try:
        from modules import vuln_kb
    except Exception:
        vuln_kb = None

    mf_rows = ""
    for f in mob.get("manifest_findings", []):
        enr = vuln_kb.enrich_finding(mode="Mobile", tool="Manifest/Plist", severity=f.get("severity", "INFO"), title=f.get("title", ""), raw_detail=f.get("detail", "")) if vuln_kb else {}
        mf_rows += (
            f"<tr><td style='width:90px'>{_sev_pill(f.get('severity'))}</td>"
            f"<td><strong>{html.escape(str(f.get('title','-')))}</strong><br><small style='color:#475569'>{html.escape(enr.get('cwe_id',''))}</small></td>"
            f"<td>{html.escape(str(f.get('detail','-')))}<br><small style='color:#0f5132'><strong>Fix:</strong> {html.escape(enr.get('mitigation',''))}</small></td></tr>"
        )
    mf_rows = mf_rows or "<tr><td colspan='3'>No manifest / Info.plist configuration issues flagged.</td></tr>"

    cert_rows = "".join(
        f"<tr><td>{html.escape(str(c.get('subject','-')))}</td><td>{html.escape(str(c.get('issuer','-')))}</td><td>v1:{c.get('v1')} v2:{c.get('v2')} v3:{c.get('v3')}</td></tr>"
        for c in mob.get("certificates", [])
    ) or "<tr><td colspan='3'>No APK v1/v2/v3 signing certificate details or iOS App Store signature used.</td></tr>"

    comps = mob.get("components") or {}
    comp_summary = (
        f"Activities: <strong>{len(comps.get('activities', []))}</strong> &nbsp;|&nbsp; "
        f"Services: <strong>{len(comps.get('services', []))}</strong> &nbsp;|&nbsp; "
        f"Receivers: <strong>{len(comps.get('receivers', []))}</strong> &nbsp;|&nbsp; "
        f"Providers: <strong>{len(comps.get('providers', []))}</strong>"
    ) if comps else f"Platform: <strong>{html.escape(str(info.get('platform','-')))}</strong>"

    perm_rows = "".join(
        f"<tr><td style='width:105px'>{_sev_pill(p.get('level'))}</td><td><code>{html.escape(str(p.get('permission','-')))}</code></td></tr>"
        for p in mob.get("permissions", [])
    ) or "<tr><td colspan='2'>No permissions recorded.</td></tr>"

    sast_rows = ""
    for f in mob.get("mobsfscan_findings", []):
        enr = vuln_kb.enrich_finding(mode="Mobile", tool="MobSFScan", severity=f.get("severity", "INFO"), title=f.get("rule", ""), raw_detail=f.get("description", ""), explicit_cwe=str(f.get("cwe", ""))) if vuln_kb else {}
        sast_rows += (
            f"<tr><td style='width:85px'>{_sev_pill(f.get('severity'))}</td>"
            f"<td><strong>{html.escape(str(f.get('rule','-')))}</strong><br><small>{html.escape(str(f.get('masvs','')))} {html.escape(str(f.get('cwe','')))}</small></td>"
            f"<td>{html.escape(str(f.get('description','-')))}<br><small style='color:#842029'><strong>Impact:</strong> {html.escape(enr.get('impact',''))}</small><br><small style='color:#0f5132'><strong>Mitigation:</strong> {html.escape(enr.get('mitigation',''))}</small></td>"
            f"<td style='width:55px;text-align:center'>{html.escape(str(f.get('occurrences',1)))}</td>"
            f"<td><code>{html.escape(str(f.get('locations','-')))}</code></td></tr>"
        )
    sast_rows = sast_rows or "<tr><td colspan='5'>No MobSFScan SAST findings flagged.</td></tr>"

    sec_rows = "".join(
        f"<tr><td style='width:80px'>{_sev_pill('HIGH')}</td><td>{html.escape(str(s.get('type','-')))}</td><td><code>{html.escape(str(s.get('location','-')))}</code></td><td><code>{html.escape(str(s.get('masked_value','-')))}</code><br><small style='color:#0f5132'>CWE-798: Rotate key &amp; move off client binary.</small></td></tr>"
        for s in mob.get("secrets", [])
    ) or "<tr><td colspan='4'>No hardcoded secrets detected.</td></tr>"

    url_rows = "".join(
        f"<tr><td style='width:48px;text-align:center;white-space:nowrap'>{idx}</td><td><code>{html.escape(str(u))}</code></td></tr>"
        for idx, u in enumerate(mob.get("urls_endpoints", [])[:150], start=1)
    ) or "<tr><td colspan='2'>No URLs or API endpoints extracted.</td></tr>"

    ms = mob.get("mobsf_server") or {}
    ox = mob.get("ostorlab") or {}
    all_f = mob.get("manifest_findings", []) + mob.get("mobsfscan_findings", [])
    high_cnt = sum(1 for f in all_f if str(f.get("severity", "")).upper() in ("CRITICAL", "HIGH")) + len(mob.get("secrets", []))
    warn_cnt = sum(1 for f in all_f if str(f.get("severity", "")).upper() == "MEDIUM")
    info_cnt = sum(1 for f in all_f if str(f.get("severity", "")).upper() in ("LOW", "INFO"))

    html_doc = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><style>
    @page {{ size: A4; margin: 12mm; }}
    * {{ box-sizing: border-box; }}
    body {{ font-family: 'Segoe UI', Roboto, Arial, sans-serif; color: #212529; margin: 0; font-size: 10.5px; line-height: 1.45; background: #fff; }}
    .mobsf-header {{ background: #24303c; color: #fff; padding: 14px 18px; border-bottom: 4px solid #17a2b8; display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }}
    .mobsf-title {{ font-size: 18px; font-weight: 700; letter-spacing: 0.3px; }}
    .mobsf-sub {{ font-size: 11px; color: #cbd5e1; margin-top: 3px; }}
    .score-card {{ background: {score_color}; color: #fff; padding: 8px 14px; border-radius: 5px; text-align: center; min-width: 110px; }}
    .score-card .big {{ font-size: 20px; font-weight: 800; display: block; }}
    .sev-strip {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; margin-bottom: 12px; }}
    .sev-box {{ border: 1px solid #dee2e6; border-radius: 4px; padding: 7px; text-align: center; background: #f8f9fa; }}
    .sev-box .num {{ font-size: 16px; font-weight: 700; display: block; }}
    .sec-hdr {{ background: #e9ecef; color: #1f2d3d; font-size: 12.5px; font-weight: 700; padding: 6px 10px; border-left: 4px solid #17a2b8; margin: 12px 0 6px; page-break-after: avoid; }}
    .comp-bar {{ background: #f8f9fa; border: 1px solid #dee2e6; padding: 7px 10px; border-radius: 4px; margin-bottom: 8px; }}
    table {{ width: 100%; border-collapse: collapse; margin-bottom: 10px; table-layout: fixed; }}
    th, td {{ border: 1px solid #dee2e6; padding: 6px 8px; text-align: left; vertical-align: top; word-wrap: break-word; overflow-wrap: anywhere; font-size: 10px; }}
    th {{ background: #343a40; color: #fff; font-weight: 600; }}
    tr {{ break-inside: avoid; }}
    code {{ font-family: Consolas, monospace; font-size: 9.5px; background: #f1f3f5; padding: 1px 3px; border-radius: 2px; }}
    </style></head><body>
    <div class='mobsf-header'>
      <div>
        <div class='mobsf-title'>MobSF — Mobile Security Static Analysis Report</div>
        <div class='mobsf-sub'>App: <strong>{html.escape(app_name)}</strong> &nbsp;|&nbsp; Package: <strong>{html.escape(pkg)}</strong> &nbsp;|&nbsp; Platform: <strong>{html.escape(str(info.get('platform','-')))}</strong></div>
      </div>
      <div class='score-card'><span class='big'>{score}/100</span>{grade}</div>
    </div>
    <div class='sev-strip'>
      <div class='sev-box' style='border-top:3px solid #dc3545'><span class='num' style='color:#dc3545'>{high_cnt}</span>HIGH / SECRET</div>
      <div class='sev-box' style='border-top:3px solid #f39c12'><span class='num' style='color:#d97706'>{warn_cnt}</span>WARNING / MED</div>
      <div class='sev-box' style='border-top:3px solid #17a2b8'><span class='num' style='color:#0284c7'>{info_cnt}</span>INFO / LOW</div>
      <div class='sev-box' style='border-top:3px solid #6c757d'><span class='num'>{len(mob.get('permissions', []))}</span>PERMISSIONS</div>
      <div class='sev-box' style='border-top:3px solid #28a745'><span class='num' style='color:#16a34a'>{len(mob.get('urls_endpoints', []))}</span>URLS / APIS</div>
    </div>
    <div class='sec-hdr'>1. FILE INFORMATION &amp; APP INFORMATION</div>
    <table><tbody>
      <tr><th style='width:18%'>App Name</th><td style='width:32%'>{html.escape(app_name)}</td><th style='width:18%'>Package Name</th><td style='width:32%'>{html.escape(pkg)}</td></tr>
      <tr><th>File Name</th><td>{html.escape(str(info.get('file_name','-')))}</td><th>Platform / Version</th><td>{html.escape(str(info.get('platform','-')))} &nbsp;v{html.escape(str(info.get('version_name','-')))} ({html.escape(str(info.get('version_code','-')))})</td></tr>
      <tr><th>Min / Target SDK</th><td>{html.escape(str(info.get('min_sdk','-')))} / {html.escape(str(info.get('target_sdk','-')))}</td><th>Size (bytes)</th><td>{html.escape(str(info.get('size_bytes','-')))}</td></tr>
      <tr><th>MD5</th><td><code>{html.escape(str(info.get('md5','-')))}</code></td><th>SHA-256</th><td><code>{html.escape(str(info.get('sha256','-')))}</code></td></tr>
      <tr><th>MobSF Server</th><td>{html.escape(str(ms.get('status','-')))}</td><th>Ostorlab CLI</th><td>{html.escape(str(ox.get('status','-')))}</td></tr>
    </tbody></table>
    <div class='sec-hdr'>2. SIGNER CERTIFICATE &amp; APPLICATION COMPONENTS</div>
    <div class='comp-bar'>{comp_summary}</div>
    <table><thead><tr><th>Subject</th><th>Issuer</th><th style='width:140px'>Signature Schemes</th></tr></thead><tbody>{cert_rows}</tbody></table>
    <div class='sec-hdr'>3. APPLICATION PERMISSIONS</div>
    <table><thead><tr><th style='width:105px'>Status</th><th>Permission / Privacy Usage</th></tr></thead><tbody>{perm_rows}</tbody></table>
    <div class='sec-hdr'>4. MANIFEST / INFO.PLIST &amp; ATS ANALYSIS (WITH CWE &amp; FIX)</div>
    <table><thead><tr><th style='width:90px'>Severity</th><th style='width:28%'>Issue / CWE</th><th>Description &amp; Mitigation</th></tr></thead><tbody>{mf_rows}</tbody></table>
    <div class='sec-hdr'>5. CODE ANALYSIS (SAST — MOBSFSCAN &amp; MASVS)</div>
    <table><thead><tr><th style='width:85px'>Severity</th><th style='width:22%'>Rule / MASVS / CWE</th><th>Issue, Impact &amp; Mitigation</th><th style='width:55px'>Hits</th><th style='width:20%'>Locations</th></tr></thead><tbody>{sast_rows}</tbody></table>
    <div class='sec-hdr'>6. HARDCODED SECRETS &amp; SENSITIVE STRINGS (MASKED)</div>
    <table><thead><tr><th style='width:80px'>Risk</th><th style='width:20%'>Secret Type</th><th style='width:24%'>Location</th><th>Masked Match &amp; Remediation</th></tr></thead><tbody>{sec_rows}</tbody></table>
    <div class='sec-hdr'>7. EXTRACTED URLS, DOMAINS &amp; API ENDPOINTS</div>
    <table><thead><tr><th style='width:48px'>#</th><th>Endpoint URL</th></tr></thead><tbody>{url_rows}</tbody></table>
    </body></html>"""

    out_pdf = report_dir / "MobSF_Report.pdf"
    with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8") as tf:
        tf.write(html_doc)
        tmp_html = Path(tf.name)
    try:
        subprocess.run(
            [browser_exe, "--headless=new", "--disable-gpu", "--no-sandbox", "--no-pdf-header-footer", f"--print-to-pdf={out_pdf}", tmp_html.as_uri()],
            capture_output=True, timeout=30, check=False,
        )
        if out_pdf.exists() and out_pdf.stat().st_size > 1000:
            return out_pdf.name
    except Exception:
        pass
    finally:
        tmp_html.unlink(missing_ok=True)
    return None


def generate_thickclient_docx(report_dir: Path) -> list[str]:
    """Generate Word (.docx) reports for Windows Thick-Client (.exe/.dll/.msi/.zip) scans."""
    tc_path = report_dir / "thickclient-report.json"
    if not tc_path.exists():
        return []

    tc = json.loads(tc_path.read_text(encoding="utf-8", errors="replace"))
    binfo = tc.get("binary_info") or {}
    sig = tc.get("signature") or {}
    fname = binfo.get("file_name") or "ThickClient"
    score = tc.get("security_score", 0)
    generated: list[str] = []

    # 1. Executive Thick-Client Security Report (+ Embedded Screenshot)
    doc0 = _new_doc(
        f"Thick-Client Binary Security Report — {fname}",
        f"Type: {binfo.get('binary_type','-')}  |  Arch: {binfo.get('architecture','-')}  |  Hardening Score: {score}/100",
    )
    doc0.add_heading("1. Binary Metadata & Authenticode Signature", level=1)
    _add_styled_table(
        doc0,
        ["Property", "Value"],
        [
            ["File Name", str(fname)],
            ["Binary Type", str(binfo.get("binary_type", "-"))],
            ["Architecture", str(binfo.get("architecture", "-"))],
            ["Compile Timestamp", str(binfo.get("compile_timestamp", "-"))],
            ["Hardening Score", f"{score} / 100"],
            ["Authenticode Signature", str(sig.get("status", "-"))],
            ["Signer", str(sig.get("signer", "-"))],
            ["MD5", str(binfo.get("md5", "-"))],
            ["SHA-256", str(binfo.get("sha256", "-"))],
        ],
        [2.2, 4.8],
    )

    doc0.add_heading("2. PE Security Mitigations (ASLR / DEP / CFG / SEH)", level=1)
    _add_styled_table(
        doc0,
        ["Mitigation Control", "Status", "Severity", "Description"],
        [[m["control"], m["status"], m["severity"], m["detail"]] for m in tc.get("mitigations", [])],
        [1.8, 1.1, 0.9, 3.2],
    )

    doc0.add_heading("3. Hardening, Config & YARA Findings", level=1)
    all_findings = []
    for f in tc.get("findings", []) + tc.get("config_findings", []):
        all_findings.append([f["severity"], f["title"], f["detail"]])
    for y in tc.get("yara_hits", []):
        all_findings.append([y["severity"], f"YARA: {y['rule']}", f"{y['description']} ({y['file']})"])
    _add_styled_table(doc0, ["Severity", "Finding", "Detail"], all_findings, [0.9, 2.5, 3.6])

    _embed_screenshots(doc0, report_dir, tc.get("screenshots", []))
    out0 = report_dir / "00_ThickClient_Security_Report.docx"
    doc0.save(out0)
    generated.append(out0.name)

    # 2. Detailed Hardening, Sections, Entropy & DLL Report
    doc1 = _new_doc(
        f"Thick-Client Hardening, Entropy & DLL Imports — {fname}",
        f"Sections: {len(tc.get('sections', []))}  |  Imported DLLs: {len(tc.get('imported_dlls', []))}  |  Legacy Unsafe APIs: {len(tc.get('unsafe_apis', []))}",
    )
    doc1.add_heading("1. PE Sections & Entropy (Packer Check)", level=1)
    _add_styled_table(
        doc1,
        ["Section", "Virtual Size", "Raw Size", "Shannon Entropy", "RWX Flag"],
        [[s["name"], str(s["virtual_size"]), str(s["raw_size"]), str(s["entropy"]), "YES (RISK)" if s["rwx"] else "No"] for s in tc.get("sections", [])],
        [1.4, 1.3, 1.3, 1.5, 1.5],
    )
    doc1.add_heading("2. Imported DLLs (DLL Hijacking / Dependency Review)", level=1)
    _add_styled_table(
        doc1,
        ["DLL Name", "Classification"],
        [[d["dll"], d["category"]] for d in tc.get("imported_dlls", [])],
        [2.5, 4.5],
    )
    if tc.get("unsafe_apis"):
        doc1.add_heading("3. Legacy Unsafe C Runtime / Loader APIs", level=1)
        _add_styled_table(doc1, ["API Name"], [[a] for a in tc["unsafe_apis"]], [7.0])
    if tc.get("capabilities"):
        doc1.add_heading("4. Mandiant capa Binary Capabilities (MITRE ATT&CK / MBC)", level=1)
        _add_styled_table(
            doc1,
            ["Capability", "Namespace", "ATT&CK / MBC"],
            [[c["capability"], c["namespace"], f"{c['attack']} | {c['mbc']}"] for c in tc["capabilities"][:100]],
            [2.4, 2.0, 2.6],
        )
    if tc.get("floss_strings"):
        doc1.add_heading("5. Mandiant FLOSS Stack / Tight / Decoded Strings", level=1)
        _add_styled_table(
            doc1,
            ["Type", "Extracted String"],
            [[fs["kind"], fs["value"]] for fs in tc["floss_strings"][:120]],
            [1.2, 5.8],
        )
    out1 = report_dir / "01_ThickClient_Hardening_and_DLL_Report.docx"
    doc1.save(out1)
    generated.append(out1.name)

    # 3. Secrets, Connection Strings & Backend URLs Report
    doc2 = _new_doc(
        f"Thick-Client Secrets, Configs & Backend URLs — {fname}",
        f"Secrets/DB Strings: {len(tc.get('secrets', []))}  |  Extracted URLs: {len(tc.get('urls', []))}  |  Cleartext HTTP: {len(tc.get('cleartext_urls', []))}",
    )
    doc2.add_heading("1. Hardcoded Secrets, Passwords & Connection Strings (Masked)", level=1)
    _add_styled_table(
        doc2,
        ["Type", "File / Binary", "Masked Value", "Context"],
        [[s["type"], s["location"], s["masked_value"], s["context"]] for s in tc.get("secrets", [])],
        [1.5, 1.6, 1.4, 2.5],
    )
    doc2.add_heading("2. Extracted Backend URLs & API Endpoints", level=1)
    _add_styled_table(
        doc2,
        ["#", "Protocol Risk", "URL / Endpoint"],
        [[str(i), "CLEARTEXT HTTP" if u.lower().startswith("http://") else "HTTPS", u] for i, u in enumerate(tc.get("urls", []), start=1)],
        [0.6, 1.4, 5.0],
    )
    out2 = report_dir / "02_ThickClient_Secrets_Config_Endpoints_Report.docx"
    doc2.save(out2)
    generated.append(out2.name)

    parsed_payload = collect_scan_data(report_dir, fname)
    u_name = _save_unified_cve_cwe_docx(report_dir, fname, parsed_payload.get("unified_findings") or [])
    if u_name:
        generated.append(u_name)
    cert_name = generate_certin_docx(report_dir, parsed_payload)
    if cert_name:
        generated.append(cert_name)
    (report_dir / "parsed-summary.json").write_text(json.dumps(parsed_payload, indent=2), encoding="utf-8")
    return generated


def generate_api_docx(report_dir: Path) -> list[str]:
    """Generates separate Word (.docx) reports for Postman & OWASP API Security scans."""
    api_path = report_dir / "api-report.json"
    if not api_path.exists():
        return []
    ap = json.loads(api_path.read_text(encoding="utf-8", errors="replace"))
    base_url = ap.get("base_url") or ap.get("collection_name") or "API Target"
    score = ap.get("security_score", 0)
    reqs = ap.get("requests", [])
    findings = ap.get("findings", [])
    specs = ap.get("discovered_specs", [])
    jwt_info = ap.get("jwt_audit") or {}
    generated: list[str] = []

    # 1. API Executive Security Report
    doc0 = _new_doc(
        f"TriGuard-Sec Postman & API Security Report — {base_url}",
        f"Security Score: {score}/100  |  Endpoints Tested: {len(reqs)}  |  Findings: {len(findings)}  |  Auth: {ap.get('auth_mode', 'none')}",
    )
    doc0.add_heading("1. API Security Assessment Summary", level=1)
    summary_rows = [
        ["Base API URL", str(ap.get("base_url", "-"))],
        ["Postman Collection", str(ap.get("collection_name", "-"))],
        ["Auth Mode", str(ap.get("auth_mode", "none"))],
        ["API Security Score", f"{score} / 100"],
        ["Requests Executed", str(len(reqs))],
        ["Total API Findings", str(len(findings))],
        ["Exposed OpenAPI/GraphQL Specs", str(len(specs))],
        ["JWT Audited", "Yes" if jwt_info else "No"],
    ]
    _add_styled_table(doc0, ["Metric", "Value"], summary_rows, [2.4, 4.6])

    if specs:
        doc0.add_heading("2. Exposed OpenAPI / Swagger / GraphQL Endpoints", level=1)
        _add_styled_table(
            doc0,
            ["Path", "URL", "HTTP Status", "Size (bytes)"],
            [[s["path"], s["url"], str(s["status"]), str(s["size"])] for s in specs],
            [1.6, 3.6, 0.9, 0.9],
        )

    if jwt_info:
        doc0.add_heading("3. JWT Token Structure Audit", level=1)
        _add_styled_table(
            doc0,
            ["Section", "Decoded Value (Sensitive Claims Masked)"],
            [
                ["Header", json.dumps(jwt_info.get("header", {}))],
                ["Claims", json.dumps(jwt_info.get("claims", {}))[:800]],
            ],
            [1.5, 5.5],
        )

    _embed_screenshots(doc0, report_dir, ap.get("screenshots", []))
    out0 = report_dir / "00_API_Security_Executive_Report.docx"
    doc0.save(out0)
    generated.append(out0.name)

    # 2. Postman Requests & Responses Report
    doc1 = _new_doc(
        f"Postman Request Runner Results — {base_url}",
        f"Total Requests: {len(reqs)}  |  Passed Checks: {sum(1 for r in reqs if r.get('all_passed'))}",
    )
    doc1.add_heading("1. Postman Endpoint Execution Matrix", level=1)
    _add_styled_table(
        doc1,
        ["Method", "Endpoint URL", "Auth Status", "Unauth Status", "Time (ms)", "CORS", "Result"],
        [
            [
                r["method"],
                r["url"],
                str(r["status_code"]),
                str(r["unauth_status"]) if r.get("unauth_status") is not None else "-",
                str(r["elapsed_ms"]),
                r.get("cors_status", "-"),
                "PASS" if r.get("all_passed") else "ISSUES",
            ]
            for r in reqs
        ],
        [0.6, 2.5, 0.7, 0.8, 0.6, 1.1, 0.7],
    )
    doc1.add_heading("2. Request Assertions & Response Previews", level=1)
    preview_rows = []
    for r in reqs[:40]:
        assert_str = "; ".join(f"{'PASS' if a['passed'] else 'FAIL'}: {a['name']}" for a in r.get("assertions", []))
        preview_rows.append([f"{r['method']} {r['name']}", assert_str, (r.get("response_body") or "")[:320]])
    _add_styled_table(doc1, ["Request", "Security Assertions", "Response Body Preview"], preview_rows, [1.8, 2.2, 3.0])

    out1 = report_dir / "01_Postman_Requests_and_Responses_Report.docx"
    doc1.save(out1)
    generated.append(out1.name)

    # 3. API Vulnerabilities & OFFAT Report
    doc2 = _new_doc(
        f"OWASP API Vulnerabilities & OFFAT Report — {base_url}",
        f"Findings: {len(findings)}  |  OFFAT Checks: {len(ap.get('offat_results', []))}  |  Nuclei API: {len(ap.get('nuclei_results', []))}",
    )
    doc2.add_heading("1. OWASP API Top 10 Security Findings", level=1)
    _add_styled_table(
        doc2,
        ["Severity", "Category", "Endpoint", "Issue & Remediation"],
        [
            [f.get("severity", "INFO"), f.get("category", "-"), f.get("endpoint", "-"), f"{f.get('title', '-')}\nEvidence: {f.get('evidence', f.get('detail', '-'))}\nFix: {f.get('remediation', '-')}"]
            for f in findings
        ],
        [0.8, 1.6, 1.8, 2.8],
    )
    if ap.get("offat_results"):
        doc2.add_heading("2. OFFAT OpenAPI Fuzzer Findings", level=1)
        _add_styled_table(
            doc2,
            ["Test", "Method", "Endpoint", "Status", "Result"],
            [
                [
                    str(o.get("test_name") or o.get("test") or "-"),
                    str(o.get("method") or "-"),
                    str(o.get("endpoint") or o.get("url") or "-"),
                    str(o.get("response_status_code") or o.get("status_code") or "-"),
                    str(o.get("result") if o.get("result") is not None else o.get("success", "-")),
                ]
                for o in ap["offat_results"][:150]
            ],
            [1.8, 0.7, 2.4, 0.8, 1.3],
        )
    if ap.get("schemathesis_results"):
        doc2.add_heading("3. Schemathesis OpenAPI Property Checks", level=1)
        _add_styled_table(
            doc2,
            ["Status / Case", "Detail"],
            [[str(s.get("status") or s.get("type") or "Case"), str(s)[:240]] for s in ap["schemathesis_results"][:100]],
            [1.6, 5.4],
        )
    if ap.get("graphql_audit"):
        g = ap["graphql_audit"]
        doc2.add_heading("4. GraphQL Security Audit", level=1)
        _add_styled_table(
            doc2,
            ["Endpoint", "Introspection", "Types Count", "Sample Types"],
            [[str(g.get("endpoint")), str(g.get("introspection_enabled")), str(g.get("types_count")), ", ".join(g.get("sample_types", [])[:15])]],
            [2.2, 1.0, 1.0, 2.8],
        )
    if ap.get("nuclei_results"):
        doc2.add_heading("5. Nuclei API & Spec Exposure Results", level=1)
        _add_styled_table(
            doc2,
            ["Severity", "Template", "Matched URL"],
            [
                [
                    str((n.get("info") or {}).get("severity", "info")).upper(),
                    str((n.get("info") or {}).get("name") or n.get("template-id", "-")),
                    str(n.get("matched-at") or n.get("host") or "-"),
                ]
                for n in ap["nuclei_results"][:150]
            ],
            [0.9, 2.6, 3.5],
        )
    out2 = report_dir / "02_API_Vulnerabilities_and_OFFAT_Report.docx"
    doc2.save(out2)
    generated.append(out2.name)

    parsed_payload = collect_scan_data(report_dir, base_url)
    u_name = _save_unified_cve_cwe_docx(report_dir, base_url, parsed_payload.get("unified_findings") or [])
    if u_name:
        generated.append(u_name)
    cert_name = generate_certin_docx(report_dir, parsed_payload)
    if cert_name:
        generated.append(cert_name)
    (report_dir / "parsed-summary.json").write_text(json.dumps(parsed_payload, indent=2), encoding="utf-8")
    return generated


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python report_builder.py <report_dir> [target_host]")
        sys.exit(1)
    rdir = Path(sys.argv[1])
    if (rdir / "api-report.json").exists():
        files = generate_api_docx(rdir)
    elif (rdir / "thickclient-report.json").exists():
        files = generate_thickclient_docx(rdir)
    elif (rdir / "mobile-report.json").exists():
        files = generate_mobile_docx(rdir)
    else:
        thost = sys.argv[2] if len(sys.argv) > 2 else ""
        files = generate_all_docx(rdir, thost)
    print("Generated Word reports:", ", ".join(files))
