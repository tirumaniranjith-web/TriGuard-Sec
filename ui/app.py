"""
Local Web UI Server for TriGuard-Sec.
Serves the dashboard UI, launches/stops Blackbox or Greybox authenticated scans
via run-scan.ps1, streams live logs, serves screenshot evidence, and downloads Word (.docx) reports.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = BASE_DIR / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)
UI_DIR = Path(__file__).resolve().parent

sys.path.insert(0, str(BASE_DIR))
import report_builder  # noqa: E402
from modules import api_postman_scanner  # noqa: E402

app = FastAPI(title="TriGuard-Sec Dashboard")

_scan_lock = threading.Lock()
_active_scan: dict[str, Any] = {
    "running": False,
    "scan_id": "",
    "target": "",
    "pid": None,
    "started_at": "",
    "exit_code": None,
    "log_lines": [],
    "proc": None,
}


class ScanRequest(BaseModel):
    target: str
    tools: list[str] = ["nmap", "ffuf", "katana", "webaudit", "nuclei", "zap", "wapiti", "dalfox", "arjun", "gitleaks", "trivy", "semgrep", "nikto", "offat"]
    passive_only: bool = True
    full_ports: bool = False
    open_api_file: str = ""
    source_dir: str = ""
    secondary_auth_header: str = ""
    burp_proxy: str = ""
    burp_report_file: str = ""
    burp_api_url: str = ""
    burp_api_key: str = ""
    auth_mode: str = "none"  # none | header | cookie | form
    auth_header: str = ""
    login_url: str = ""
    username: str = ""
    password: str = ""


def _safe_scan_dir(scan_id: str) -> Path:
    if not re.match(r"^[a-zA-Z0-9._-]+$", scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID")
    p = (REPORTS_DIR / scan_id).resolve()
    if p.parent != REPORTS_DIR.resolve() or not p.exists():
        raise HTTPException(status_code=404, detail="Scan folder not found")
    return p


def _reader_thread(proc: subprocess.Popen[str], scan_id: str) -> None:
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            clean = line.rstrip("\r\n")
            with _scan_lock:
                _active_scan["log_lines"].append(clean)
                if len(_active_scan["log_lines"]) > 700:
                    _active_scan["log_lines"] = _active_scan["log_lines"][-700:]
    finally:
        code = proc.wait()
        with _scan_lock:
            _active_scan["running"] = False
            _active_scan["exit_code"] = code
            _active_scan["proc"] = None


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    return HTMLResponse((UI_DIR / "index.html").read_text(encoding="utf-8"))


@app.get("/api/status")
def get_status() -> dict[str, Any]:
    with _scan_lock:
        return {
            "running": _active_scan["running"],
            "scan_id": _active_scan["scan_id"],
            "target": _active_scan["target"],
            "started_at": _active_scan["started_at"],
            "exit_code": _active_scan["exit_code"],
            "log_lines": _active_scan["log_lines"][-350:],
        }


@app.post("/api/scans/start")
def start_scan(req: ScanRequest) -> dict[str, Any]:
    target = req.target.strip()
    if not target:
        raise HTTPException(status_code=400, detail="Target domain, IP, or URL is required.")

    with _scan_lock:
        if _active_scan["running"]:
            raise HTTPException(status_code=409, detail="A scan is already running. Stop it first or wait.")

        host_part = target.split("://")[-1].split("/")[0].split(":")[0]
        safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", host_part) or "target"
        scan_id = f"{datetime.now().strftime('%Y%m%d-%H%M%S')}_{safe_name}"
        out_dir = REPORTS_DIR / scan_id
        out_dir.mkdir(parents=True, exist_ok=True)

        tools_str = ",".join(t.strip().lower() for t in req.tools if t.strip())
        if not tools_str:
            raise HTTPException(status_code=400, detail="Select at least one scanner tool.")

        auth_mode = req.auth_mode if req.auth_mode in {"none", "header", "cookie", "form"} else "none"
        cmd = [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy", "Bypass",
            "-File", str(BASE_DIR / "run-scan.ps1"),
            "-Target", target,
            "-Tools", tools_str,
            "-AuthMode", auth_mode,
            "-OutputDir", str(out_dir),
        ]
        if req.passive_only:
            cmd.append("-PassiveOnly")
        if req.full_ports:
            cmd.append("-FullPorts")
        if req.open_api_file.strip():
            cmd.extend(["-OpenApiFile", req.open_api_file.strip()])
        if req.source_dir.strip():
            cmd.extend(["-SourceDir", req.source_dir.strip()])
        if req.secondary_auth_header.strip():
            cmd.extend(["-SecondaryAuthHeader", req.secondary_auth_header.strip()])
        if req.burp_proxy.strip():
            cmd.extend(["-BurpProxy", req.burp_proxy.strip()])
        if req.burp_report_file.strip():
            cmd.extend(["-BurpReportFile", req.burp_report_file.strip()])
        if req.burp_api_url.strip():
            cmd.extend(["-BurpApiUrl", req.burp_api_url.strip()])
        if req.burp_api_key.strip():
            cmd.extend(["-BurpApiKey", req.burp_api_key.strip()])
        if req.auth_header.strip():
            cmd.extend(["-AuthHeader", req.auth_header.strip()])
        if auth_mode == "form":
            if req.login_url.strip():
                cmd.extend(["-LoginUrl", req.login_url.strip()])
            if req.username.strip():
                cmd.extend(["-Username", req.username.strip()])
            if req.password:
                cmd.extend(["-Password", req.password])

        proc = subprocess.Popen(
            cmd,
            cwd=str(BASE_DIR),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

        _active_scan.update({
            "running": True,
            "scan_id": scan_id,
            "target": target,
            "pid": proc.pid,
            "started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "exit_code": None,
            "log_lines": [f"Started TriGuard-Sec ({auth_mode}) {scan_id} for target: {target}"],
            "proc": proc,
        })
        t = threading.Thread(target=_reader_thread, args=(proc, scan_id), daemon=True)
        t.start()

        return {"scan_id": scan_id, "status": "started"}


@app.post("/api/mobile/scan")
async def start_mobile_scan(
    file: UploadFile = File(...),
    mobsf_url: str = Form(""),
    mobsf_api_key: str = Form(""),
    ostorlab_api_key: str = Form(""),
) -> dict[str, Any]:
    filename = Path(file.filename or "app.apk").name
    ext = Path(filename).suffix.lower()
    if ext not in {".apk", ".aab", ".ipa"}:
        raise HTTPException(status_code=400, detail="Only .apk, .aab, or .ipa files are supported.")

    with _scan_lock:
        if _active_scan["running"]:
            raise HTTPException(status_code=409, detail="A scan is already running. Stop it first or wait.")

        safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", Path(filename).stem) or "mobile"
        scan_id = f"{datetime.now().strftime('%Y%m%d-%H%M%S')}_{safe_name}"
        out_dir = REPORTS_DIR / scan_id
        upload_dir = out_dir / "uploaded"
        upload_dir.mkdir(parents=True, exist_ok=True)
        dest_file = upload_dir / re.sub(r"[^a-zA-Z0-9._-]", "_", filename)

        with dest_file.open("wb") as f:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                f.write(chunk)

        cmd = [
            sys.executable,
            str(BASE_DIR / "modules" / "mobile_scanner.py"),
            "--file", str(dest_file),
            "--report-dir", str(out_dir),
        ]
        if mobsf_url.strip():
            cmd.extend(["--mobsf-url", mobsf_url.strip()])
        if mobsf_api_key.strip():
            cmd.extend(["--mobsf-api-key", mobsf_api_key.strip()])
        if ostorlab_api_key.strip():
            cmd.extend(["--ostorlab-api-key", ostorlab_api_key.strip()])

        proc = subprocess.Popen(
            cmd,
            cwd=str(BASE_DIR),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        _active_scan.update({
            "running": True,
            "scan_id": scan_id,
            "target": filename,
            "pid": proc.pid,
            "started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "exit_code": None,
            "log_lines": [f"Started Mobile Security Scan ({ext}) for {filename}"],
            "proc": proc,
        })
        t = threading.Thread(target=_reader_thread, args=(proc, scan_id), daemon=True)
        t.start()
        return {"scan_id": scan_id, "status": "started"}


class SingleApiRequest(BaseModel):
    method: str = "GET"
    url: str
    auth_mode: str = "none"
    auth_value: str = ""
    basic_user: str = ""
    basic_pass: str = ""
    headers_json: str = "{}"
    body: str = ""


@app.post("/api/api-scan/send-once")
def send_single_postman_request(req: SingleApiRequest) -> dict[str, Any]:
    target_u = req.url.strip()
    if not target_u:
        raise HTTPException(status_code=400, detail="Enter a full URL (e.g., https://api.example.com/v1/health).")
    if not target_u.startswith(("http://", "https://")):
        target_u = "https://" + target_u
    try:
        custom_hdrs = json.loads(req.headers_json) if req.headers_json.strip() else {}
        if not isinstance(custom_hdrs, dict):
            custom_hdrs = {}
    except Exception:
        custom_hdrs = {}

    headers = api_postman_scanner._build_auth_headers(
        req.auth_mode, req.auth_value, req.basic_user, req.basic_pass, custom_hdrs
    )
    has_auth = bool(headers.get("Authorization") or headers.get("Cookie") or headers.get("X-API-Key"))
    record, findings = api_postman_scanner._audit_single_endpoint(
        {"name": target_u, "source": "Postman Quick Send", "method": req.method.upper(), "url": target_u, "headers": {}, "body": req.body},
        headers,
        has_auth,
    )
    jwt_info = api_postman_scanner.inspect_jwt_token(headers.get("Authorization", "") or req.auth_value)
    return {"request": record, "findings": findings, "jwt_audit": jwt_info}


@app.post("/api/api-scan/start")
async def start_api_postman_scan(
    base_url: str = Form(""),
    auth_mode: str = Form("none"),
    auth_value: str = Form(""),
    basic_user: str = Form(""),
    basic_pass: str = Form(""),
    secondary_auth_header: str = Form(""),
    headers_json: str = Form("{}"),
    endpoints_json: str = Form("[]"),
    collection_file: UploadFile | None = File(None),
    openapi_file: UploadFile | None = File(None),
) -> dict[str, Any]:
    base_u = base_url.strip()
    if base_u and not base_u.startswith(("http://", "https://")):
        base_u = "https://" + base_u

    has_coll = collection_file is not None and bool(collection_file.filename)
    has_spec = openapi_file is not None and bool(openapi_file.filename)
    try:
        endpoints = json.loads(endpoints_json) if endpoints_json.strip() else []
        if not isinstance(endpoints, list):
            endpoints = []
    except Exception:
        endpoints = []
    try:
        headers = json.loads(headers_json) if headers_json.strip() else {}
        if not isinstance(headers, dict):
            headers = {}
    except Exception:
        headers = {}

    if not base_u and not has_coll and not has_spec and not endpoints:
        raise HTTPException(status_code=400, detail="Provide a Base API URL, Postman Collection JSON, OpenAPI spec, or endpoint.")

    with _scan_lock:
        if _active_scan["running"]:
            raise HTTPException(status_code=409, detail="A scan is already running. Stop it first or wait.")

        host_label = urlparse(base_u).netloc if base_u else (
            Path(collection_file.filename).stem if has_coll else Path(openapi_file.filename).stem if has_spec else "api_scan"
        )
        safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", host_label) or "api_scan"
        scan_id = f"{datetime.now().strftime('%Y%m%d-%H%M%S')}_{safe_name}"
        out_dir = REPORTS_DIR / scan_id
        upload_dir = out_dir / "uploaded"
        upload_dir.mkdir(parents=True, exist_ok=True)

        cfg_path = upload_dir / "api-job-config.json"
        cfg_path.write_text(json.dumps({"endpoints": endpoints, "headers": headers}, indent=2), encoding="utf-8")

        cmd = [
            sys.executable,
            str(BASE_DIR / "modules" / "api_postman_scanner.py"),
            "--report-dir", str(out_dir),
            "--config-json", str(cfg_path),
        ]
        if base_u:
            cmd.extend(["--base-url", base_u])

        if has_coll and collection_file is not None:
            coll_dest = upload_dir / re.sub(r"[^a-zA-Z0-9._-]", "_", Path(collection_file.filename or "collection.json").name)
            with coll_dest.open("wb") as f:
                f.write(await collection_file.read())
            cmd.extend(["--collection", str(coll_dest)])

        if has_spec and openapi_file is not None:
            spec_dest = upload_dir / re.sub(r"[^a-zA-Z0-9._-]", "_", Path(openapi_file.filename or "openapi.yaml").name)
            with spec_dest.open("wb") as f:
                f.write(await openapi_file.read())
            cmd.extend(["--openapi", str(spec_dest)])

        env = os.environ.copy()
        env["TRIGUARD_API_AUTH_MODE"] = auth_mode.strip()
        env["TRIGUARD_API_AUTH_VALUE"] = auth_value
        env["TRIGUARD_API_BASIC_USER"] = basic_user
        env["TRIGUARD_API_BASIC_PASS"] = basic_pass
        env["TRIGUARD_API_SECONDARY_AUTH"] = secondary_auth_header.strip()

        proc = subprocess.Popen(
            cmd,
            cwd=str(BASE_DIR),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        _active_scan.update({
            "running": True,
            "scan_id": scan_id,
            "target": base_u or host_label,
            "pid": proc.pid,
            "started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "exit_code": None,
            "log_lines": [f"Started Postman & API Security Scan for {base_u or host_label}"],
            "proc": proc,
        })
        t = threading.Thread(target=_reader_thread, args=(proc, scan_id), daemon=True)
        t.start()
        return {"scan_id": scan_id, "status": "started"}


@app.post("/api/thickclient/scan")
async def start_thickclient_scan(
    file: UploadFile = File(...),
) -> dict[str, Any]:
    filename = Path(file.filename or "app.exe").name
    ext = Path(filename).suffix.lower()
    if ext not in {".exe", ".dll", ".msi", ".zip"}:
        raise HTTPException(status_code=400, detail="Only .exe, .dll, .msi, or .zip files are supported.")

    with _scan_lock:
        if _active_scan["running"]:
            raise HTTPException(status_code=409, detail="A scan is already running. Stop it first or wait.")

        safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", Path(filename).stem) or "thickclient"
        scan_id = f"{datetime.now().strftime('%Y%m%d-%H%M%S')}_{safe_name}"
        out_dir = REPORTS_DIR / scan_id
        upload_dir = out_dir / "uploaded"
        upload_dir.mkdir(parents=True, exist_ok=True)
        dest_file = upload_dir / re.sub(r"[^a-zA-Z0-9._-]", "_", filename)

        with dest_file.open("wb") as f:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                f.write(chunk)

        cmd = [
            sys.executable,
            str(BASE_DIR / "modules" / "thickclient_scanner.py"),
            "--file", str(dest_file),
            "--report-dir", str(out_dir),
        ]
        proc = subprocess.Popen(
            cmd,
            cwd=str(BASE_DIR),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        _active_scan.update({
            "running": True,
            "scan_id": scan_id,
            "target": filename,
            "pid": proc.pid,
            "started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "exit_code": None,
            "log_lines": [f"Started Thick-Client Security Scan ({ext}) for {filename}"],
            "proc": proc,
        })
        t = threading.Thread(target=_reader_thread, args=(proc, scan_id), daemon=True)
        t.start()
        return {"scan_id": scan_id, "status": "started"}
def stop_scan() -> dict[str, Any]:
    with _scan_lock:
        proc = _active_scan.get("proc")
        if not _active_scan["running"] or proc is None:
            return {"status": "not_running"}
        try:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, check=False)
            _active_scan["log_lines"].append("--- Scan stopped by user ---")
        finally:
            _active_scan["running"] = False
            _active_scan["proc"] = None
        return {"status": "stopped"}


@app.get("/api/scans")
def list_scans() -> list[dict[str, Any]]:
    scans: list[dict[str, Any]] = []
    for entry in sorted(REPORTS_DIR.iterdir(), key=lambda p: p.name, reverse=True):
        if not entry.is_dir():
            continue
        meta_file = entry / "scan-meta.json"
        meta: dict[str, Any] = {}
        if meta_file.exists():
            try:
                meta = json.loads(meta_file.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                pass
        docx_files = sorted(f.name for f in entry.glob("*.docx"))
        stype = meta.get("scan_type") or (
            "api" if (entry / "api-report.json").exists()
            else (
                "thickclient" if (entry / "thickclient-report.json").exists()
                else ("mobile" if (entry / "mobile-report.json").exists() else "web")
            )
        )
        scans.append({
            "scan_id": entry.name,
            "scan_type": stype,
            "target_host": meta.get("target_host") or (entry.name.split("_", 1)[1] if "_" in entry.name else entry.name),
            "target_input": meta.get("target_input") or meta.get("base_url") or meta.get("target_host") or "",
            "base_url": meta.get("base_url") or "",
            "timestamp": meta.get("timestamp") or entry.name.split("_")[0],
            "auth_mode": meta.get("auth_mode", "none"),
            "docx_count": len(docx_files),
        })
    return scans


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: str) -> dict[str, str]:
    scan_dir = _safe_scan_dir(scan_id)
    with _scan_lock:
        if _active_scan["running"] and _active_scan["scan_id"] == scan_id:
            raise HTTPException(status_code=409, detail="Cannot delete a scan while it is running. Stop it first.")
    shutil.rmtree(scan_dir)
    return {"status": "deleted", "scan_id": scan_id}


@app.get("/api/scans/{scan_id}")
def get_scan_details(scan_id: str) -> dict[str, Any]:
    scan_dir = _safe_scan_dir(scan_id)
    summary_file = scan_dir / "parsed-summary.json"
    if summary_file.exists():
        try:
            data = json.loads(summary_file.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            data = report_builder.collect_scan_data(scan_dir)
    else:
        data = report_builder.collect_scan_data(scan_dir)

    if "unified_findings" not in data:
        data["unified_findings"] = report_builder._build_unified(data)

    data["docx_files"] = sorted(f.name for f in scan_dir.glob("*.docx"))
    data["pdf_files"] = sorted(f.name for f in scan_dir.glob("*.pdf"))
    return data


@app.post("/api/scans/{scan_id}/rebuild-docx")
def rebuild_docx(scan_id: str) -> dict[str, Any]:
    scan_dir = _safe_scan_dir(scan_id)
    if (scan_dir / "api-report.json").exists():
        files = report_builder.generate_api_docx(scan_dir)
    elif (scan_dir / "thickclient-report.json").exists():
        files = report_builder.generate_thickclient_docx(scan_dir)
    elif (scan_dir / "mobile-report.json").exists():
        files = report_builder.generate_mobile_docx(scan_dir)
    else:
        files = report_builder.generate_all_docx(scan_dir)
    return {"generated": files}


@app.get("/api/scans/{scan_id}/download/{filename}")
def download_file(scan_id: str, filename: str) -> FileResponse:
    scan_dir = _safe_scan_dir(scan_id)
    if not re.match(r"^[a-zA-Z0-9._-]+$", filename):
        raise HTTPException(status_code=400, detail="Invalid filename")
    fpath = (scan_dir / filename).resolve()
    if fpath.parent != scan_dir.resolve() or not fpath.is_file():
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(path=fpath, filename=filename)


@app.get("/api/scans/{scan_id}/screenshots/{filename}")
def get_screenshot(scan_id: str, filename: str) -> FileResponse:
    scan_dir = _safe_scan_dir(scan_id)
    if not re.match(r"^[a-zA-Z0-9._-]+\.png$", filename):
        raise HTTPException(status_code=400, detail="Invalid screenshot filename")
    fpath = (scan_dir / "screenshots" / filename).resolve()
    if not fpath.is_file():
        raise HTTPException(status_code=404, detail="Screenshot not found")
    return FileResponse(path=fpath, media_type="image/png")


_CVE_CACHE: dict[str, Any] = {"fetched_at": 0.0, "kev_list": [], "kev_map": {}}

CWE_DEFENSE_HINTS: dict[str, str] = {
    "CWE-79": "Improper Neutralization of Input During Web Page Generation (XSS): Apply context-aware output encoding, enforce strict Content-Security-Policy (CSP), and sanitize HTML.",
    "CWE-89": "Improper Neutralization of Special Elements in SQL Commands (SQLi): Replace string concatenation with parameterized queries / prepared statements and least-privilege DB accounts.",
    "CWE-78": "OS Command Injection: Avoid shell execution APIs with untrusted input; use parameterized process APIs and strict allowlists.",
    "CWE-22": "Path Traversal: Canonicalize file paths and enforce containment within an allowlisted base directory.",
    "CWE-287": "Improper Authentication: Enforce MFA, signed/expiring session tokens, server-side authorization checks, and eliminate bypassable auth paths.",
    "CWE-522": "Insufficiently Protected Credentials: Remove hard-coded/default credentials and store secrets in a vault/environment secret manager.",
    "CWE-502": "Deserialization of Untrusted Data: Avoid unsafe binary/object deserializers on untrusted input; use strict JSON schemas instead.",
    "CWE-918": "Server-Side Request Forgery (SSRF): Restrict outbound server requests via explicit domain/IP allowlists and block access to cloud metadata IPs.",
    "CWE-94": "Improper Control of Generation of Code: Eliminate dynamic eval/code-execution of user-supplied strings.",
    "CWE-787": "Out-of-bounds Write / Memory Corruption: Upgrade to patched vendor binaries and enable ASLR, DEP/NX, CFG, and stack cookies.",
    "CWE-416": "Use After Free: Upgrade affected runtime/binaries to patched vendor releases and verify compiler memory mitigations.",
}


def _load_kev_cache() -> dict[str, Any]:
    now = time.time()
    if _CVE_CACHE["kev_list"] and (now - _CVE_CACHE["fetched_at"] < 1800):
        return _CVE_CACHE
    try:
        with httpx.Client(timeout=10.0) as client:
            r = client.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
            r.raise_for_status()
            vulns = r.json().get("vulnerabilities", [])
        sorted_v = sorted(vulns, key=lambda x: str(x.get("dateAdded", "")), reverse=True)
        kev_map = {str(v.get("cveID", "")).upper(): v for v in sorted_v if v.get("cveID")}
        _CVE_CACHE.update({"fetched_at": now, "kev_list": sorted_v[:20], "kev_map": kev_map})
    except Exception:
        pass
    return _CVE_CACHE


@app.get("/api/cve/feed")
def get_cve_feed() -> dict[str, Any]:
    cache = _load_kev_cache()
    items = [
        {
            "cve_id": v.get("cveID", ""),
            "vendor": v.get("vendorProject", ""),
            "product": v.get("product", ""),
            "title": v.get("vulnerabilityName", ""),
            "date_added": v.get("dateAdded", ""),
            "required_action": v.get("requiredAction", ""),
            "cwes": v.get("cwes", []),
        }
        for v in cache.get("kev_list", [])
    ]
    return {"latest_cves": items, "source": "CISA KEV"}


@app.get("/api/cve/lookup/{cve_id}")
def lookup_cve_advisory(cve_id: str) -> dict[str, Any]:
    cid = cve_id.strip().upper()
    if not re.match(r"^CVE-\d{4}-\d{4,}$", cid):
        raise HTTPException(status_code=400, detail="Enter a valid CVE ID like CVE-2024-3094.")

    cache = _load_kev_cache()
    kev = cache.get("kev_map", {}).get(cid)
    nvd_cve: dict[str, Any] = {}
    mitre_cve: dict[str, Any] = {}
    hdrs = {"User-Agent": "TriGuard-Sec/1.0"}
    try:
        with httpx.Client(timeout=8.0, headers=hdrs) as client:
            resp = client.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cveId": cid})
            if resp.status_code == 200:
                vulns = resp.json().get("vulnerabilities") or []
                if vulns:
                    nvd_cve = vulns[0].get("cve") or {}
    except Exception:
        pass

    if not nvd_cve:
        try:
            with httpx.Client(timeout=8.0, headers=hdrs) as client:
                mr = client.get(f"https://cveawg.mitre.org/api/cve/{cid}")
                if mr.status_code == 200:
                    mitre_cve = mr.json()
        except Exception:
            pass

    if not nvd_cve and not mitre_cve and not kev:
        raise HTTPException(status_code=404, detail=f"{cid} not found in NVD, MITRE CVE, or CISA KEV.")

    cna = (mitre_cve.get("containers") or {}).get("cna") or {}

    # Description / Root cause
    desc = ""
    for d in (nvd_cve.get("descriptions") or cna.get("descriptions") or []):
        if str(d.get("lang", "")).startswith("en"):
            desc = d.get("value", "")
            break
    if not desc and kev:
        desc = kev.get("shortDescription", "")

    # CVSS score & severity
    cvss_score = None
    severity = "UNKNOWN"
    cvss_vector = ""
    metrics = nvd_cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        mlist = metrics.get(key) or []
        if mlist:
            cdata = mlist[0].get("cvssData") or {}
            cvss_score = cdata.get("baseScore")
            severity = str(mlist[0].get("baseSeverity") or cdata.get("baseSeverity") or "UNKNOWN").upper()
            cvss_vector = str(cdata.get("vectorString", ""))
            break
    if cvss_score is None and cna.get("metrics"):
        for cm in cna.get("metrics") or []:
            for mk in ("cvssV3_1", "cvssV3_0", "cvssV4_0"):
                if mk in cm:
                    cdata = cm[mk]
                    cvss_score = cdata.get("baseScore")
                    severity = str(cdata.get("baseSeverity") or "UNKNOWN").upper()
                    cvss_vector = str(cdata.get("vectorString", ""))
                    break
            if cvss_score is not None:
                break

    # CWEs
    cwes: list[str] = []
    for w in nvd_cve.get("weaknesses") or []:
        for wd in w.get("description") or []:
            val = str(wd.get("value", ""))
            if val.startswith("CWE-") and val not in cwes:
                cwes.append(val)
    for pt in cna.get("problemTypes") or []:
        for pd in pt.get("descriptions") or []:
            cid_w = str(pd.get("cweId") or "")
            if cid_w.startswith("CWE-") and cid_w not in cwes:
                cwes.append(cid_w)
    if kev:
        for kc in kev.get("cwes") or []:
            if kc not in cwes:
                cwes.append(kc)

    cwe_guidance = [f"{c}: {CWE_DEFENSE_HINTS[c]}" for c in cwes if c in CWE_DEFENSE_HINTS]
    refs = [r.get("url") for r in (nvd_cve.get("references") or cna.get("references") or []) if r.get("url")][:6]
    if kev and kev.get("notes") and kev["notes"] not in refs:
        refs.insert(0, kev["notes"])

    remediation_steps = [
        "Asset & Version Check: Verify whether any host or application in your Software & Versions inventory runs the affected component described above.",
        f"Apply Vendor Patch: {(kev or {}).get('requiredAction') or 'Upgrade to the fixed vendor release referenced in the official advisories below.'}",
        "Validate Remediation Safely: Re-run a passive version/Nuclei/header verification scan after patching to confirm the vulnerable version is no longer exposed.",
        "Defense-in-Depth: Restrict network exposure via firewall/WAF rules, enforce least-privilege access, and monitor logs for anomalous requests.",
    ]

    pub_date = (nvd_cve.get("published") or (mitre_cve.get("cveMetadata") or {}).get("datePublished") or "")[:10] or (kev or {}).get("dateAdded", "-")
    return {
        "cve_id": cid,
        "published": pub_date,
        "severity": severity,
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "cwes": cwes,
        "root_cause": desc,
        "cwe_guidance": cwe_guidance,
        "in_cisa_kev": bool(kev),
        "kev_due_date": (kev or {}).get("dueDate", ""),
        "vendor_product": f"{(kev or {}).get('vendorProject', '')} {(kev or {}).get('product', '')}".strip(),
        "remediation_steps": remediation_steps,
        "references": refs,
    }


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("SCANNER_UI_PORT", "8787"))
    uvicorn.run(app, host="127.0.0.1", port=port)
