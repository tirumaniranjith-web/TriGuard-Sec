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
import psutil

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
    "paused": False,
    "scan_id": "",
    "scan_type": "web",
    "target": "",
    "stage": "Idle",
    "error": "",
    "pid": None,
    "started_at": "",
    "exit_code": None,
    "stopped_by_user": False,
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


_STAGE_RE = re.compile(r"^\s*(?:\[\d+/\d+\].+|===\s*.+?\s*===|Stage:\s*.+)$", re.IGNORECASE)
_ERR_RE = re.compile(r"\b(traceback|fatal|exception|critical error|failed to|permission denied|access is denied|command not found|unhandled|timed out)\b", re.IGNORECASE)


def _write_scan_status(scan_dir: Path, **updates: Any) -> dict[str, Any]:
    st_file = scan_dir / "scan-status.json"
    cur: dict[str, Any] = {}
    if st_file.exists():
        try:
            cur = json.loads(st_file.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            cur = {}
    cur.update(updates)
    cur["updated_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    tmp_file = scan_dir / "scan-status.json.tmp"
    tmp_file.write_text(json.dumps(cur, indent=2), encoding="utf-8")
    tmp_file.replace(st_file)
    return cur


def _write_scan_request(scan_dir: Path, payload: dict[str, Any]) -> None:
    try:
        (scan_dir / "scan-request.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    except Exception:
        pass


def _read_scan_status(scan_dir: Path, docx_count: int = 0) -> dict[str, Any]:
    scan_id = scan_dir.name
    with _scan_lock:
        if _active_scan["running"] and _active_scan["scan_id"] == scan_id:
            return {
                "status": "paused" if _active_scan.get("paused") else "running",
                "stage": _active_scan.get("stage") or "Running...",
                "error": _active_scan.get("error") or "",
                "started_at": _active_scan.get("started_at") or "",
                "finished_at": "",
                "exit_code": None,
            }

    st_file = scan_dir / "scan-status.json"
    if st_file.exists():
        try:
            st = json.loads(st_file.read_text(encoding="utf-8", errors="replace"))
            raw_status = str(st.get("status") or "").lower()
            if raw_status in {"running", "paused"}:
                st["status"] = "incomplete"
                if not st.get("error"):
                    st["error"] = "Scan process stopped or server restarted before completion. Partial results (if any) are shown below."
            return {
                "status": st.get("status") or "incomplete",
                "stage": st.get("stage") or "-",
                "error": st.get("error") or "",
                "started_at": st.get("started_at") or "",
                "finished_at": st.get("finished_at") or "",
                "exit_code": st.get("exit_code"),
            }
        except Exception:
            pass

    # Infer status for legacy scans created before scan-status.json existed
    has_done_artifacts = (
        (scan_dir / "parsed-summary.json").exists()
        or (scan_dir / "api-report.json").exists()
        or (scan_dir / "mobile-report.json").exists()
        or (scan_dir / "thickclient-report.json").exists()
        or docx_count > 0
    )
    return {
        "status": "completed" if has_done_artifacts else "incomplete",
        "stage": "Scan Complete" if has_done_artifacts else "Incomplete (no final summary)",
        "error": "" if has_done_artifacts else "No final report artifacts found for this scan.",
        "started_at": "",
        "finished_at": "",
        "exit_code": 0 if has_done_artifacts else None,
    }


def _launch_scan_subprocess(
    cmd: list[str],
    out_dir: Path,
    scan_id: str,
    scan_type: str,
    target_label: str,
    initial_log: str,
    env: dict[str, str] | None = None,
) -> None:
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
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    _write_scan_status(
        out_dir,
        status="running",
        scan_type=scan_type,
        target=target_label,
        stage="Starting...",
        error="",
        started_at=now_str,
        finished_at="",
        exit_code=None,
    )
    _active_scan.update({
        "running": True,
        "paused": False,
        "scan_id": scan_id,
        "scan_type": scan_type,
        "target": target_label,
        "stage": "Starting...",
        "error": "",
        "pid": proc.pid,
        "started_at": now_str,
        "exit_code": None,
        "stopped_by_user": False,
        "log_lines": [initial_log],
        "proc": proc,
    })
    t = threading.Thread(target=_reader_thread, args=(proc, scan_id, out_dir), daemon=True)
    t.start()


def _reader_thread(proc: subprocess.Popen[str], scan_id: str, scan_dir: Path) -> None:
    log_path = scan_dir / "scan-log.txt"
    last_stage = "Running..."
    err_lines: list[str] = []
    try:
        with log_path.open("a", encoding="utf-8", errors="replace") as lf:
            assert proc.stdout is not None
            for line in proc.stdout:
                clean = line.rstrip("\r\n")
                lf.write(clean + "\n")
                lf.flush()
                stage_changed = False
                if _STAGE_RE.match(clean):
                    last_stage = clean.strip()
                    stage_changed = True
                elif _ERR_RE.search(clean) and "0 error" not in clean.lower():
                    err_lines.append(clean.strip()[:260])
                    err_lines = err_lines[-5:]

                with _scan_lock:
                    _active_scan["log_lines"].append(clean)
                    if len(_active_scan["log_lines"]) > 700:
                        _active_scan["log_lines"] = _active_scan["log_lines"][-700:]
                    if stage_changed:
                        _active_scan["stage"] = last_stage
                    if err_lines:
                        _active_scan["error"] = " | ".join(err_lines[-2:])

                if stage_changed:
                    _write_scan_status(scan_dir, stage=last_stage, error=(" | ".join(err_lines[-2:]) if err_lines else ""))
    finally:
        code = proc.wait()
        finished_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with _scan_lock:
            was_stopped = bool(_active_scan.get("stopped_by_user"))
            final_status = "stopped" if was_stopped else ("completed" if code == 0 else "failed")
            err_msg = ""
            if final_status == "failed":
                err_msg = " | ".join(err_lines[-3:]) if err_lines else f"Scanner process exited with non-zero code {code}."
            elif final_status == "stopped":
                err_msg = "Scan stopped by user before completion."
            _active_scan["running"] = False
            _active_scan["paused"] = False
            _active_scan["exit_code"] = code
            _active_scan["proc"] = None
            _active_scan["stage"] = "Completed" if final_status == "completed" else (f"Stopped ({last_stage})" if was_stopped else f"Failed ({last_stage})")
            _active_scan["error"] = err_msg

        _write_scan_status(
            scan_dir,
            status=final_status,
            stage=_active_scan["stage"],
            error=err_msg,
            exit_code=code,
            finished_at=finished_str,
        )


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    return HTMLResponse((UI_DIR / "index.html").read_text(encoding="utf-8"))


@app.get("/api/status")
def get_status() -> dict[str, Any]:
    with _scan_lock:
        return {
            "running": _active_scan["running"],
            "paused": _active_scan["paused"],
            "scan_id": _active_scan["scan_id"],
            "scan_type": _active_scan["scan_type"],
            "target": _active_scan["target"],
            "stage": _active_scan["stage"],
            "error": _active_scan["error"],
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

        _write_scan_request(out_dir, {
            "scan_type": "web",
            "target": target,
            "tools": [t.strip().lower() for t in req.tools if t.strip()],
            "passive_only": bool(req.passive_only),
            "full_ports": bool(req.full_ports),
            "open_api_file": req.open_api_file.strip(),
            "source_dir": req.source_dir.strip(),
            "burp_proxy": req.burp_proxy.strip(),
            "burp_report_file": req.burp_report_file.strip(),
            "burp_api_url": req.burp_api_url.strip(),
            "auth_mode": auth_mode,
            "login_url": req.login_url.strip(),
            "has_secret_auth": bool(req.auth_header.strip() or req.password or req.secondary_auth_header.strip() or req.burp_api_key.strip()),
        })
        _launch_scan_subprocess(
            cmd,
            out_dir,
            scan_id,
            "web",
            target,
            f"Started TriGuard-Sec ({auth_mode}) {scan_id} for target: {target}",
        )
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

        _write_scan_request(out_dir, {
            "scan_type": "mobile",
            "target": filename,
            "uploaded_file": str(dest_file),
            "mobsf_url": mobsf_url.strip(),
            "has_secret_auth": bool(mobsf_api_key.strip() or ostorlab_api_key.strip()),
        })
        _launch_scan_subprocess(
            cmd,
            out_dir,
            scan_id,
            "mobile",
            filename,
            f"Started Mobile Security Scan ({ext}) for {filename}",
        )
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

        _write_scan_request(out_dir, {
            "scan_type": "api",
            "target": base_u or host_label,
            "base_url": base_u,
            "config_json": str(cfg_path),
            "collection_file": str(coll_dest) if has_coll and collection_file is not None else "",
            "openapi_file": str(spec_dest) if has_spec and openapi_file is not None else "",
            "auth_mode": auth_mode.strip(),
            "has_secret_auth": bool(auth_value or basic_pass or secondary_auth_header.strip()),
        })
        _launch_scan_subprocess(
            cmd,
            out_dir,
            scan_id,
            "api",
            base_u or host_label,
            f"Started Postman & API Security Scan for {base_u or host_label}",
            env=env,
        )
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
        _write_scan_request(out_dir, {
            "scan_type": "thickclient",
            "target": filename,
            "uploaded_file": str(dest_file),
        })
        _launch_scan_subprocess(
            cmd,
            out_dir,
            scan_id,
            "thickclient",
            filename,
            f"Started Thick-Client Security Scan ({ext}) for {filename}",
        )
        return {"scan_id": scan_id, "status": "started"}


def _set_process_tree_paused(pid: int, pause: bool) -> int:
    affected = 0
    try:
        parent = psutil.Process(pid)
        procs = [parent] + parent.children(recursive=True)
        # Suspend children before parent; resume parent before children
        ordered = list(reversed(procs)) if pause else procs
        for p in ordered:
            try:
                if pause:
                    p.suspend()
                else:
                    p.resume()
                affected += 1
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    return affected


@app.post("/api/scans/pause")
def pause_scan() -> dict[str, Any]:
    with _scan_lock:
        proc = _active_scan.get("proc")
        if not _active_scan["running"] or proc is None:
            raise HTTPException(status_code=400, detail="No active scan running to pause.")
        if _active_scan.get("paused"):
            return {"status": "paused"}
        cnt = _set_process_tree_paused(proc.pid, pause=True)
        _active_scan["paused"] = True
        _active_scan["log_lines"].append(f"--- Scan paused by user ({cnt} process(es) suspended) ---")
        scan_dir = REPORTS_DIR / _active_scan["scan_id"]
        if scan_dir.exists():
            _write_scan_status(scan_dir, status="paused")
        return {"status": "paused", "processes": cnt}


@app.post("/api/scans/resume")
def resume_scan() -> dict[str, Any]:
    with _scan_lock:
        proc = _active_scan.get("proc")
        if not _active_scan["running"] or proc is None:
            raise HTTPException(status_code=400, detail="No active scan running to resume.")
        if not _active_scan.get("paused"):
            return {"status": "running"}
        cnt = _set_process_tree_paused(proc.pid, pause=False)
        _active_scan["paused"] = False
        _active_scan["log_lines"].append(f"--- Scan resumed by user ({cnt} process(es) resumed) ---")
        scan_dir = REPORTS_DIR / _active_scan["scan_id"]
        if scan_dir.exists():
            _write_scan_status(scan_dir, status="running")
        return {"status": "running", "processes": cnt}


@app.post("/api/scans/stop")
def stop_scan() -> dict[str, Any]:
    with _scan_lock:
        proc = _active_scan.get("proc")
        if not _active_scan["running"] or proc is None:
            return {"status": "not_running"}
        _active_scan["stopped_by_user"] = True
        if _active_scan.get("paused"):
            _set_process_tree_paused(proc.pid, pause=False)
            _active_scan["paused"] = False
        try:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, check=False)
            _active_scan["log_lines"].append("--- Scan stopped by user ---")
        finally:
            _active_scan["running"] = False
            _active_scan["proc"] = None
            scan_dir = REPORTS_DIR / _active_scan["scan_id"]
            if scan_dir.exists():
                _write_scan_status(scan_dir, status="stopped", error="Scan stopped by user before completion.", finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        return {"status": "stopped"}


@app.post("/api/scans/{scan_id}/rerun")
def rerun_scan(scan_id: str) -> dict[str, Any]:
    src_dir = _safe_scan_dir(scan_id)
    with _scan_lock:
        if _active_scan["running"]:
            raise HTTPException(status_code=409, detail="A scan is already running. Stop or pause it first.")

        req_file = src_dir / "scan-request.json"
        req_cfg: dict[str, Any] = {}
        if req_file.exists():
            try:
                req_cfg = json.loads(req_file.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                req_cfg = {}

        meta_file = src_dir / "scan-meta.json"
        meta: dict[str, Any] = {}
        if meta_file.exists():
            try:
                meta = json.loads(meta_file.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                meta = {}

        stype = req_cfg.get("scan_type") or meta.get("scan_type") or (
            "api" if (src_dir / "api-report.json").exists()
            else ("thickclient" if (src_dir / "thickclient-report.json").exists()
                  else ("mobile" if (src_dir / "mobile-report.json").exists() else "web"))
        )

        safe_stem = re.sub(r"[^a-zA-Z0-9._-]", "_", src_dir.name.split("_", 1)[1] if "_" in src_dir.name else src_dir.name) or stype
        new_scan_id = f"{datetime.now().strftime('%Y%m%d-%H%M%S')}_{safe_stem}"
        out_dir = REPORTS_DIR / new_scan_id
        out_dir.mkdir(parents=True, exist_ok=True)

        if stype == "mobile":
            up_file = Path(req_cfg.get("uploaded_file", "")) if req_cfg.get("uploaded_file") else None
            if not up_file or not up_file.exists():
                candidates = list((src_dir / "uploaded").glob("*")) if (src_dir / "uploaded").exists() else []
                up_file = candidates[0] if candidates else None
            if not up_file or not up_file.exists():
                raise HTTPException(status_code=400, detail="Original APK/IPA file is no longer in uploaded/ folder; upload again to scan.")
            dest_up = out_dir / "uploaded" / up_file.name
            dest_up.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(up_file, dest_up)
            cmd = [sys.executable, str(BASE_DIR / "modules" / "mobile_scanner.py"), "--file", str(dest_up), "--report-dir", str(out_dir)]
            if req_cfg.get("mobsf_url"):
                cmd.extend(["--mobsf-url", req_cfg["mobsf_url"]])
            target_label = up_file.name
            _write_scan_request(out_dir, {**req_cfg, "scan_type": "mobile", "target": target_label, "uploaded_file": str(dest_up)})
            _launch_scan_subprocess(cmd, out_dir, new_scan_id, "mobile", target_label, f"Rerunning Mobile Scan {scan_id} -> {new_scan_id}")
            return {"scan_id": new_scan_id, "status": "started"}

        if stype == "thickclient":
            up_file = Path(req_cfg.get("uploaded_file", "")) if req_cfg.get("uploaded_file") else None
            if not up_file or not up_file.exists():
                candidates = list((src_dir / "uploaded").glob("*")) if (src_dir / "uploaded").exists() else []
                up_file = candidates[0] if candidates else None
            if not up_file or not up_file.exists():
                raise HTTPException(status_code=400, detail="Original binary/ZIP file is no longer in uploaded/ folder; upload again to scan.")
            dest_up = out_dir / "uploaded" / up_file.name
            dest_up.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(up_file, dest_up)
            cmd = [sys.executable, str(BASE_DIR / "modules" / "thickclient_scanner.py"), "--file", str(dest_up), "--report-dir", str(out_dir)]
            target_label = up_file.name
            _write_scan_request(out_dir, {**req_cfg, "scan_type": "thickclient", "target": target_label, "uploaded_file": str(dest_up)})
            _launch_scan_subprocess(cmd, out_dir, new_scan_id, "thickclient", target_label, f"Rerunning Thick-Client Scan {scan_id} -> {new_scan_id}")
            return {"scan_id": new_scan_id, "status": "started"}

        if stype == "api":
            base_u = req_cfg.get("base_url") or meta.get("base_url") or ""
            cmd = [sys.executable, str(BASE_DIR / "modules" / "api_postman_scanner.py"), "--report-dir", str(out_dir)]
            if base_u:
                cmd.extend(["--base-url", base_u])
            upload_dest = out_dir / "uploaded"
            upload_dest.mkdir(parents=True, exist_ok=True)
            new_cfg = dict(req_cfg)
            for key, flag in (("config_json", "--config-json"), ("collection_file", "--collection"), ("openapi_file", "--openapi")):
                src_p = Path(req_cfg.get(key, "")) if req_cfg.get(key) else None
                if src_p and src_p.exists():
                    cp = upload_dest / src_p.name
                    shutil.copy2(src_p, cp)
                    cmd.extend([flag, str(cp)])
                    new_cfg[key] = str(cp)
            target_label = base_u or safe_stem
            _write_scan_request(out_dir, {**new_cfg, "scan_type": "api", "target": target_label})
            _launch_scan_subprocess(cmd, out_dir, new_scan_id, "api", target_label, f"Rerunning API Scan {scan_id} -> {new_scan_id}")
            return {"scan_id": new_scan_id, "status": "started"}

        # Web scan rerun
        target = (req_cfg.get("target") or meta.get("target_input") or meta.get("base_url") or meta.get("target_host") or safe_stem).strip()
        tools = req_cfg.get("tools") or meta.get("tools") or ScanRequest.model_fields["tools"].default
        tools_str = ",".join(tools) if isinstance(tools, list) else str(tools)
        passive_only = bool(req_cfg.get("passive_only", meta.get("passive_only", True)))
        full_ports = bool(req_cfg.get("full_ports", meta.get("full_ports", False)))
        cmd = [
            "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
            "-File", str(BASE_DIR / "run-scan.ps1"),
            "-Target", target, "-Tools", tools_str,
            "-AuthMode", "none", "-OutputDir", str(out_dir),
        ]
        if passive_only:
            cmd.append("-PassiveOnly")
        if full_ports:
            cmd.append("-FullPorts")
        for key, flag in (("open_api_file", "-OpenApiFile"), ("source_dir", "-SourceDir"), ("burp_proxy", "-BurpProxy"), ("burp_report_file", "-BurpReportFile"), ("burp_api_url", "-BurpApiUrl")):
            if str(req_cfg.get(key, "")).strip():
                cmd.extend([flag, str(req_cfg[key]).strip()])
        _write_scan_request(out_dir, {**req_cfg, "scan_type": "web", "target": target, "tools": tools, "passive_only": passive_only, "full_ports": full_ports})
        note = " (non-secret rerun; re-enter greybox credentials if authenticated testing is needed)" if req_cfg.get("has_secret_auth") else ""
        _launch_scan_subprocess(cmd, out_dir, new_scan_id, "web", target, f"Rerunning Web Scan {scan_id} -> {new_scan_id} for {target}{note}")
        return {"scan_id": new_scan_id, "status": "started"}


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
        st_info = _read_scan_status(entry, docx_count=len(docx_files))
        scans.append({
            "scan_id": entry.name,
            "scan_type": stype,
            "target_host": meta.get("target_host") or (entry.name.split("_", 1)[1] if "_" in entry.name else entry.name),
            "target_input": meta.get("target_input") or meta.get("base_url") or meta.get("target_host") or "",
            "base_url": meta.get("base_url") or "",
            "timestamp": meta.get("timestamp") or entry.name.split("_")[0],
            "auth_mode": meta.get("auth_mode", "none"),
            "docx_count": len(docx_files),
            "exec_status": st_info["status"],
            "stage": st_info["stage"],
            "error": st_info["error"],
            "exit_code": st_info["exit_code"],
            "finished_at": st_info["finished_at"],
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

    # Normalize legacy parsed-summary.json fields so older scans render safely
    if not data.get("scan_type"):
        data["scan_type"] = (
            "api" if data.get("api_scan")
            else ("mobile" if data.get("mobile")
                  else ("thickclient" if data.get("thickclient") else "web"))
        )
    if data["scan_type"] == "web":
        nmap_obj = data.get("nmap") or {}
        if not isinstance(nmap_obj, dict):
            nmap_obj = {}
        nmap_obj.setdefault("ports", [])
        nmap_obj.setdefault("ciphers", [])
        nmap_obj.setdefault("certs", [])
        nmap_obj.setdefault("http_methods", [])
        nmap_obj.setdefault("server_headers", [])
        nmap_obj.setdefault("tls_warnings", [])
        data["nmap"] = nmap_obj

        ffuf_obj = data.get("ffuf") or {}
        if not isinstance(ffuf_obj, dict):
            ffuf_obj = {}
        ffuf_obj.setdefault("items", [])
        ffuf_obj.setdefault("admin_hits", [])
        ffuf_obj.setdefault("noise_filtered", 0)
        ffuf_obj.setdefault("status_counts", {})
        data["ffuf"] = ffuf_obj

        for k in ("nuclei", "zap", "wapiti", "burp", "nikto", "offat", "software_inventory", "dalfox", "arjun", "gitleaks", "semgrep", "trivy", "idor"):
            if not isinstance(data.get(k), list):
                data[k] = []
        if not isinstance(data.get("web_audit"), dict):
            data["web_audit"] = {}

    docx_list = sorted(f.name for f in scan_dir.glob("*.docx"))
    data["docx_files"] = docx_list
    data["pdf_files"] = sorted(f.name for f in scan_dir.glob("*.pdf"))
    data["scan_status"] = _read_scan_status(scan_dir, docx_count=len(docx_list))

    # Provide saved scan log tail for historical/failed/incomplete inspection
    log_tail: list[str] = []
    with _scan_lock:
        if _active_scan["running"] and _active_scan["scan_id"] == scan_id:
            log_tail = _active_scan["log_lines"][-350:]
    if not log_tail and (scan_dir / "scan-log.txt").exists():
        try:
            log_tail = (scan_dir / "scan-log.txt").read_text(encoding="utf-8", errors="replace").splitlines()[-350:]
        except Exception:
            log_tail = []
    data["scan_log_tail"] = log_tail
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


@app.post("/api/scans/{scan_id}/certin-report")
def generate_certin_report(scan_id: str) -> dict[str, Any]:
    scan_dir = _safe_scan_dir(scan_id)
    fname = report_builder.generate_certin_docx(scan_dir)
    return {"filename": fname, "download_url": f"/api/scans/{scan_id}/download/{fname}"}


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
