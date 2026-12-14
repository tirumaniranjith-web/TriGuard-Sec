"""
Unified Mobile Application Security Scanner for RK-webappscan.
Supports Android (.apk / .aab) and iOS (.ipa) files using:
  1. Official MobSF REST API (if local/remote MobSF server + API key provided)
  2. Native Windows Static Pipeline (zero Docker required):
     - Android: Androguard/pyaxmlparser (Manifest, Certs, Permissions, Exported Components)
                + JADX decompiler + MobSFScan SAST + APKLeaks + Deep Secret/API/WebView checks
     - iOS:     IPA unzip + Info.plist / ATS / URL Schemes / Provisioning
                + MobSFScan (iOS) + Binary Strings Secrets & API Endpoint Extraction
  3. Ostorlab CLI (oxo) when Ostorlab API key or Docker runner is configured.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import requests

BASE_DIR = Path(__file__).resolve().parent.parent
TOOLS_DIR = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "SecurityTools"
PY_SCRIPTS = Path(os.environ.get("APPDATA", "")) / "Python" / "Python314" / "Scripts"

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("Google / Firebase API Key", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")),
    ("Firebase URL", re.compile(r"(https://[a-zA-Z0-9-]+\.firebaseio\.com[^\s'\"<>]*)")),
    ("Stripe Live Secret Key", re.compile(r"\b([sr]k_live_[0-9a-zA-Z]{24,})\b")),
    ("GitHub Token", re.compile(r"\b(gh[pousr]_[0-9A-Za-z]{36})\b")),
    ("Private Key Material", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")),
    ("Database Connection String", re.compile(r"\b((?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|mssql|sqlite)://[^\s'\"`<>]{8,140})", re.IGNORECASE)),
    ("Hardcoded JWT Token", re.compile(r"\b(eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,})\b")),
    (
        "Hardcoded API Key / Secret / Password",
        re.compile(
            r"""(?:api[_-]?key|apikey|client[_-]?secret|app[_-]?secret|jwt[_-]?secret|db[_-]?pass(?:word)?|auth[_-]?token)\s*[:=]\s*['"]([A-Za-z0-9_./+=:@!-]{10,100})['"]""",
            re.IGNORECASE,
        ),
    ),
]

URL_RE = re.compile(r"https?://[a-zA-Z0-9._-]+(?::\d+)?(?:/[a-zA-Z0-9_./{}:?=&%-]*)?", re.IGNORECASE)

DANGEROUS_PERMISSIONS = {
    "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CONTACTS", "WRITE_CONTACTS",
    "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION",
    "CAMERA", "RECORD_AUDIO", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
    "MANAGE_EXTERNAL_STORAGE", "READ_PHONE_STATE", "CALL_PHONE", "READ_CALL_LOG",
    "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "GET_ACCOUNTS",
}


def mask_secret(val: str) -> str:
    val = val.strip()
    if len(val) <= 8:
        return "*" * len(val)
    return f"{val[:4]}****{val[-4:]}"


def _find_exe(name: str, fallback: Path) -> str:
    found = shutil.which(name)
    if found:
        return found
    if fallback.exists():
        return str(fallback)
    return ""


def _file_hashes(path: Path) -> dict[str, str]:
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            md5.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha256": sha256.hexdigest(), "size_bytes": path.stat().st_size}


def run_mobsf_server(
    app_path: Path,
    report_dir: Path,
    mobsf_url: str,
    mobsf_api_key: str,
) -> dict[str, Any]:
    if not mobsf_url or not mobsf_api_key:
        return {"enabled": False, "status": "Skipped (MobSF server URL/API key not configured — using built-in MobSFScan + APKLeaks + Manifest/IPA analyzer)"}

    base = mobsf_url.rstrip("/")
    headers = {"Authorization": mobsf_api_key.strip()}
    try:
        print(f"[MobSF API] Uploading {app_path.name} to {base}...", flush=True)
        with app_path.open("rb") as f:
            up = requests.post(f"{base}/api/v1/upload", headers=headers, files={"file": (app_path.name, f)}, timeout=120)
        up.raise_for_status()
        up_data = up.json()
        file_hash = up_data["hash"]

        print("[MobSF API] Triggering static scan...", flush=True)
        sc = requests.post(
            f"{base}/api/v1/scan",
            headers=headers,
            data={"hash": file_hash, "scan_type": up_data.get("scan_type", ""), "file_name": up_data.get("file_name", app_path.name)},
            timeout=300,
        )
        sc.raise_for_status()

        rep_json = requests.post(f"{base}/api/v1/report_json", headers=headers, data={"hash": file_hash}, timeout=60)
        official_json: dict[str, Any] = {}
        if rep_json.ok:
            official_json = rep_json.json()
            (report_dir / "mobsf-official-report.json").write_text(json.dumps(official_json, indent=2), encoding="utf-8")

        pdf_resp = requests.post(f"{base}/api/v1/download_pdf", headers=headers, data={"hash": file_hash}, timeout=120)
        pdf_saved = False
        if pdf_resp.ok and pdf_resp.content.startswith(b"%PDF"):
            (report_dir / "MobSF_Official_Report.pdf").write_bytes(pdf_resp.content)
            pdf_saved = True

        return {
            "enabled": True,
            "status": "Completed",
            "hash": file_hash,
            "pdf_saved": pdf_saved,
            "appsec_score": official_json.get("appsec", {}).get("security_score"),
            "average_cvss": official_json.get("average_cvss"),
        }
    except Exception as e:
        return {"enabled": True, "status": f"MobSF server error: {e}"}


def run_ostorlab(app_path: Path, report_dir: Path, api_key: str) -> dict[str, Any]:
    oxo = _find_exe("oxo", PY_SCRIPTS / "oxo.exe")
    if not oxo:
        return {"enabled": False, "status": "Ostorlab CLI (oxo) not found"}
    if not api_key and not shutil.which("docker"):
        return {
            "enabled": False,
            "status": "Skipped (Ostorlab requires either an Ostorlab Cloud API Key or Docker Desktop running locally)",
        }

    ext = app_path.suffix.lower()
    asset_type = "ios-ipa" if ext == ".ipa" else ("android-aab" if ext == ".aab" else "android-apk")
    out_file = report_dir / "ostorlab-output.txt"
    try:
        env = {**os.environ}
        if api_key:
            env["OSTORLAB_API_KEY"] = api_key.strip()
        cmd = [oxo]
        if api_key:
            cmd.extend(["--api-key", api_key.strip()])
        cmd.extend(["ci-scan", "run", "--scan-profile", "fast_scan", "--asset-type", asset_type, "--target", str(app_path)])
        print(f"[Ostorlab] Running {asset_type} scan...", flush=True)
        res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=300, check=False)
        out_text = (res.stdout or "") + "\n" + (res.stderr or "")
        out_file.write_text(out_text, encoding="utf-8", errors="replace")
        return {
            "enabled": True,
            "status": "Completed" if res.returncode == 0 else f"Exited ({res.returncode})",
            "output_excerpt": out_text[-2500:],
        }
    except Exception as e:
        return {"enabled": True, "status": f"Ostorlab error: {e}"}


def analyze_android(app_path: Path, report_dir: Path) -> dict[str, Any]:
    app_info: dict[str, Any] = {"platform": "Android", "file_name": app_path.name}
    permissions: list[dict[str, str]] = []
    manifest_findings: list[dict[str, str]] = []
    components: dict[str, list[str]] = {"activities": [], "services": [], "receivers": [], "providers": []}
    certificates: list[dict[str, str]] = []
    urls_found: set[str] = set()
    secrets_found: list[dict[str, str]] = []
    mobsfscan_findings: list[dict[str, str]] = []
    apkleaks_data: dict[str, Any] = {}

    # 1. Androguard static APK parsing
    try:
        print("[1/4] Parsing AndroidManifest, Certificates & Permissions (Androguard)...", flush=True)
        from androguard.core.apk import APK

        apk = APK(str(app_path))
        app_info.update({
            "app_name": apk.get_app_name() or app_path.stem,
            "package": apk.get_package() or "-",
            "version_name": apk.get_androidversion_name() or "-",
            "version_code": str(apk.get_androidversion_code() or "-"),
            "min_sdk": str(apk.get_min_sdk_version() or "-"),
            "target_sdk": str(apk.get_target_sdk_version() or "-"),
            "main_activity": apk.get_main_activity() or "-",
        })

        for perm in sorted(set(apk.get_permissions() or [])):
            short = perm.split(".")[-1]
            is_danger = short in DANGEROUS_PERMISSIONS
            permissions.append({
                "permission": perm,
                "level": "DANGEROUS" if is_danger else "NORMAL",
            })

        components["activities"] = list(apk.get_activities() or [])
        components["services"] = list(apk.get_services() or [])
        components["receivers"] = list(apk.get_receivers() or [])
        components["providers"] = list(apk.get_providers() or [])

        # Inspect AndroidManifest XML security flags
        manifest_xml_obj = apk.get_android_manifest_xml()
        if manifest_xml_obj is not None:
            ns = "{http://schemas.android.com/apk/res/android}"
            app_el = manifest_xml_obj.find("application")
            if app_el is not None:
                if app_el.get(f"{ns}debuggable", "").lower() == "true":
                    manifest_findings.append({
                        "severity": "HIGH",
                        "title": "Application is Debuggable (android:debuggable=true)",
                        "detail": "Attackers can attach debuggers and inspect memory/runtime behavior.",
                    })
                if app_el.get(f"{ns}allowBackup", "true").lower() == "true":
                    manifest_findings.append({
                        "severity": "MEDIUM",
                        "title": "Application Data Backup Enabled (android:allowBackup=true)",
                        "detail": "App data may be backed up via ADB unless explicitly set to false.",
                    })
                if app_el.get(f"{ns}usesCleartextTraffic", "").lower() == "true":
                    manifest_findings.append({
                        "severity": "HIGH",
                        "title": "Cleartext HTTP Traffic Permitted (usesCleartextTraffic=true)",
                        "detail": "App permits unencrypted HTTP connections vulnerable to MITM.",
                    })

            # Check exported components without permission protection
            for tag, label in (("activity", "Activity"), ("service", "Service"), ("receiver", "BroadcastReceiver"), ("provider", "ContentProvider")):
                for el in manifest_xml_obj.findall(f".//{tag}"):
                    cname = el.get(f"{ns}name", "")
                    exported = el.get(f"{ns}exported", "").lower()
                    has_perm = bool(el.get(f"{ns}permission"))
                    has_intent = el.find("intent-filter") is not None
                    if (exported == "true" or (exported == "" and has_intent)) and not has_perm:
                        if cname == app_info.get("main_activity"):
                            continue
                        manifest_findings.append({
                            "severity": "MEDIUM",
                            "title": f"Exported {label} Without Permission Guard",
                            "detail": f"{cname} is exported without android:permission.",
                        })

        # Signing certificates
        for cert in apk.get_certificates() or []:
            try:
                subj = cert.subject.human_friendly
                iss = cert.issuer.human_friendly
                certificates.append({
                    "subject": subj,
                    "issuer": iss,
                    "v1": str(apk.is_signed_v1()),
                    "v2": str(apk.is_signed_v2()),
                    "v3": str(apk.is_signed_v3()),
                })
                if "Android Debug" in subj:
                    manifest_findings.append({
                        "severity": "HIGH",
                        "title": "APK Signed with Android Debug Certificate",
                        "detail": subj,
                    })
            except Exception:
                pass

        try:
            min_sdk_int = int(app_info.get("min_sdk", "99"))
            if min_sdk_int < 23:
                manifest_findings.append({
                    "severity": "LOW",
                    "title": f"Low minSdkVersion ({min_sdk_int})",
                    "detail": "Older Android versions lack modern runtime permission and security protections.",
                })
        except Exception:
            pass
    except Exception as e:
        manifest_findings.append({"severity": "INFO", "title": "Androguard Parse Warning", "detail": str(e)})

    # 2. Decompile with JADX into report_dir/decompiled
    decomp_dir = report_dir / "decompiled"
    jadx_bat = _find_exe("jadx.bat", TOOLS_DIR / "jadx" / "bin" / "jadx.bat")
    if jadx_bat and app_path.suffix.lower() == ".apk":
        print("[2/4] Decompiling APK with JADX...", flush=True)
        subprocess.run(
            [jadx_bat, "-d", str(decomp_dir), "--threads-count", "4", "--no-imports", str(app_path)],
            capture_output=True,
            text=True,
            timeout=240,
            check=False,
        )

    # 3. Run MobSFScan SAST on decompiled sources
    mobsfscan_exe = _find_exe("mobsfscan", PY_SCRIPTS / "mobsfscan.exe")
    scan_target = decomp_dir / "sources" if (decomp_dir / "sources").exists() else decomp_dir
    if mobsfscan_exe and scan_target.exists():
        print("[3/4] Running MobSFScan (Official MobSF SAST Rules)...", flush=True)
        ms_json_path = report_dir / "mobsfscan-report.json"
        subprocess.run(
            [mobsfscan_exe, "--json", "--no-fail", "--type", "android", "-mp", "thread", "-o", str(ms_json_path), str(scan_target)],
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        if ms_json_path.exists():
            try:
                ms_data = json.loads(ms_json_path.read_text(encoding="utf-8", errors="replace"))
                for rule_id, info in (ms_data.get("results") or {}).items():
                    meta = info.get("metadata") or {}
                    files = info.get("files") or []
                    sample_files = ", ".join(f"{fl.get('file_path','')}:{fl.get('match_lines',[0])[0]}" for fl in files[:3])
                    mobsfscan_findings.append({
                        "rule": rule_id,
                        "severity": str(meta.get("severity", "WARNING")).upper(),
                        "cwe": str(meta.get("cwe", "")),
                        "masvs": str(meta.get("masvs", "")),
                        "description": str(meta.get("description", rule_id)),
                        "occurrences": str(len(files)),
                        "locations": sample_files,
                    })
            except Exception:
                pass

    # 4. Run APKLeaks & scan decompiled code for hardcoded secrets/URLs/endpoints
    apkleaks_exe = _find_exe("apkleaks", PY_SCRIPTS / "apkleaks.exe")
    if apkleaks_exe and app_path.suffix.lower() == ".apk":
        print("[4/4] Running APKLeaks & Deep Secret/Endpoint Scan...", flush=True)
        al_json = report_dir / "apkleaks-report.json"
        env = {**os.environ}
        jadx_bin = str(TOOLS_DIR / "jadx" / "bin")
        if jadx_bin not in env.get("PATH", ""):
            env["PATH"] = env.get("PATH", "") + ";" + jadx_bin
        subprocess.run(
            [apkleaks_exe, "-f", str(app_path), "--json", "-o", str(al_json)],
            env=env,
            capture_output=True,
            text=True,
            timeout=240,
            check=False,
        )
        if al_json.exists():
            try:
                apkleaks_data = json.loads(al_json.read_text(encoding="utf-8", errors="replace"))
                for cat, matches in (apkleaks_data.get("results") or apkleaks_data).items():
                    if not isinstance(matches, list):
                        continue
                    for val in matches[:50]:
                        sval = str(val)
                        if cat.lower() in ("linkfinder", "urls", "endpoints") or sval.startswith("http"):
                            urls_found.add(sval)
                        else:
                            secrets_found.append({
                                "type": f"APKLeaks: {cat}",
                                "location": app_path.name,
                                "masked_value": mask_secret(sval),
                                "context": mask_secret(sval),
                            })
            except Exception:
                pass

    # Scan decompiled Java/Kotlin/XML files for additional endpoints & masked secrets
    seen_sec: set[tuple[str, str]] = {(s["type"], s["masked_value"]) for s in secrets_found}
    if decomp_dir.exists():
        pkg_prefix = (app_info.get("package") or "").replace(".", "/")
        candidate_files: list[Path] = []
        for f in decomp_dir.rglob("*"):
            if not f.is_file() or f.suffix.lower() not in (".java", ".kt", ".xml", ".json", ".properties", ".js"):
                continue
            rel = str(f.relative_to(decomp_dir)).replace("\\", "/")
            # Prioritize app package files & resources first
            if pkg_prefix and pkg_prefix in rel:
                candidate_files.insert(0, f)
            elif "resources/" in rel or "res/values" in rel:
                candidate_files.insert(0, f)
            else:
                candidate_files.append(f)

        for f in candidate_files[:800]:
            try:
                txt = f.read_text(encoding="utf-8", errors="replace")
                rel = str(f.relative_to(decomp_dir))
                for u in URL_RE.findall(txt):
                    if not any(ig in u.lower() for ig in ("schemas.android.com", "w3.org", "apache.org", "github.com/schemas", "purl.org")):
                        urls_found.add(u)
                for label, pat in SECRET_PATTERNS:
                    for m in pat.finditer(txt):
                        raw = m.group(1)
                        if len(raw) < 8 or any(fp in raw.lower() for fp in ("example", "placeholder", "your_", "android.com")):
                            continue
                        masked = mask_secret(raw)
                        if (label, masked) in seen_sec:
                            continue
                        seen_sec.add((label, masked))
                        secrets_found.append({
                            "type": label,
                            "location": rel,
                            "masked_value": masked,
                            "context": re.sub(r"\s+", " ", txt[max(0, m.start() - 25):min(len(txt), m.end() + 25)].replace(raw, masked)).strip()[:160],
                        })
            except Exception:
                continue

        # Remove bulky decompiled dir once analysis is done to keep disk lean
        shutil.rmtree(decomp_dir, ignore_errors=True)

    return {
        "app_info": app_info,
        "permissions": permissions,
        "components": components,
        "certificates": certificates,
        "manifest_findings": manifest_findings,
        "mobsfscan_findings": mobsfscan_findings,
        "secrets": secrets_found,
        "urls_endpoints": sorted(urls_found)[:200],
        "apkleaks_categories": list((apkleaks_data.get("results") or apkleaks_data).keys()) if isinstance(apkleaks_data, dict) else [],
    }


def analyze_ios(app_path: Path, report_dir: Path) -> dict[str, Any]:
    app_info: dict[str, Any] = {"platform": "iOS", "file_name": app_path.name}
    permissions: list[dict[str, str]] = []
    manifest_findings: list[dict[str, str]] = []
    urls_found: set[str] = set()
    secrets_found: list[dict[str, str]] = []
    mobsfscan_findings: list[dict[str, str]] = []
    url_schemes: list[str] = []

    extract_dir = report_dir / "ipa_extracted"
    extract_dir.mkdir(parents=True, exist_ok=True)
    try:
        print("[1/3] Extracting IPA & Parsing Info.plist / ATS / Entitlements...", flush=True)
        with zipfile.ZipFile(app_path, "r") as zf:
            zf.extractall(extract_dir)

        plist_files = list(extract_dir.glob("Payload/*.app/Info.plist"))
        app_bundle = plist_files[0].parent if plist_files else None
        if plist_files:
            with plist_files[0].open("rb") as pf:
                plist = plistlib.load(pf)
            app_info.update({
                "app_name": str(plist.get("CFBundleDisplayName") or plist.get("CFBundleName") or app_path.stem),
                "package": str(plist.get("CFBundleIdentifier") or "-"),
                "version_name": str(plist.get("CFBundleShortVersionString") or "-"),
                "version_code": str(plist.get("CFBundleVersion") or "-"),
                "min_sdk": str(plist.get("MinimumOSVersion") or "-"),
                "executable": str(plist.get("CFBundleExecutable") or "-"),
            })

            # Privacy permissions (NS*UsageDescription)
            for k, v in plist.items():
                if k.startswith("NS") and k.endswith("UsageDescription"):
                    permissions.append({"permission": f"{k}: {v}", "level": "PRIVACY"})

            # ATS checks
            ats = plist.get("NSAppTransportSecurity") or {}
            if ats.get("NSAllowsArbitraryLoads") is True:
                manifest_findings.append({
                    "severity": "HIGH",
                    "title": "App Transport Security Disabled (NSAllowsArbitraryLoads = true)",
                    "detail": "Allows insecure cleartext HTTP network connections across the iOS app.",
                })
            if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
                manifest_findings.append({
                    "severity": "MEDIUM",
                    "title": "Arbitrary HTTP Loads Allowed in WebViews",
                    "detail": "NSAllowsArbitraryLoadsInWebContent is enabled in Info.plist.",
                })

            # Custom URL Schemes
            for ut in plist.get("CFBundleURLTypes") or []:
                for sch in ut.get("CFBundleURLSchemes") or []:
                    url_schemes.append(str(sch))
            if url_schemes:
                manifest_findings.append({
                    "severity": "INFO",
                    "title": "Custom URL Schemes Registered",
                    "detail": ", ".join(url_schemes),
                })

        # Check embedded.mobileprovision
        prov_files = list(extract_dir.glob("Payload/*.app/embedded.mobileprovision"))
        if prov_files:
            prov_txt = prov_files[0].read_text(encoding="utf-8", errors="ignore")
            if "<key>get-task-allow</key>" in prov_txt and "<true/>" in prov_txt.split("<key>get-task-allow</key>")[1][:40]:
                manifest_findings.append({
                    "severity": "HIGH",
                    "title": "iOS Debugging Entitlement Enabled (get-task-allow = true)",
                    "detail": "App is signed with a development provisioning profile permitting debugger attachment.",
                })

        # Run MobSFScan on extracted iOS files (if any plist/swift/obj-c/js exist)
        mobsfscan_exe = _find_exe("mobsfscan", PY_SCRIPTS / "mobsfscan.exe")
        if mobsfscan_exe and app_bundle:
            print("[2/3] Running MobSFScan (iOS rules)...", flush=True)
            ms_json = report_dir / "mobsfscan-report.json"
            subprocess.run(
                [mobsfscan_exe, "--json", "--no-fail", "--type", "ios", "-mp", "thread", "-o", str(ms_json), str(app_bundle)],
                capture_output=True, text=True, timeout=180, check=False,
            )
            if ms_json.exists():
                try:
                    ms_data = json.loads(ms_json.read_text(encoding="utf-8", errors="replace"))
                    for rule_id, info in (ms_data.get("results") or {}).items():
                        meta = info.get("metadata") or {}
                        files = info.get("files") or []
                        mobsfscan_findings.append({
                            "rule": rule_id,
                            "severity": str(meta.get("severity", "WARNING")).upper(),
                            "cwe": str(meta.get("cwe", "")),
                            "masvs": str(meta.get("masvs", "")),
                            "description": str(meta.get("description", rule_id)),
                            "occurrences": str(len(files)),
                            "locations": ", ".join(f"{fl.get('file_path','')}" for fl in files[:3]),
                        })
                except Exception:
                    pass

        # Extract ASCII strings from Mach-O binary & bundled plist/js/json files
        print("[3/3] Scanning iOS Binary Strings & Assets for Secrets / APIs...", flush=True)
        seen_sec: set[tuple[str, str]] = set()
        scan_targets: list[Path] = []
        if app_bundle:
            exe_name = app_info.get("executable", "")
            if exe_name and (app_bundle / exe_name).is_file():
                scan_targets.append(app_bundle / exe_name)
            for f in app_bundle.rglob("*"):
                if f.is_file() and f.suffix.lower() in (".plist", ".js", ".json", ".html", ".xml", ".txt"):
                    scan_targets.append(f)

        for tf in scan_targets[:300]:
            try:
                raw_bytes = tf.read_bytes()
                if len(raw_bytes) > 60_000_000:
                    continue
                # Extract printable strings >= 6 chars
                ascii_text = "\n".join(m.decode("ascii", errors="ignore") for m in re.findall(rb"[\x20-\x7e]{6,}", raw_bytes))
                for u in URL_RE.findall(ascii_text):
                    if not any(ig in u.lower() for ig in ("apple.com/dtds", "w3.org", "schemas.")):
                        urls_found.add(u)
                if "UIWebView" in ascii_text:
                    manifest_findings.append({
                        "severity": "MEDIUM",
                        "title": "Deprecated UIWebView Reference Detected",
                        "detail": f"Found in {tf.name}; migrate to WKWebView.",
                    })
                for label, pat in SECRET_PATTERNS:
                    for m in pat.finditer(ascii_text):
                        val = m.group(1)
                        if len(val) < 8 or any(fp in val.lower() for fp in ("example", "placeholder")):
                            continue
                        masked = mask_secret(val)
                        if (label, masked) in seen_sec:
                            continue
                        seen_sec.add((label, masked))
                        secrets_found.append({
                            "type": label,
                            "location": tf.name,
                            "masked_value": masked,
                            "context": mask_secret(val),
                        })
            except Exception:
                continue
    except Exception as e:
        manifest_findings.append({"severity": "INFO", "title": "IPA Parse Warning", "detail": str(e)})
    finally:
        shutil.rmtree(extract_dir, ignore_errors=True)

    return {
        "app_info": app_info,
        "permissions": permissions,
        "components": {"url_schemes": url_schemes},
        "certificates": [],
        "manifest_findings": manifest_findings,
        "mobsfscan_findings": mobsfscan_findings,
        "secrets": secrets_found,
        "urls_endpoints": sorted(urls_found)[:200],
        "apkleaks_categories": [],
    }


def compute_security_score(report: dict[str, Any]) -> int:
    score = 100
    for f in report.get("manifest_findings", []):
        sev = f.get("severity", "").upper()
        if sev == "CRITICAL":
            score -= 20
        elif sev == "HIGH":
            score -= 15
        elif sev == "MEDIUM":
            score -= 8
        elif sev == "LOW":
            score -= 3
    for f in report.get("mobsfscan_findings", []):
        sev = f.get("severity", "").upper()
        if sev in ("ERROR", "HIGH", "CRITICAL"):
            score -= 8
        elif sev in ("WARNING", "MEDIUM"):
            score -= 4
    score -= min(25, len(report.get("secrets", [])) * 7)
    return max(0, min(100, score))


def run_mobile_scan(
    app_path: Path,
    report_dir: Path,
    mobsf_url: str = "",
    mobsf_api_key: str = "",
    ostorlab_api_key: str = "",
) -> dict[str, Any]:
    report_dir.mkdir(parents=True, exist_ok=True)
    hashes = _file_hashes(app_path)
    ext = app_path.suffix.lower()

    if ext == ".ipa":
        static_res = analyze_ios(app_path, report_dir)
    else:
        static_res = analyze_android(app_path, report_dir)

    static_res["app_info"].update(hashes)
    static_res["security_score"] = compute_security_score(static_res)
    static_res["mobsf_server"] = run_mobsf_server(app_path, report_dir, mobsf_url, mobsf_api_key)
    static_res["ostorlab"] = run_ostorlab(app_path, report_dir, ostorlab_api_key)

    (report_dir / "mobile-report.json").write_text(json.dumps(static_res, indent=2), encoding="utf-8")

    meta = {
        "scan_type": "mobile",
        "target_input": app_path.name,
        "target_host": static_res["app_info"].get("package") or app_path.name,
        "app_name": static_res["app_info"].get("app_name") or app_path.name,
        "platform": static_res["app_info"].get("platform"),
        "timestamp": __import__("datetime").datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "tools": ["mobsfscan", "apkleaks", "androguard/ipa", "ostorlab"],
    }
    (report_dir / "scan-meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    sys.path.insert(0, str(BASE_DIR))
    import report_builder  # noqa: E402

    files = report_builder.generate_mobile_docx(report_dir)
    print("Generated Mobile Reports:", ", ".join(files), flush=True)
    return static_res


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", required=True)
    ap.add_argument("--report-dir", required=True)
    ap.add_argument("--mobsf-url", default="")
    ap.add_argument("--mobsf-api-key", default="")
    ap.add_argument("--ostorlab-api-key", default="")
    args = ap.parse_args()
    run_mobile_scan(Path(args.file), Path(args.report_dir), args.mobsf_url, args.mobsf_api_key, args.ostorlab_api_key)
