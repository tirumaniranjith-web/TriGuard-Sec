"""
Defensive Thick-Client Binary & Application Security Scanner for TriGuard-Sec.
Supports Windows .exe, .dll, .msi, or .zip packaged desktop applications:
  1. PE Security Mitigations & Compiler Hardening (Trail of Bits winchecksec + pefile + LIEF)
  2. Authenticode Digital Signature & Publisher Trust (signify + Windows Get-AuthenticodeSignature)
  3. Section Shannon Entropy, PDB Debug Path Disclosure, .NET/Electron/Native Runtime Detection
  4. Imported DLLs & Legacy Unsafe API Import Audit (pefile)
  5. Bundled Config (.config/.json/.xml/.ini) + ASCII/UTF-16LE Strings Audit
     (Masked secrets, DB connection strings, cleartext HTTP vs HTTPS backend endpoints, YARA rules)
  6. Visual Hardening Summary Screenshot + Separate Word (.docx) Reports
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any

import lief
import pefile
import yara
from signify.authenticode import AuthenticodeFile

BASE_DIR = Path(__file__).resolve().parent.parent
TOOLS_DIR = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "SecurityTools"
WINCHECKSEC_EXE = TOOLS_DIR / "winchecksec" / "build" / "Release" / "winchecksec.exe"
CAPA_EXE = TOOLS_DIR / "capa.exe"
FLOSS_EXE = TOOLS_DIR / "floss.exe"

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("Google / Firebase API Key", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")),
    ("Stripe Live Key", re.compile(r"\b([sr]k_live_[0-9a-zA-Z]{24,})\b")),
    ("GitHub Token", re.compile(r"\b(gh[pousr]_[0-9A-Za-z]{36})\b")),
    ("Private Key Material", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")),
    ("SQL / ADO.NET Connection String", re.compile(r"((?:Server|Data Source)\s*=[^;\r\n]{2,80};[^;\r\n]*(?:Password|Pwd)\s*=\s*[^;\r\n]{2,60})", re.IGNORECASE)),
    ("Database URI String", re.compile(r"\b((?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|mssql|amqp)://[^\s'\"`<>]{8,140})", re.IGNORECASE)),
    ("Hardcoded JWT Token", re.compile(r"\b(eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,})\b")),
    (
        "Hardcoded Secret / Password / Token",
        re.compile(
            r"""(?:api[_-]?key|apikey|client[_-]?secret|app[_-]?secret|jwt[_-]?secret|db[_-]?pass(?:word)?|password|pwd|auth[_-]?token)\s*[:=]\s*['"]?([A-Za-z0-9_./+=:@!-]{8,80})['"]?""",
            re.IGNORECASE,
        ),
    ),
]

URL_RE = re.compile(r"https?://[a-zA-Z0-9._-]+(?::\d+)?(?:/[a-zA-Z0-9_./{}:?=&%-]*)?", re.IGNORECASE)
PDB_RE = re.compile(r"[A-Za-z]:\\[^\x00\r\n\"'<>|]{4,180}\.pdb", re.IGNORECASE)

LEGACY_UNSAFE_APIS = {
    "strcpy", "strcpyA", "strcpyW", "wcscpy", "strcat", "strcatA", "strcatW",
    "sprintf", "swprintf", "vsprintf", "gets", "_gets", "scanf", "sscanf",
    "WinExec", "LoadLibraryA", "LoadLibraryW",
}

STANDARD_WIN_DLLS = {
    "kernel32.dll", "user32.dll", "gdi32.dll", "advapi32.dll", "shell32.dll",
    "ole32.dll", "oleaut32.dll", "comctl32.dll", "comdlg32.dll", "ws2_32.dll",
    "wininet.dll", "winhttp.dll", "crypt32.dll", "bcrypt.dll", "ncrypt.dll",
    "shlwapi.dll", "ntdll.dll", "msvcrt.dll", "ucrtbase.dll", "mscoree.dll",
    "rpcrt4.dll", "secur32.dll", "iphlpapi.dll", "version.dll", "psapi.dll",
}

YARA_RULES_SRC = r"""
rule Private_Key_PEM {
    meta:
        severity = "HIGH"
        description = "Embedded PEM private key material detected"
    strings:
        $a = "-----BEGIN RSA PRIVATE KEY-----"
        $b = "-----BEGIN PRIVATE KEY-----"
        $c = "-----BEGIN EC PRIVATE KEY-----"
    condition:
        any of them
}
rule Cleartext_Connection_String_Hint {
    meta:
        severity = "HIGH"
        description = "Plaintext database password/connection indicator found"
    strings:
        $a = "Password=" nocase
        $b = "mongodb://" nocase
        $c = "postgres://" nocase
        $d = "mysql://" nocase
    condition:
        any of them
}
rule DotNet_Debug_Or_Insecure_Config {
    meta:
        severity = "MEDIUM"
        description = "Debug compilation or disabled customErrors indicator"
    strings:
        $a = "debug=\"true\"" nocase
        $b = "customErrors mode=\"Off\"" nocase
        $c = "nodeIntegration: true" nocase
        $d = "webSecurity: false" nocase
    condition:
        any of them
}
"""


def mask_secret(val: str) -> str:
    val = val.strip()
    if len(val) <= 8:
        return "*" * len(val)
    return f"{val[:4]}****{val[-4:]}"


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    total = len(data)
    ent = 0.0
    for count in freq:
        if count:
            p = count / total
            ent -= p * math.log2(p)
    return round(ent, 3)


def file_hashes(path: Path) -> dict[str, Any]:
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            md5.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha256": sha256.hexdigest(), "size_bytes": path.stat().st_size}


def check_authenticode(pe_path: Path) -> dict[str, Any]:
    res = {"signed": False, "valid": False, "signer": "-", "issuer": "-", "status": "Not Signed"}
    try:
        with pe_path.open("rb") as fh:
            signed_pe = AuthenticodeFile.from_stream(fh)
            certs = list(signed_pe.signatures)
            if certs:
                res["signed"] = True
                try:
                    signed_pe.verify()
                    res["valid"] = True
                    res["status"] = "Valid Authenticode Signature"
                except Exception as ve:
                    res["status"] = f"Signed (Verification warning: {ve})"
                try:
                    sd = certs[0]
                    signer_cert = None
                    if sd.signer_info and getattr(sd.signer_info, "serial_number", None):
                        for c in sd.certificates:
                            if c.serial_number == sd.signer_info.serial_number:
                                signer_cert = c
                                break
                    if not signer_cert and sd.certificates:
                        signer_cert = sd.certificates[0]
                    if signer_cert:
                        res["signer"] = signer_cert.subject.dn
                        res["issuer"] = signer_cert.issuer.dn
                except Exception:
                    pass
    except Exception:
        pass

    # Cross-check with native Windows PowerShell Get-AuthenticodeSignature
    try:
        ps = subprocess.run(
            ["powershell", "-NoProfile", "-Command", f"(Get-AuthenticodeSignature '{pe_path}').Status.ToString()"],
            capture_output=True, text=True, timeout=15, check=False,
        )
        win_status = (ps.stdout or "").strip()
        if win_status:
            res["windows_trust_status"] = win_status
            if win_status == "Valid":
                res["signed"] = True
                res["valid"] = True
                res["status"] = "Valid (Windows Trusted)"
    except Exception:
        pass
    return res


def run_winchecksec(pe_path: Path) -> dict[str, Any]:
    if not WINCHECKSEC_EXE.exists():
        return {}
    try:
        proc = subprocess.run(
            [str(WINCHECKSEC_EXE), "--json", str(pe_path)],
            capture_output=True, text=True, timeout=30, check=False,
        )
        out = (proc.stdout or "").strip()
        if out.startswith("{") or out.startswith("["):
            data = json.loads(out)
            if isinstance(data, list) and data:
                return data[0]
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def run_capa_and_floss(pe_path: Path) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Runs Mandiant capa (defensive capabilities) and FLOSS (decoded/stack strings)."""
    caps: list[dict[str, Any]] = []
    floss_items: list[dict[str, str]] = []

    if CAPA_EXE.exists() and pe_path.exists() and pe_path.stat().st_size <= 10_000_000:
        try:
            proc = subprocess.run(
                [str(CAPA_EXE), "-q", "-j", str(pe_path)],
                capture_output=True, text=True, timeout=180, check=False,
            )
            if proc.stdout and "{" in proc.stdout:
                data = json.loads(proc.stdout[proc.stdout.find("{"):])
                for rule_name, rdata in (data.get("rules") or {}).items():
                    meta = rdata.get("meta") or {}
                    atk = [f"{a.get('tactic', '')}:{a.get('technique', '')}" for a in (meta.get("attack") or [])]
                    mbc = [f"{m.get('objective', '')}:{m.get('behavior', '')}" for m in (meta.get("mbc") or [])]
                    caps.append({
                        "capability": rule_name,
                        "namespace": meta.get("namespace", "-"),
                        "attack": ", ".join(atk[:3]) or "-",
                        "mbc": ", ".join(mbc[:3]) or "-",
                        "matches": len(rdata.get("matches") or []),
                    })
        except Exception:
            pass

    if FLOSS_EXE.exists() and pe_path.exists() and pe_path.stat().st_size <= 10_000_000:
        try:
            proc = subprocess.run(
                [str(FLOSS_EXE), "-q", "--only", "stack", "tight", "-n", "6", "-j", str(pe_path)],
                capture_output=True, text=True, timeout=150, check=False,
            )
            if proc.stdout and "{" in proc.stdout:
                data = json.loads(proc.stdout[proc.stdout.find("{"):])
                strs = data.get("strings") or {}
                for stype in ("decoded_strings", "stack_strings", "tight_strings"):
                    for entry in (strs.get(stype) or [])[:80]:
                        val = str(entry.get("string", "") if isinstance(entry, dict) else entry).strip()
                        if len(val) >= 6:
                            floss_items.append({"kind": stype.replace("_strings", "").upper(), "value": val[:160]})
        except Exception:
            pass

    return caps[:120], floss_items[:150]


def analyze_pe_binary(pe_path: Path) -> dict[str, Any]:
    mitigations: list[dict[str, str]] = []
    findings: list[dict[str, str]] = []
    sections_info: list[dict[str, Any]] = []
    imported_dlls: list[dict[str, str]] = []
    unsafe_apis: list[str] = []
    pdb_paths: list[str] = []

    wc_raw = run_winchecksec(pe_path)
    wc_mit = wc_raw.get("mitigations") or {}

    pe = pefile.PE(str(pe_path), fast_load=False)
    is_64 = pe.FILE_HEADER.Machine == 0x8664
    arch = "x64 (64-bit)" if is_64 else "x86 (32-bit)"
    is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
    dll_chars = pe.OPTIONAL_HEADER.DllCharacteristics

    is_dotnet = False
    try:
        clr_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
        if clr_dir.VirtualAddress != 0 and clr_dir.Size != 0:
            is_dotnet = True
    except Exception:
        pass

    aslr = bool(dll_chars & 0x0040)
    high_entropy = bool(dll_chars & 0x0020)
    dep_nx = bool(dll_chars & 0x0100)
    no_seh = bool(dll_chars & 0x0400)
    cfg = bool(dll_chars & 0x4000)
    force_integrity = bool(dll_chars & 0x0080)
    appcontainer = bool(dll_chars & 0x1000)

    def _present(wc_key: str, fallback: bool) -> bool:
        if wc_key in wc_mit and isinstance(wc_mit[wc_key], dict):
            return wc_mit[wc_key].get("presence") == "Present"
        return fallback

    aslr_ok = _present("dynamicBase", aslr)
    heva_ok = _present("highEntropyVA", high_entropy)
    dep_ok = _present("nx", dep_nx)
    cfg_ok = _present("guardCF", cfg)
    seh_ok = _present("seh", False) or no_seh or is_64

    mitigations = [
        {"control": "ASLR (Dynamic Base)", "status": "ENABLED" if aslr_ok else "DISABLED", "severity": "PASS" if aslr_ok else "HIGH", "detail": "Randomizes memory base address on load"},
        {"control": "DEP / NX Compat", "status": "ENABLED" if dep_ok else "DISABLED", "severity": "PASS" if dep_ok else "HIGH", "detail": "Prevents code execution from data/stack pages"},
        {"control": "Control Flow Guard (CFG)", "status": "ENABLED" if cfg_ok else "DISABLED", "severity": "PASS" if cfg_ok else "MEDIUM", "detail": "Protects indirect call targets against control-flow hijacking"},
        {"control": "64-bit High-Entropy ASLR", "status": "ENABLED" if heva_ok else ("N/A (32-bit)" if not is_64 else "DISABLED"), "severity": "PASS" if (heva_ok or not is_64) else "LOW", "detail": "64-bit high-entropy randomization"},
        {"control": "SEH / SafeSEH Protection", "status": "PROTECTED" if seh_ok else "MISSING", "severity": "PASS" if seh_ok else "MEDIUM", "detail": "Exception handler protection"},
        {"control": "Force Code Integrity", "status": "ENABLED" if force_integrity else "NOT SET", "severity": "PASS" if force_integrity else "INFO", "detail": "Requires signed binary image check at load"},
        {"control": "AppContainer Isolation", "status": "ENABLED" if appcontainer else "NOT SET", "severity": "PASS" if appcontainer else "INFO", "detail": "Runs inside Windows AppContainer sandbox"},
    ]

    for m in mitigations:
        if m["severity"] in ("HIGH", "MEDIUM"):
            findings.append({
                "severity": m["severity"],
                "title": f"Missing Binary Mitigation: {m['control']}",
                "detail": f"{m['control']} is {m['status']}. {m['detail']}.",
            })

    # Sections & Entropy
    for sec in pe.sections:
        sname = sec.Name.decode("utf-8", errors="ignore").rstrip("\x00")
        ent = shannon_entropy(sec.get_data())
        rwx = bool(sec.Characteristics & 0x20000000) and bool(sec.Characteristics & 0x80000000)
        sections_info.append({
            "name": sname,
            "virtual_size": sec.Misc_VirtualSize,
            "raw_size": sec.SizeOfRawData,
            "entropy": ent,
            "rwx": rwx,
        })
        if ent >= 7.3:
            findings.append({
                "severity": "MEDIUM",
                "title": f"High Entropy Section ({sname}: {ent})",
                "detail": "Section entropy >= 7.3 suggests packing, encryption, or embedded compressed payload.",
            })
        if rwx:
            findings.append({
                "severity": "HIGH",
                "title": f"Writable & Executable Section ({sname})",
                "detail": "PE section has both IMAGE_SCN_MEM_WRITE and IMAGE_SCN_MEM_EXECUTE flags.",
            })

    # Imported DLLs & APIs
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode("utf-8", errors="ignore")
            is_custom = dll_name.lower() not in STANDARD_WIN_DLLS and not dll_name.lower().startswith("api-ms-win-") and not dll_name.lower().startswith("vcruntime") and not dll_name.lower().startswith("msvcp")
            imported_dlls.append({
                "dll": dll_name,
                "category": "Third-Party / Non-System (Check DLL Hijacking)" if is_custom else "Windows System / Runtime",
            })
            for imp in entry.imports:
                if imp.name:
                    fn = imp.name.decode("utf-8", errors="ignore")
                    if fn in LEGACY_UNSAFE_APIS and fn not in unsafe_apis:
                        unsafe_apis.append(fn)

    if unsafe_apis:
        findings.append({
            "severity": "LOW",
            "title": "Legacy Unsafe C Runtime / Loader APIs Imported",
            "detail": ", ".join(sorted(unsafe_apis)[:15]),
        })

    # PDB Debug path leak check
    try:
        raw_bytes = pe_path.read_bytes()
        for pm in PDB_RE.findall(raw_bytes.decode("latin-1", errors="ignore")):
            if pm not in pdb_paths:
                pdb_paths.append(pm)
        if pdb_paths:
            findings.append({
                "severity": "LOW",
                "title": "PDB Developer Build Path Disclosed",
                "detail": "; ".join(pdb_paths[:5]),
            })
    except Exception:
        pass

    # Authenticode signature
    sig_info = check_authenticode(pe_path)
    if not sig_info["valid"]:
        findings.append({
            "severity": "MEDIUM" if not sig_info["signed"] else "HIGH",
            "title": "Binary Digital Signature Issue" if sig_info["signed"] else "Binary Not Digitally Signed",
            "detail": sig_info["status"],
        })

    # LIEF summary
    lief_info = {}
    try:
        lbin = lief.parse(str(pe_path))
        if lbin is not None:
            lief_info = {
                "has_nx": bool(lbin.has_nx),
                "has_tls": bool(lbin.has_tls),
                "has_resources": bool(lbin.has_resources),
                "has_rich_header": bool(lbin.has_rich_header),
            }
    except Exception:
        pass

    return {
        "binary_info": {
            "file_name": pe_path.name,
            "architecture": arch,
            "binary_type": "DLL" if is_dll else (".NET Managed EXE" if is_dotnet else "Native PE EXE"),
            "is_dotnet": is_dotnet,
            "compile_timestamp": datetime.utcfromtimestamp(pe.FILE_HEADER.TimeDateStamp).strftime("%Y-%m-%d %H:%M:%S UTC") if pe.FILE_HEADER.TimeDateStamp else "-",
            "lief": lief_info,
        },
        "signature": sig_info,
        "mitigations": mitigations,
        "findings": findings,
        "sections": sections_info,
        "imported_dlls": imported_dlls,
        "unsafe_apis": sorted(unsafe_apis),
        "pdb_paths": pdb_paths,
    }


def extract_strings_and_configs(files_to_scan: list[Path], base_root: Path) -> dict[str, Any]:
    secrets: list[dict[str, str]] = []
    seen_sec: set[tuple[str, str]] = set()
    urls: set[str] = set()
    config_findings: list[dict[str, str]] = []
    yara_hits: list[dict[str, str]] = []

    try:
        rules = yara.compile(source=YARA_RULES_SRC)
    except Exception:
        rules = None

    for fpath in files_to_scan[:150]:
        if not fpath.is_file():
            continue
        try:
            raw = fpath.read_bytes()
        except Exception:
            continue
        if len(raw) > 80_000_000:
            continue

        rel = str(fpath.relative_to(base_root)) if base_root in fpath.parents or base_root == fpath.parent else fpath.name
        ext = fpath.suffix.lower()

        # YARA defensive artifact scan
        if rules is not None:
            try:
                for m in rules.match(data=raw):
                    yara_hits.append({
                        "rule": m.rule,
                        "severity": str(m.meta.get("severity", "INFO")),
                        "file": rel,
                        "description": str(m.meta.get("description", m.rule)),
                    })
            except Exception:
                pass

        # Config XML/JSON checks (.NET app.config, Electron, etc.)
        if ext in (".config", ".json", ".xml", ".ini", ".properties", ".js"):
            txt = raw.decode("utf-8", errors="ignore")
            if re.search(r'<compilation[^>]+debug=["\']true["\']', txt, re.I):
                config_findings.append({"severity": "MEDIUM", "file": rel, "title": ".NET Debug Compilation Enabled", "detail": 'debug="true" in config file'})
            if re.search(r'<customErrors[^>]+mode=["\']Off["\']', txt, re.I):
                config_findings.append({"severity": "MEDIUM", "file": rel, "title": ".NET customErrors Off", "detail": "Detailed stack traces may be exposed"})
            if re.search(r'nodeIntegration\s*:\s*true', txt, re.I):
                config_findings.append({"severity": "HIGH", "file": rel, "title": "Electron nodeIntegration Enabled", "detail": "Renderer XSS can escalate to OS command execution"})
            if re.search(r'webSecurity\s*:\s*false', txt, re.I):
                config_findings.append({"severity": "HIGH", "file": rel, "title": "Electron webSecurity Disabled", "detail": "Same-Origin Policy disabled in Electron window"})
            text_chunks = [txt]
        else:
            # Extract ASCII & UTF-16LE strings from PE binary
            ascii_s = "\n".join(m.decode("ascii", errors="ignore") for m in re.findall(rb"[\x20-\x7e]{6,}", raw))
            utf16_s = "\n".join(m.decode("utf-16-le", errors="ignore") for m in re.findall(rb"(?:[\x20-\x7e]\x00){6,}", raw))
            text_chunks = [ascii_s, utf16_s]

        for chunk in text_chunks:
            for u in URL_RE.findall(chunk):
                low_u = u.lower()
                if any(ig in low_u for ig in ("schemas.microsoft.com", "w3.org", "digicert.com", "sectigo.com", "comodoca.com", "globalsign.com", "crl.", "ocsp.")):
                    continue
                urls.add(u)

            for label, pat in SECRET_PATTERNS:
                for m in pat.finditer(chunk):
                    val = m.group(1)
                    if len(val) < 8 or any(fp in val.lower() for fp in ("example", "placeholder", "xxxxxx", "microsoft", "localhost")):
                        continue
                    masked = mask_secret(val)
                    if (label, masked) in seen_sec:
                        continue
                    seen_sec.add((label, masked))
                    ctx = re.sub(r"\s+", " ", chunk[max(0, m.start() - 25):min(len(chunk), m.end() + 25)].replace(val, masked)).strip()
                    secrets.append({
                        "type": label,
                        "location": rel,
                        "masked_value": masked,
                        "context": ctx[:160],
                    })

    cleartext_urls = [u for u in sorted(urls) if u.lower().startswith("http://")]
    if cleartext_urls:
        config_findings.append({
            "severity": "MEDIUM",
            "file": "Strings / Configs",
            "title": f"Cleartext HTTP Endpoints Detected ({len(cleartext_urls)})",
            "detail": ", ".join(cleartext_urls[:5]),
        })

    return {
        "secrets": secrets,
        "urls": sorted(urls)[:250],
        "cleartext_urls": cleartext_urls[:100],
        "config_findings": config_findings,
        "yara_hits": yara_hits,
    }


def _render_thickclient_screenshot(report_dir: Path, data: dict[str, Any]) -> list[dict[str, str]]:
    browser_exe = ""
    for p in (
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    ):
        if Path(p).exists():
            browser_exe = p
            break
    if not browser_exe:
        return []

    shot_dir = report_dir / "screenshots"
    shot_dir.mkdir(parents=True, exist_ok=True)
    binfo = data.get("binary_info") or {}
    sig = data.get("signature") or {}
    mit_rows = "".join(
        f"<tr><td>{html.escape(m['control'])}</td><td><span style='color:{'#86efac' if m['severity']=='PASS' else '#fca5a5'};font-weight:700'>{html.escape(m['status'])}</span></td><td>{html.escape(m['detail'])}</td></tr>"
        for m in data.get("mitigations", [])
    )
    f_rows = "".join(
        f"<tr><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['detail'])}</td></tr>"
        for f in (data.get("findings", []) + data.get("config_findings", []))[:15]
    ) or "<tr><td colspan='3'>No hardening issues flagged</td></tr>"

    html_body = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><style>
    body{{margin:0;padding:24px;background:#0f172a;color:#e2e8f0;font-family:Consolas,Segoe UI,sans-serif;}}
    h1{{font-size:20px;color:#38bdf8;margin:0 0 8px;}} h2{{font-size:15px;color:#cbd5e1;margin:16px 0 8px;}}
    .meta{{background:#1e293b;padding:10px 14px;border-radius:6px;border:1px solid #334155;font-size:13px;}}
    table{{width:100%;border-collapse:collapse;background:#1e293b;border:1px solid #334155;}}
    th,td{{padding:7px 10px;border-bottom:1px solid #334155;text-align:left;font-size:12px;}}
    th{{background:#020617;color:#38bdf8;}}
    </style></head><body>
    <h1>Thick-Client Binary Hardening &amp; Security Audit — {html.escape(binfo.get('file_name',''))}</h1>
    <div class='meta'>Type: <strong>{html.escape(binfo.get('binary_type','-'))}</strong> | Arch: <strong>{html.escape(binfo.get('architecture','-'))}</strong> | Score: <strong>{data.get('security_score',0)}/100</strong> | Signature: <strong>{html.escape(sig.get('status','-'))}</strong></div>
    <h2>1. PE Security Mitigations (ASLR / DEP / CFG / SEH)</h2>
    <table><thead><tr><th>Control</th><th>Status</th><th>Detail</th></tr></thead><tbody>{mit_rows}</tbody></table>
    <h2>2. Hardening &amp; Configuration Findings</h2>
    <table><thead><tr><th>Severity</th><th>Finding</th><th>Detail</th></tr></thead><tbody>{f_rows}</tbody></table>
    </body></html>"""

    out_png = shot_dir / "01_thickclient_hardening.png"
    with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8") as tf:
        tf.write(html_body)
        tmp_html = Path(tf.name)
    try:
        subprocess.run(
            [browser_exe, "--headless=new", "--disable-gpu", "--no-sandbox", "--hide-scrollbars", "--window-size=1280,960", f"--screenshot={out_png}", tmp_html.as_uri()],
            capture_output=True, timeout=25, check=False,
        )
        if out_png.exists() and out_png.stat().st_size > 1000:
            return [{"file": "screenshots/01_thickclient_hardening.png", "title": "Thick-Client Binary Hardening & Mitigations"}]
    except Exception:
        pass
    finally:
        tmp_html.unlink(missing_ok=True)
    return []


def run_thickclient_scan(app_path: Path, report_dir: Path) -> dict[str, Any]:
    report_dir.mkdir(parents=True, exist_ok=True)
    hashes = file_hashes(app_path)
    ext = app_path.suffix.lower()

    extract_dir: Path | None = None
    primary_pe: Path | None = None
    files_to_scan: list[Path] = []
    scan_root = app_path.parent

    if ext == ".zip":
        print("[1/4] Extracting Thick-Client ZIP package...", flush=True)
        extract_dir = report_dir / "thick_extracted"
        extract_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(app_path, "r") as zf:
            zf.extractall(extract_dir)
        scan_root = extract_dir
        exes = sorted(extract_dir.rglob("*.exe"))
        dlls = sorted(extract_dir.rglob("*.dll"))
        cfgs = [p for p in extract_dir.rglob("*") if p.is_file() and p.suffix.lower() in (".config", ".json", ".xml", ".ini", ".properties", ".js")]
        primary_pe = exes[0] if exes else (dlls[0] if dlls else None)
        files_to_scan = exes[:15] + dlls[:25] + cfgs[:60]
    else:
        files_to_scan = [app_path]
        if ext in (".exe", ".dll"):
            primary_pe = app_path

    pe_res: dict[str, Any] = {
        "binary_info": {"file_name": app_path.name, "architecture": "-", "binary_type": ext.lstrip(".").upper(), "compile_timestamp": "-"},
        "signature": check_authenticode(app_path) if ext in (".exe", ".dll", ".msi") else {"signed": False, "valid": False, "status": "Not applicable"},
        "mitigations": [],
        "findings": [],
        "sections": [],
        "imported_dlls": [],
        "unsafe_apis": [],
        "pdb_paths": [],
    }

    capabilities: list[dict[str, Any]] = []
    floss_strings: list[dict[str, str]] = []
    if primary_pe and primary_pe.exists():
        print(f"[2/4] Auditing PE Hardening & Digital Signature ({primary_pe.name})...", flush=True)
        try:
            pe_res = analyze_pe_binary(primary_pe)
        except Exception as e:
            pe_res["findings"].append({"severity": "INFO", "title": "PE Parse Note", "detail": str(e)})
        print(f"[2b/4] Running Mandiant capa & FLOSS Forensics ({primary_pe.name})...", flush=True)
        capabilities, floss_strings = run_capa_and_floss(primary_pe)

    print("[3/4] Scanning Strings, Configs & YARA Defensive Artifacts...", flush=True)
    str_res = extract_strings_and_configs(files_to_scan, scan_root)

    if extract_dir and extract_dir.exists():
        shutil.rmtree(extract_dir, ignore_errors=True)

    pe_res["binary_info"].update(hashes)
    pe_res.update(str_res)
    pe_res["capabilities"] = capabilities
    pe_res["floss_strings"] = floss_strings
    for fs in floss_strings:
        for u in URL_RE.findall(fs["value"]):
            if u not in pe_res.setdefault("urls", []):
                pe_res["urls"].append(u)
                if u.lower().startswith("http://") and u not in pe_res.setdefault("cleartext_urls", []):
                    pe_res["cleartext_urls"].append(u)

    score = 100
    for f in pe_res.get("findings", []) + pe_res.get("config_findings", []) + pe_res.get("yara_hits", []):
        s = f.get("severity", "").upper()
        if s == "HIGH":
            score -= 15
        elif s == "MEDIUM":
            score -= 8
        elif s == "LOW":
            score -= 3
    score -= min(25, len(pe_res.get("secrets", [])) * 7)
    pe_res["security_score"] = max(0, min(100, score))

    print("[4/4] Generating Thick-Client Visual Card & Word (.docx) Reports...", flush=True)
    pe_res["screenshots"] = _render_thickclient_screenshot(report_dir, pe_res)

    (report_dir / "thickclient-report.json").write_text(json.dumps(pe_res, indent=2), encoding="utf-8")

    meta = {
        "scan_type": "thickclient",
        "target_input": app_path.name,
        "target_host": app_path.name,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "tools": ["winchecksec", "pefile", "lief", "signify", "yara", "capa", "floss", "strings-config"],
    }
    (report_dir / "scan-meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    sys.path.insert(0, str(BASE_DIR))
    import report_builder  # noqa: E402

    files = report_builder.generate_thickclient_docx(report_dir)
    print("Generated Thick-Client Reports:", ", ".join(files), flush=True)
    return pe_res


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", required=True)
    ap.add_argument("--report-dir", required=True)
    args = ap.parse_args()
    run_thickclient_scan(Path(args.file), Path(args.report_dir))
