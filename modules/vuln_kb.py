"""
Unified Vulnerability Knowledge Enricher (CVE / CWE / Impact / Mitigation / References)
for TriGuard-Sec across Web, API / Postman, Mobile, and Thick-Client findings.
"""

from __future__ import annotations

import re
from typing import Any

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
CWE_RE = re.compile(r"\bCWE-(\d+)\b", re.IGNORECASE)

CWE_DB: dict[str, dict[str, Any]] = {
    "CWE-79": {
        "name": "Cross-Site Scripting (XSS)",
        "impact": "Attackers can execute arbitrary JavaScript in victims' browsers to steal session cookies, tokens, or perform unauthorized actions.",
        "mitigation": "Apply context-aware output encoding, validate/sanitize HTML input with trusted libraries, set HttpOnly cookies, and enforce a strict Content-Security-Policy (CSP).",
        "ref_label": "OWASP XSS Prevention Cheat Sheet",
        "ref_url": "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
    },
    "CWE-89": {
        "name": "SQL Injection",
        "impact": "Allows reading, modifying, or deleting database records, bypassing authentication, and potentially reading host files.",
        "mitigation": "Replace dynamic SQL string concatenation with parameterized queries (prepared statements) and enforce least-privilege database roles.",
        "ref_label": "OWASP SQL Injection Prevention",
        "ref_url": "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
    },
    "CWE-78": {
        "name": "OS Command Injection",
        "impact": "Permits arbitrary operating system command execution on the server with the application's privileges.",
        "mitigation": "Never pass unsanitized user input to shell interpreters; use safe native APIs with argument arrays and strict allowlist validation.",
        "ref_label": "OWASP OS Command Injection Defense",
        "ref_url": "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
    },
    "CWE-22": {
        "name": "Path Traversal / Arbitrary File Read",
        "impact": "Exposes sensitive configuration files, credentials, or source code outside the intended web root.",
        "mitigation": "Canonicalize paths with Path.resolve() and verify the resolved path stays inside a strict allowlisted base directory.",
        "ref_label": "OWASP Path Traversal",
        "ref_url": "https://owasp.org/www-community/attacks/Path_Traversal",
    },
    "CWE-287": {
        "name": "Improper Authentication",
        "impact": "Allows unauthenticated or weakly authenticated users to access protected accounts, APIs, or administrative features.",
        "mitigation": "Enforce server-side session/token verification on every protected route, short-lived tokens, MFA, and account lockout controls.",
        "ref_label": "OWASP Authentication Cheat Sheet",
        "ref_url": "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
    },
    "CWE-306": {
        "name": "Missing Authentication for Critical Function",
        "impact": "Sensitive API routes or admin panels can be invoked directly without any credentials or session token.",
        "mitigation": "Apply deny-by-default authentication middleware across all non-public endpoints and verify permissions server-side.",
        "ref_label": "OWASP API2 Broken Authentication",
        "ref_url": "https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/",
    },
    "CWE-639": {
        "name": "Authorization Bypass Through User-Controlled Key (IDOR / BOLA)",
        "impact": "Authenticated users can read or modify another user's records (orders, profiles, medical/financial data) by changing object IDs.",
        "mitigation": "Enforce object-level ownership checks comparing the requested resource's owner ID against the authenticated session principal on every request.",
        "ref_label": "OWASP API1 Broken Object Level Auth",
        "ref_url": "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
    },
    "CWE-200": {
        "name": "Exposure of Sensitive Information / Excessive Data Exposure",
        "impact": "Leaks PII, internal paths, stack traces, schema metadata, or sensitive fields that aid targeted attacks.",
        "mitigation": "Use explicit response DTOs/serializers, disable debug/stack-trace output and Swagger/GraphQL introspection in production, and strip internal metadata.",
        "ref_label": "OWASP API3 Broken Object Property Auth",
        "ref_url": "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/",
    },
    "CWE-798": {
        "name": "Hard-coded Credentials / Exposed Secrets & API Keys",
        "impact": "Anyone inspecting JS bundles, mobile binaries, or desktop configs can extract credentials to hijack cloud, DB, or third-party services.",
        "mitigation": "Revoke and rotate exposed keys immediately, move secrets to server-side vaults/environment variables, and restrict API key scopes/referrers.",
        "ref_label": "OWASP Secrets Management Cheat Sheet",
        "ref_url": "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
    },
    "CWE-347": {
        "name": "Improper Verification of Cryptographic Signature (JWT / Authenticode)",
        "impact": "Unsigned or improperly verified JWTs/binaries allow token forgery or execution of tampered code.",
        "mitigation": "Reject unsigned JWTs (alg=none), pin accepted asymmetric algorithms (RS256/ES256), require valid exp claims, and sign binaries with trusted certificates.",
        "ref_label": "OWASP JSON Web Token Cheat Sheet",
        "ref_url": "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html",
    },
    "CWE-942": {
        "name": "Permissive Cross-Domain Policy (CORS Misconfiguration)",
        "impact": "Malicious websites can issue credentialed cross-origin requests from a logged-in user's browser and exfiltrate private API responses.",
        "mitigation": "Never combine Access-Control-Allow-Credentials: true with wildcard or dynamically reflected arbitrary Origins; validate against a strict static allowlist.",
        "ref_label": "OWASP CORS Security Guidance",
        "ref_url": "https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny",
    },
    "CWE-319": {
        "name": "Cleartext Transmission of Sensitive Information (HTTP / Weak TLS)",
        "impact": "Network observers on shared/untrusted networks can intercept tokens, credentials, or sensitive payloads in transit.",
        "mitigation": "Enforce HTTPS (TLS 1.2/1.3 only), disable SSLv3/TLS 1.0/1.1 and weak ciphers (RC4/3DES/EXPORT), enable HSTS, and disable Android usesCleartextTraffic / iOS NSAllowsArbitraryLoads.",
        "ref_label": "OWASP Transport Layer Security",
        "ref_url": "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html",
    },
    "CWE-295": {
        "name": "Improper Certificate Validation",
        "impact": "Permits man-in-the-middle (MITM) interception when TLS certificates, hostnames, or chains are not strictly verified.",
        "mitigation": "Verify certificate hostnames and CA trust chains strictly; remove debug TrustAll overrides from release builds.",
        "ref_label": "OWASP MASVS Network Security",
        "ref_url": "https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-1/",
    },
    "CWE-693": {
        "name": "Protection Mechanism Failure (Missing Security Headers / Binary Mitigations)",
        "impact": "Absence of CSP, HSTS, X-Frame-Options, ASLR, DEP/NX, CFG, or SafeSEH makes clickjacking, MIME-sniffing, or memory-corruption exploitation easier.",
        "mitigation": "Configure HSTS, CSP, X-Content-Type-Options: nosniff, X-Frame-Options on web/API servers; compile desktop binaries with /DYNAMICBASE, /HIGHENTROPYVA, /NXCOMPAT, /guard:cf, and /GS.",
        "ref_label": "OWASP Secure Headers Project",
        "ref_url": "https://owasp.org/www-project-secure-headers/",
    },
    "CWE-770": {
        "name": "Allocation of Resources Without Limits (Missing Rate Limiting)",
        "impact": "Enables credential stuffing, enumeration, brute-force attacks, and Denial of Service (DoS) against APIs.",
        "mitigation": "Enforce per-IP and per-user rate limits at the API gateway and expose standard RateLimit headers.",
        "ref_label": "OWASP API4 Unrestricted Resource Consumption",
        "ref_url": "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/",
    },
    "CWE-918": {
        "name": "Server-Side Request Forgery (SSRF)",
        "impact": "Allows attackers to force the server to make requests to internal services, cloud instance metadata, or local ports.",
        "mitigation": "Validate destination URLs against an allowlist of schemes and hosts, disable HTTP redirects for fetches, and block private/link-local IP ranges.",
        "ref_label": "OWASP SSRF Prevention",
        "ref_url": "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
    },
    "CWE-352": {
        "name": "Cross-Site Request Forgery (CSRF) / Insecure Cookie Flags",
        "impact": "Allows unauthorized state-changing requests via a victim's active browser session or session theft if cookies lack Secure/HttpOnly/SameSite.",
        "mitigation": "Set SameSite=Lax/Strict, HttpOnly, and Secure flags on session cookies and validate anti-CSRF tokens on state-changing routes.",
        "ref_label": "OWASP CSRF Prevention",
        "ref_url": "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
    },
    "CWE-926": {
        "name": "Improper Export of Android Application Components / Backup Enabled",
        "impact": "Other malicious apps or physical ADB access can launch internal activities/receivers or extract private app files when allowBackup/debuggable is enabled.",
        "mitigation": "Set android:exported=\"false\" on internal components (or enforce signature permissions) and set android:allowBackup=\"false\" and android:debuggable=\"false\" in release builds.",
        "ref_label": "OWASP MASVS Platform Interaction",
        "ref_url": "https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-1/",
    },
    "CWE-242": {
        "name": "Use of Inherently Dangerous Function / RWX Memory",
        "impact": "Legacy unsafe C runtime APIs (strcpy/sprintf/gets) and RWX PE sections increase memory corruption and code-injection risk in thick-client applications.",
        "mitigation": "Replace banned C functions with bounds-checked alternatives (strncpy_s, snprintf), remove RWX sections, and enable compiler guard checks (/GS, /guard:cf).",
        "ref_label": "Microsoft Security Development Lifecycle",
        "ref_url": "https://learn.microsoft.com/en-us/cpp/build/reference/guard-enable-control-flow-guard",
    },
    "CWE-16": {
        "name": "Configuration Weakness / Security Misconfiguration",
        "impact": "Debug flags, customErrors Off, exposed admin panels, or default settings expose internals and weaken runtime defenses.",
        "mitigation": "Disable debug/trace modes in production configs, set customErrors mode=\"On\"/\"RemoteOnly\", remove sample files, and restrict admin routes.",
        "ref_label": "OWASP A05 Security Misconfiguration",
        "ref_url": "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
    },
}


def _infer_cwe(text: str, explicit_cwe: str = "") -> str:
    if explicit_cwe:
        m = CWE_RE.search(explicit_cwe)
        if m:
            key = f"CWE-{m.group(1)}"
            if key in CWE_DB:
                return key
            return key
    m2 = CWE_RE.search(text)
    if m2:
        key = f"CWE-{m2.group(1)}"
        if key in CWE_DB:
            return key

    low = text.lower()
    if any(k in low for k in ("xss", "cross-site scripting", "script injection", "dalfox")):
        return "CWE-79"
    if any(k in low for k in ("sql injection", "sqli")):
        return "CWE-89"
    if any(k in low for k in ("command injection", "rce", "os command")):
        return "CWE-78"
    if any(k in low for k in ("path traversal", "lfi", "rfi", "directory traversal")):
        return "CWE-22"
    if any(k in low for k in ("idor", "bola", "object level")):
        return "CWE-639"
    if any(k in low for k in ("without auth", "unauth", "missing authentication", "broken auth")):
        return "CWE-306"
    if any(k in low for k in ("cors", "access-control-allow-origin")):
        return "CWE-942"
    if any(k in low for k in ("jwt", "authenticode", "not digitally signed", "signature")):
        return "CWE-347"
    if any(k in low for k in ("secret", "api key", "password", "token", "gitleaks", "connection string", "private key")):
        return "CWE-798"
    if any(k in low for k in ("cleartext", "http://", "tls", "ssl", "cipher", "hsts", "ats", "nsallowsarbitraryloads")):
        return "CWE-319"
    if any(k in low for k in ("certificate", "pinning", "trustmanager", "ssl-cert")):
        return "CWE-295"
    if any(k in low for k in ("rate-limit", "ratelimit", "rate limit")):
        return "CWE-770"
    if any(k in low for k in ("ssrf", "server-side request")):
        return "CWE-918"
    if any(k in low for k in ("csrf", "cookie", "httponly", "samesite")):
        return "CWE-352"
    if any(k in low for k in ("exported", "allowbackup", "debuggable", "get-task-allow", "url scheme")):
        return "CWE-926"
    if any(k in low for k in ("unsafe", "rwx", "strcpy", "sprintf")):
        return "CWE-242"
    if any(k in low for k in ("aslr", "dep", "nx", "cfg", "safeseh", "header", "csp", "x-frame", "nosniff", "x-content-type")):
        return "CWE-693"
    if any(k in low for k in ("excessive data", "stack trace", "pdb", "introspection", "swagger", "openapi", "x-powered-by", "server header", "user enum")):
        return "CWE-200"
    if any(k in low for k in ("debug=\"true\"", "customerrors", "config", "xmlrpc", "readme.html")):
        return "CWE-16"
    return "CWE-16"


def enrich_finding(
    *,
    mode: str,
    tool: str,
    severity: str,
    title: str,
    location: str = "",
    raw_detail: str = "",
    explicit_cwe: str = "",
    explicit_mitigation: str = "",
) -> dict[str, Any]:
    blob = f"{title} {raw_detail} {explicit_cwe}"
    cves = sorted({c.upper() for c in CVE_RE.findall(blob)})
    cwe_id = _infer_cwe(blob, explicit_cwe)
    meta = CWE_DB.get(cwe_id, CWE_DB["CWE-16"])
    cwe_num = cwe_id.replace("CWE-", "")
    refs = [{"label": f"MITRE {cwe_id}", "url": f"https://cwe.mitre.org/data/definitions/{cwe_num}.html"}]
    if meta.get("ref_url"):
        refs.append({"label": meta["ref_label"], "url": meta["ref_url"]})
    for cid in cves[:3]:
        refs.insert(0, {"label": f"NVD {cid}", "url": f"https://nvd.nist.gov/vuln/detail/{cid}"})

    sev_norm = str(severity or "INFO").upper()
    if sev_norm not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        sev_norm = "HIGH" if "HIGH" in sev_norm else ("MEDIUM" in sev_norm and "MEDIUM" or "INFO")

    return {
        "mode": mode,
        "tool": tool,
        "severity": sev_norm,
        "title": title,
        "location": location or "-",
        "cve_ids": cves,
        "cwe_id": cwe_id,
        "cwe_name": meta["name"],
        "description": raw_detail or title,
        "impact": meta["impact"],
        "mitigation": explicit_mitigation or meta["mitigation"],
        "references": refs,
    }


def build_unified_findings(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Collects and enriches all findings across whichever scan mode produced `data`."""
    items: list[dict[str, Any]] = []
    stype = data.get("scan_type", "web")

    if stype == "api":
        ap = data.get("api_scan") or {}
        for f in ap.get("findings", []):
            items.append(enrich_finding(
                mode="API / Postman",
                tool=f.get("category", "API Scanner"),
                severity=f.get("severity", "INFO"),
                title=f.get("title", "API Finding"),
                location=f.get("endpoint", "-"),
                raw_detail=f"{f.get('title', '')}. Evidence: {f.get('evidence', '-')}",
                explicit_mitigation=f.get("remediation", ""),
            ))
    elif stype == "mobile":
        m = data.get("mobile") or {}
        for f in m.get("manifest_findings", []):
            items.append(enrich_finding(
                mode="Mobile",
                tool="Manifest / Info.plist",
                severity=f.get("severity", "INFO"),
                title=f.get("title", "Manifest Issue"),
                location=(m.get("app_info") or {}).get("package", "-"),
                raw_detail=f.get("detail", ""),
            ))
        for f in m.get("mobsfscan_findings", []):
            items.append(enrich_finding(
                mode="Mobile",
                tool="MobSFScan SAST",
                severity=f.get("severity", "INFO"),
                title=f.get("rule", "SAST Rule"),
                location=f.get("locations", "-"),
                raw_detail=f"{f.get('description', '')} ({f.get('masvs', '')})".strip(),
                explicit_cwe=str(f.get("cwe", "")),
            ))
        for s in m.get("secrets", []):
            items.append(enrich_finding(
                mode="Mobile",
                tool="APKLeaks / Secrets",
                severity="HIGH",
                title=f"Hardcoded {s.get('type', 'Secret')}",
                location=s.get("location", "-"),
                raw_detail=f"Masked match: {s.get('masked_value', '****')} | Context: {s.get('context', '')}",
                explicit_cwe="CWE-798",
            ))
    elif stype == "thickclient":
        tc = data.get("thickclient") or {}
        fname = (tc.get("binary_info") or {}).get("file_name", "-")
        for m in tc.get("mitigations", []):
            if m.get("severity") not in ("PASS", "INFO"):
                items.append(enrich_finding(
                    mode="Thick Client",
                    tool="Winchecksec / PE",
                    severity=m.get("severity", "MEDIUM"),
                    title=f"Missing {m.get('control', 'PE Mitigation')} ({m.get('status', '')})",
                    location=fname,
                    raw_detail=m.get("detail", ""),
                    explicit_cwe="CWE-693",
                ))
        for f in tc.get("findings", []) + tc.get("config_findings", []):
            items.append(enrich_finding(
                mode="Thick Client",
                tool="PE / Config Audit",
                severity=f.get("severity", "MEDIUM"),
                title=f.get("title", "Thick-Client Issue"),
                location=fname,
                raw_detail=f.get("detail", ""),
            ))
        for y in tc.get("yara_hits", []):
            items.append(enrich_finding(
                mode="Thick Client",
                tool="YARA Rules",
                severity=y.get("severity", "HIGH"),
                title=f"YARA: {y.get('rule', '-')}",
                location=y.get("file", fname),
                raw_detail=y.get("description", ""),
            ))
        for s in tc.get("secrets", []):
            items.append(enrich_finding(
                mode="Thick Client",
                tool="Secrets / Config",
                severity="HIGH",
                title=f"Hardcoded {s.get('type', 'Secret')}",
                location=s.get("location", fname),
                raw_detail=f"Masked: {s.get('masked_value', '****')} | {s.get('context', '')}",
                explicit_cwe="CWE-798",
            ))
    else:
        wa = data.get("web_audit") or {}
        for f in data.get("nuclei", []):
            items.append(enrich_finding(
                mode="Web App",
                tool="Nuclei",
                severity=f.get("severity", "INFO"),
                title=f.get("name") or f.get("template_id", "Nuclei Finding"),
                location=f.get("matched_at", "-"),
                raw_detail=f"{f.get('template_id', '')} {f.get('description', '')} {f.get('tags', '')}".strip(),
            ))
        for z in data.get("zap", []):
            items.append(enrich_finding(
                mode="Web App",
                tool="OWASP ZAP",
                severity=z.get("risk", "INFO"),
                title=z.get("name", "ZAP Alert"),
                location=", ".join((z.get("urls") or [])[:2]) or "-",
                raw_detail=z.get("description", ""),
                explicit_cwe=f"CWE-{z.get('cweid', '')}" if z.get("cweid") else "",
                explicit_mitigation=z.get("solution", ""),
            ))
        for w in data.get("wapiti", []):
            items.append(enrich_finding(
                mode="Web App",
                tool="Wapiti3",
                severity=w.get("severity", "MEDIUM"),
                title=w.get("category", "Wapiti Finding"),
                location=f"{w.get('method', 'GET')} {w.get('path', '')} ({w.get('parameter', '')})".strip(),
                raw_detail=w.get("info", ""),
            ))
        for b in data.get("burp", []):
            items.append(enrich_finding(
                mode="Web App",
                tool="Burp Suite",
                severity=b.get("severity", "MEDIUM"),
                title=b.get("name", "Burp Issue"),
                location=b.get("path", "-"),
                raw_detail=b.get("remediation", ""),
            ))
        for f in (wa.get("server_audit") or {}).get("findings", []):
            items.append(enrich_finding(
                mode="Web App",
                tool="HTTP Header Audit",
                severity=f.get("severity", "LOW"),
                title=f.get("check", "Header Check"),
                location=data.get("target_host", "-"),
                raw_detail=f.get("detail", ""),
            ))
        for s in (wa.get("javascript") or {}).get("secrets", []):
            items.append(enrich_finding(
                mode="Web App",
                tool="JS Secret Scanner",
                severity="HIGH",
                title=f"Exposed {s.get('type', 'Secret')} in JS",
                location=s.get("js_url", "-"),
                raw_detail=f"Masked: {s.get('masked_value', '****')}",
                explicit_cwe="CWE-798",
            ))
        for x in data.get("dalfox", []):
            items.append(enrich_finding(
                mode="Web App",
                tool="Dalfox",
                severity=x.get("severity") or "HIGH",
                title=f"XSS on parameter '{x.get('param', '-')}'",
                location=x.get("data") or x.get("url") or "-",
                raw_detail=x.get("message_str") or x.get("evidence") or "Reflected/DOM XSS",
                explicit_cwe="CWE-79",
            ))
        for g in data.get("gitleaks", []):
            items.append(enrich_finding(
                mode="Web App",
                tool="Gitleaks",
                severity="HIGH",
                title=f"Secret Rule: {g.get('RuleID', '-')}",
                location=f"{g.get('File', '-')}:{g.get('StartLine', '-')}",
                raw_detail="Hardcoded credential/token detected by Gitleaks",
                explicit_cwe="CWE-798",
            ))
        for sg in data.get("semgrep", []):
            items.append(enrich_finding(
                mode="Web App",
                tool="Semgrep SAST",
                severity=(sg.get("extra") or {}).get("severity", "MEDIUM"),
                title=sg.get("check_id", "Semgrep Finding"),
                location=f"{sg.get('path', '-')}:{(sg.get('start') or {}).get('line', '-')}",
                raw_detail=(sg.get("extra") or {}).get("message", ""),
            ))
        for tv in data.get("trivy", []):
            items.append(enrich_finding(
                mode="Web App",
                tool="Trivy SCA",
                severity=tv.get("severity", "HIGH"),
                title=f"{tv.get('cve', '')} in {tv.get('pkg', '')}".strip(),
                location=tv.get("target", "-"),
                raw_detail=f"{tv.get('title', '')} (Installed {tv.get('installed', '')} -> Fixed {tv.get('fixed', 'N/A')})",
                explicit_mitigation=f"Upgrade {tv.get('pkg', 'package')} to version {tv.get('fixed') or 'latest patched release'}.",
            ))
        for idr in data.get("idor", []):
            items.append(enrich_finding(
                mode="Web App",
                tool="Cross-User IDOR",
                severity=idr.get("severity", "HIGH"),
                title="Cross-User IDOR / Authorization Bypass",
                location=idr.get("url", "-"),
                raw_detail=idr.get("detail", ""),
                explicit_cwe="CWE-639",
            ))

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    items.sort(key=lambda x: (order.get(x["severity"], 5), x["tool"], x["title"]))
    for idx, it in enumerate(items, start=1):
        it["id"] = idx
    return items
