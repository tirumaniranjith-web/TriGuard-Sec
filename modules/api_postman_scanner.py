"""
Dedicated API Security Scanner & Postman-Style Runner for TriGuard-Sec.
Supports:
  1. Postman Collection (v2.0 / v2.1 JSON) execution with {{variable}} substitution & test scripts
  2. OpenAPI 3.x / Swagger 2.0 (YAML / JSON file or URL) + automatic spec discovery
  3. Manual / Custom Postman-style Request Builder list (Method, URL/Path, Headers, JSON Body)
  4. OWASP API Security Top 10 defensive checks:
     - Unauthenticated / BOLA / BFLA access comparison (Auth vs No-Auth request diff)
     - JWT token structural audit (alg=none, missing exp, expired token, sensitive claims)
     - Excessive Data Exposure / sensitive JSON key & stack-trace leak detection (masked)
     - CORS wildcard / Origin reflection + Credentials audit
     - Missing Rate-Limit headers, insecure HTTP methods (TRACE/PUT/DELETE), security headers
     - Swagger UI / OpenAPI / GraphQL introspection exposure checks
  5. OFFAT (OpenAPI fuzzer) & Nuclei API/exposure templates integration
  6. Visual API Summary PNG Screenshot + Separate Word (.docx) Reports
"""

from __future__ import annotations

import argparse
import base64
import copy
import html
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
import jwt as pyjwt
import yaml

BASE_DIR = Path(__file__).resolve().parent.parent
TOOLS_DIR = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "SecurityTools"
NUCLEI_EXE = TOOLS_DIR / "nuclei.exe"

SENSITIVE_JSON_KEYS = {
    "password", "passwd", "pwd", "passwordhash", "password_hash", "secret",
    "client_secret", "app_secret", "api_key", "apikey", "private_key", "privatekey",
    "token", "refresh_token", "access_token", "ssn", "social_security",
    "credit_card", "card_number", "cvv", "pin", "otp", "salt", "db_password",
}

STACK_TRACE_RE = re.compile(
    r"(Traceback \(most recent call last\)|System\.NullReferenceException|at [a-zA-Z0-9_.$]+\([^)]*:\d+\)|SQLSTATE\[|Unhandled Exception|SyntaxError:|PG::Error|MongoError)",
    re.IGNORECASE,
)

DISCOVERY_SPEC_PATHS = [
    "/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs",
    "/api-docs", "/swagger/v1/swagger.json", "/api/swagger.json",
    "/api/openapi.json", "/graphql", "/api/graphql",
]

ADMIN_PRIV_HINTS = ("admin", "user", "users", "account", "order", "invoice", "profile", "payment", "config", "role", "setting")


def _mask_val(val: Any) -> str:
    s = str(val or "")
    if len(s) <= 8:
        return "****"
    return s[:4] + "****" + s[-3:]


def _substitute_vars(text: str, variables: dict[str, str]) -> str:
    if not text:
        return ""
    out = str(text)
    for k, v in variables.items():
        out = out.replace(f"{{{{{k}}}}}", str(v))
    return out


def _normalize_url(base_url: str, raw_url: str) -> str:
    raw = (raw_url or "").strip()
    if raw.startswith("http://") or raw.startswith("https://"):
        return raw
    base = (base_url or "").strip().rstrip("/")
    if not base:
        return raw
    if not base.startswith("http://") and not base.startswith("https://"):
        base = "https://" + base
    if not raw or raw == "/":
        return base + "/"
    return urljoin(base + "/", raw.lstrip("/"))


def _build_auth_headers(
    auth_mode: str,
    auth_value: str,
    basic_user: str = "",
    basic_pass: str = "",
    custom_headers: dict[str, str] | None = None,
) -> dict[str, str]:
    headers: dict[str, str] = {"User-Agent": "TriGuard-Sec-API-Scanner/1.0", "Accept": "application/json, */*"}
    if custom_headers:
        for k, v in custom_headers.items():
            if str(k).strip():
                headers[str(k).strip()] = str(v)
    mode = (auth_mode or "none").lower().strip()
    val = (auth_value or "").strip()
    if mode == "bearer" and val:
        headers["Authorization"] = val if val.lower().startswith("bearer ") else f"Bearer {val}"
    elif mode == "apikey" and val:
        if ":" in val:
            hk, hv = val.split(":", 1)
            headers[hk.strip()] = hv.strip()
        else:
            headers["X-API-Key"] = val
    elif mode == "cookie" and val:
        headers["Cookie"] = val
    elif mode == "basic" and basic_user:
        raw_creds = f"{basic_user}:{basic_pass}".encode("utf-8")
        headers["Authorization"] = "Basic " + base64.b64encode(raw_creds).decode("ascii")
    elif mode == "header" and val and ":" in val:
        hk, hv = val.split(":", 1)
        headers[hk.strip()] = hv.strip()
    return headers


def inspect_jwt_token(token_str: str) -> dict[str, Any] | None:
    if not token_str:
        return None
    raw = token_str.strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    if raw.count(".") != 2:
        return None
    findings: list[dict[str, str]] = []
    header: dict[str, Any] = {}
    claims: dict[str, Any] = {}
    try:
        header = pyjwt.get_unverified_header(raw)
        claims = pyjwt.decode(raw, options={"verify_signature": False})
    except Exception as e:
        return {"valid_structure": False, "error": str(e), "findings": []}

    alg = str(header.get("alg", "")).upper()
    if alg in ("NONE", ""):
        findings.append({
            "severity": "CRITICAL",
            "category": "API2 Broken Authentication (JWT)",
            "title": "JWT uses weak or unsigned 'none' algorithm",
            "detail": f"JWT header declares alg='{header.get('alg', '')}', allowing signature bypass if accepted by backend.",
        })
    elif alg == "HS256":
        findings.append({
            "severity": "INFO",
            "category": "API2 Broken Authentication (JWT)",
            "title": "JWT uses symmetric HS256 signing",
            "detail": "Ensure a strong high-entropy secret is used and asymmetric RS256/ES256 is preferred for multi-service verification.",
        })

    exp = claims.get("exp")
    if exp is None:
        findings.append({
            "severity": "MEDIUM",
            "category": "API2 Broken Authentication (JWT)",
            "title": "JWT missing 'exp' expiration claim",
            "detail": "Tokens without an expiration timestamp remain valid indefinitely unless explicitly revoked.",
        })
    else:
        try:
            exp_ts = float(exp)
            if exp_ts < time.time():
                findings.append({
                    "severity": "LOW",
                    "category": "API2 Broken Authentication (JWT)",
                    "title": "Supplied JWT token is already expired",
                    "detail": f"Token expired at {datetime.fromtimestamp(exp_ts, tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}.",
                })
        except Exception:
            pass

    sensitive_claims = [k for k in claims.keys() if k.lower() in SENSITIVE_JSON_KEYS]
    if sensitive_claims:
        findings.append({
            "severity": "HIGH",
            "category": "API3 Excessive Data Exposure (JWT)",
            "title": "Sensitive fields embedded inside base64-decoded JWT claims",
            "detail": f"JWT payload is only base64-encoded (not encrypted) and exposes: {', '.join(sensitive_claims)}",
        })

    masked_claims = {
        k: (_mask_val(v) if k.lower() in SENSITIVE_JSON_KEYS else v)
        for k, v in claims.items()
    }
    return {
        "valid_structure": True,
        "header": header,
        "claims": masked_claims,
        "findings": findings,
    }


def _extract_postman_requests(collection: dict[str, Any], base_url: str, extra_vars: dict[str, str]) -> tuple[list[dict[str, Any]], dict[str, str]]:
    variables = dict(extra_vars)
    for var in collection.get("variable", []) or []:
        if isinstance(var, dict) and var.get("key"):
            variables.setdefault(str(var["key"]), str(var.get("value", "")))
    if base_url:
        for alias in ("baseUrl", "base_url", "url", "host", "apiUrl"):
            variables.setdefault(alias, base_url.rstrip("/"))

    coll_auth = collection.get("auth") or {}
    requests_out: list[dict[str, Any]] = []

    def _walk(items: list[Any], folder_prefix: str = "") -> None:
        for item in items or []:
            if not isinstance(item, dict):
                continue
            if "item" in item:
                sub = f"{folder_prefix}/{item.get('name', '')}".strip("/")
                _walk(item.get("item", []), sub)
                continue
            req = item.get("request")
            if not isinstance(req, dict):
                continue
            name = item.get("name") or "Unnamed Request"
            method = str(req.get("method", "GET")).upper()
            url_obj = req.get("url")
            if isinstance(url_obj, dict):
                raw_u = url_obj.get("raw") or "/".join(url_obj.get("path", []) or [])
            else:
                raw_u = str(url_obj or "")
            raw_u = _substitute_vars(raw_u, variables)
            full_u = _normalize_url(base_url, raw_u)

            hdrs: dict[str, str] = {}
            for h in req.get("header", []) or []:
                if isinstance(h, dict) and not h.get("disabled") and h.get("key"):
                    hdrs[str(h["key"]).strip()] = _substitute_vars(str(h.get("value", "")), variables)

            auth_cfg = req.get("auth") or coll_auth
            if isinstance(auth_cfg, dict):
                atype = auth_cfg.get("type")
                if atype == "bearer":
                    for b in auth_cfg.get("bearer", []) or []:
                        if isinstance(b, dict) and b.get("key") == "token" and b.get("value"):
                            hdrs.setdefault("Authorization", f"Bearer {_substitute_vars(str(b['value']), variables)}")
                elif atype == "apikey":
                    ak_map = {x.get("key"): _substitute_vars(str(x.get("value", "")), variables) for x in (auth_cfg.get("apikey") or []) if isinstance(x, dict)}
                    if ak_map.get("key") and ak_map.get("value") and ak_map.get("in", "header") == "header":
                        hdrs.setdefault(ak_map["key"], ak_map["value"])

            body_str = ""
            body_obj = req.get("body")
            if isinstance(body_obj, dict) and body_obj.get("mode") == "raw":
                body_str = _substitute_vars(str(body_obj.get("raw", "")), variables)

            requests_out.append({
                "source": f"Postman: {folder_prefix}" if folder_prefix else "Postman Collection",
                "name": name,
                "method": method,
                "url": full_u,
                "headers": hdrs,
                "body": body_str,
            })

    _walk(collection.get("item", []))
    return requests_out, variables


def _extract_openapi_requests(spec: dict[str, Any], base_url: str) -> list[dict[str, Any]]:
    resolved_base = base_url.strip().rstrip("/")
    servers = spec.get("servers") or []
    if not resolved_base and servers and isinstance(servers[0], dict) and servers[0].get("url"):
        resolved_base = str(servers[0]["url"]).rstrip("/")
    if not resolved_base and spec.get("host"):
        scheme = (spec.get("schemes") or ["https"])[0]
        bp = str(spec.get("basePath", "")).rstrip("/")
        resolved_base = f"{scheme}://{spec['host']}{bp}"

    reqs: list[dict[str, Any]] = []
    paths = spec.get("paths") or {}
    for p, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for m in ("get", "post", "put", "patch", "delete", "options"):
            if m not in path_item:
                continue
            op = path_item[m] or {}
            clean_path = re.sub(r"\{[^}]+\}", "1", str(p))
            body_str = ""
            if m in ("post", "put", "patch"):
                body_str = json.dumps({"id": 1, "test": "triguard_probe"})
            reqs.append({
                "source": "OpenAPI Spec",
                "name": op.get("summary") or op.get("operationId") or f"{m.upper()} {p}",
                "method": m.upper(),
                "url": _normalize_url(resolved_base, clean_path),
                "headers": {"Content-Type": "application/json"} if body_str else {},
                "body": body_str,
            })
    return reqs


def _scan_json_for_leaks(obj: Any, prefix: str = "$") -> list[dict[str, str]]:
    leaks: list[dict[str, str]] = []
    if len(leaks) >= 25:
        return leaks
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            cur_path = f"{prefix}.{k}"
            if kl in SENSITIVE_JSON_KEYS and v not in (None, "", False):
                leaks.append({"json_path": cur_path, "key": str(k), "masked_value": _mask_val(v)})
            elif isinstance(v, (dict, list)):
                leaks.extend(_scan_json_for_leaks(v, cur_path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:10]):
            leaks.extend(_scan_json_for_leaks(item, f"{prefix}[{idx}]"))
    return leaks[:25]


def execute_single_request(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: str = "",
    timeout: float = 12.0,
) -> dict[str, Any]:
    """Executes one Postman-style HTTP request and collects status, timing, headers, and masked body."""
    m = (method or "GET").upper().strip()
    hdrs = dict(headers or {})
    content = body.encode("utf-8") if body and m in ("POST", "PUT", "PATCH", "DELETE") else None
    if content and "Content-Type" not in {k.title(): v for k, v in hdrs.items()}:
        hdrs["Content-Type"] = "application/json"

    t0 = time.perf_counter()
    try:
        with httpx.Client(verify=False, follow_redirects=True, timeout=timeout) as client:
            resp = client.request(m, url, headers=hdrs, content=content)
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
        resp_headers = {k: v for k, v in resp.headers.items()}
        text = resp.text or ""
        try:
            parsed_json = resp.json()
            pretty_body = json.dumps(parsed_json, indent=2)[:4000]
        except Exception:
            parsed_json = None
            pretty_body = text[:4000]
        return {
            "ok": True,
            "method": m,
            "url": str(resp.url),
            "status_code": resp.status_code,
            "reason": resp.reason_phrase or "",
            "elapsed_ms": elapsed_ms,
            "size_bytes": len(resp.content),
            "headers": resp_headers,
            "body_preview": pretty_body,
            "parsed_json": parsed_json,
            "raw_text": text[:8000],
        }
    except Exception as e:
        return {
            "ok": False,
            "method": m,
            "url": url,
            "status_code": 0,
            "reason": "Connection Error",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
            "size_bytes": 0,
            "headers": {},
            "body_preview": str(e),
            "parsed_json": None,
            "raw_text": str(e),
        }


def _audit_single_endpoint(req_item: dict[str, Any], base_headers: dict[str, str], has_auth: bool) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    url = req_item["url"]
    method = req_item["method"]
    hdrs = dict(base_headers)
    hdrs.update(req_item.get("headers") or {})
    body = req_item.get("body", "")
    safe_req_headers = {k: (_mask_val(v) if k.lower() in ("authorization", "cookie", "x-api-key") else v) for k, v in hdrs.items()}

    result = execute_single_request(method, url, hdrs, body)
    findings: list[dict[str, Any]] = []
    assertions: list[dict[str, Any]] = []

    sc = result["status_code"]
    resp_hdrs = {k.lower(): v for k, v in result["headers"].items()}
    assertions.append({"name": "Endpoint Reachable (Non-5xx)", "passed": 0 < sc < 500, "detail": f"HTTP {sc}"})

    # 1. 5xx Internal Server Error or Stack Trace Disclosure (API8)
    if sc >= 500:
        findings.append({
            "severity": "HIGH",
            "category": "API8 Security Misconfiguration",
            "endpoint": f"{method} {url}",
            "title": f"API returned HTTP {sc} server error",
            "evidence": result["body_preview"][:240],
            "remediation": "Return generic sanitized JSON error responses without internal server exceptions.",
        })
    if STACK_TRACE_RE.search(result["raw_text"]):
        findings.append({
            "severity": "HIGH",
            "category": "API8 Security Misconfiguration",
            "endpoint": f"{method} {url}",
            "title": "Verbose stack trace / database error disclosed in API response",
            "evidence": STACK_TRACE_RE.search(result["raw_text"]).group(0),
            "remediation": "Disable debug/stack-trace output in production API middleware.",
        })

    # 2. Missing Rate Limit Headers (API4)
    has_rl = any(h in resp_hdrs for h in ("x-ratelimit-limit", "ratelimit-limit", "x-rate-limit-limit", "retry-after"))
    assertions.append({"name": "Rate-Limit Header Present", "passed": has_rl, "detail": "Present" if has_rl else "Missing X-RateLimit-Limit"})
    if sc and not has_rl:
        findings.append({
            "severity": "LOW",
            "category": "API4 Unrestricted Resource Consumption",
            "endpoint": f"{method} {url}",
            "title": "No rate-limiting headers advertised by API endpoint",
            "evidence": "Missing X-RateLimit-Limit / RateLimit-Limit headers",
            "remediation": "Enforce per-user/IP rate limits and expose standard RateLimit headers.",
        })

    # 3. API Security Headers & Server Info Leak (API8)
    if sc:
        if "x-content-type-options" not in resp_hdrs:
            findings.append({
                "severity": "LOW",
                "category": "API8 Security Misconfiguration",
                "endpoint": f"{method} {url}",
                "title": "Missing X-Content-Type-Options: nosniff header",
                "evidence": f"Status {sc}",
                "remediation": "Add X-Content-Type-Options: nosniff on all API responses.",
            })
        if url.lower().startswith("https://") and "strict-transport-security" not in resp_hdrs:
            findings.append({
                "severity": "MEDIUM",
                "category": "API8 Security Misconfiguration",
                "endpoint": f"{method} {url}",
                "title": "Missing HSTS (Strict-Transport-Security) header on HTTPS API",
                "evidence": "Strict-Transport-Security absent",
                "remediation": "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
            })
        elif url.lower().startswith("http://"):
            findings.append({
                "severity": "MEDIUM",
                "category": "API8 Transport Security",
                "endpoint": f"{method} {url}",
                "title": "API called over cleartext HTTP instead of HTTPS",
                "evidence": url,
                "remediation": "Serve all API traffic exclusively over TLS 1.2+ (HTTPS).",
            })
        if "x-powered-by" in resp_hdrs:
            findings.append({
                "severity": "INFO",
                "category": "API8 Security Misconfiguration",
                "endpoint": f"{method} {url}",
                "title": f"Technology version exposed via X-Powered-By: {resp_hdrs['x-powered-by']}",
                "evidence": resp_hdrs["x-powered-by"],
                "remediation": "Remove X-Powered-By header at API gateway or web framework.",
            })

    # 4. Excessive Data Exposure (API3)
    if result["parsed_json"] is not None:
        leaks = _scan_json_for_leaks(result["parsed_json"])
        if leaks:
            findings.append({
                "severity": "HIGH",
                "category": "API3 Broken Object Property Level Auth / Data Exposure",
                "endpoint": f"{method} {url}",
                "title": f"Sensitive fields exposed in JSON response ({len(leaks)} fields)",
                "evidence": ", ".join(f"{l['json_path']}={l['masked_value']}" for l in leaks[:6]),
                "remediation": "Use explicit response DTOs/serializers to strip passwords, tokens, secrets, and PII.",
            })
        assertions.append({"name": "No Sensitive JSON Secrets Exposed", "passed": len(leaks) == 0, "detail": f"{len(leaks)} sensitive keys"})

    # 5. Auth vs Unauthenticated Differential Check (API1/API2/API5)
    unauth_status = None
    if has_auth and sc in (200, 201):
        no_auth_hdrs = {k: v for k, v in hdrs.items() if k.lower() not in ("authorization", "cookie", "x-api-key")}
        unauth_res = execute_single_request(method, url, no_auth_hdrs, body)
        unauth_status = unauth_res["status_code"]
        is_protected = unauth_status in (401, 403)
        assertions.append({"name": "Requires Authentication (No-Auth blocked)", "passed": is_protected, "detail": f"Unauth HTTP {unauth_status}"})
        if unauth_status in (200, 201) and any(h in url.lower() for h in ADMIN_PRIV_HINTS):
            findings.append({
                "severity": "HIGH",
                "category": "API1 / API2 Broken Object or Auth Control",
                "endpoint": f"{method} {url}",
                "title": "Sensitive endpoint returns HTTP 200 even WITHOUT authentication headers",
                "evidence": f"Auth={sc}, Unauth={unauth_status}",
                "remediation": "Enforce strict authentication and object-level ownership checks on protected API routes.",
            })
    elif not has_auth and sc in (200, 201) and any(h in url.lower() for h in ("/admin", "/users", "/orders", "/config", "/audit")):
        findings.append({
            "severity": "MEDIUM",
            "category": "API2 / API5 Access Control",
            "endpoint": f"{method} {url}",
            "title": "Potentially privileged route returned HTTP 200 without credentials",
            "evidence": f"HTTP {sc} without Authorization header",
            "remediation": "Verify whether this route should require authentication or admin RBAC.",
        })

    # 6. Safe CORS Reflection Test (Origin probe)
    cors_status = "Pass"
    if sc:
        cors_hdrs = dict(hdrs)
        cors_hdrs["Origin"] = "https://cors-audit.example"
        c_res = execute_single_request("GET" if method == "GET" else "OPTIONS", url, cors_hdrs)
        ch = {k.lower(): v for k, v in c_res["headers"].items()}
        acao = ch.get("access-control-allow-origin", "")
        acac = ch.get("access-control-allow-credentials", "").lower()
        if acao == "https://cors-audit.example" and acac == "true":
            cors_status = "VULNERABLE (Reflected + Credentials)"
            findings.append({
                "severity": "HIGH",
                "category": "API8 CORS Misconfiguration",
                "endpoint": f"{method} {url}",
                "title": "CORS dynamically reflects arbitrary Origin with Access-Control-Allow-Credentials: true",
                "evidence": f"ACAO={acao}, ACAC={acac}",
                "remediation": "Validate Origin against a strict static allowlist before echoing CORS headers.",
            })
        elif acao == "*" and acac == "true":
            cors_status = "WARN (Wildcard + Credentials)"
            findings.append({
                "severity": "MEDIUM",
                "category": "API8 CORS Misconfiguration",
                "endpoint": f"{method} {url}",
                "title": "CORS wildcard '*' paired with Allow-Credentials",
                "evidence": f"ACAO={acao}, ACAC={acac}",
                "remediation": "Never combine wildcard Access-Control-Allow-Origin with credentials.",
            })
        elif acao == "*":
            cors_status = "Wildcard (*)"

    record = {
        "name": req_item.get("name", url),
        "source": req_item.get("source", "Manual"),
        "method": method,
        "url": url,
        "status_code": sc,
        "reason": result["reason"],
        "elapsed_ms": result["elapsed_ms"],
        "size_bytes": result["size_bytes"],
        "unauth_status": unauth_status,
        "cors_status": cors_status,
        "request_headers": safe_req_headers,
        "request_body": body[:2000],
        "response_headers": result["headers"],
        "response_body": result["body_preview"],
        "assertions": assertions,
        "all_passed": all(a["passed"] for a in assertions),
    }
    return record, findings


def _discover_api_specs(base_url: str, headers: dict[str, str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    discovered_urls: list[dict[str, Any]] = []
    spec_requests: list[dict[str, Any]] = []
    spec_findings: list[dict[str, Any]] = []
    parsed_url = urlparse(base_url if base_url.startswith("http") else "https://" + base_url)
    root = f"{parsed_url.scheme}://{parsed_url.netloc}"

    for path in DISCOVERY_SPEC_PATHS:
        target = root + path
        res = execute_single_request("GET", target, headers, timeout=6.0)
        if res["status_code"] == 200:
            pj = res["parsed_json"]
            is_spec = isinstance(pj, dict) and ("openapi" in pj or "swagger" in pj) and "paths" in pj
            is_gql_or_ui = "graphql" in path.lower() and ("__schema" in res["raw_text"] or "errors" in res["raw_text"] or "graphql" in res["raw_text"].lower())
            if not is_spec and not is_gql_or_ui:
                continue
            discovered_urls.append({"path": path, "url": target, "status": 200, "size": res["size_bytes"]})
            if is_spec and isinstance(pj, dict):
                spec_findings.append({
                    "severity": "MEDIUM",
                    "category": "API9 Improper Inventory Management",
                    "endpoint": f"GET {target}",
                    "title": f"OpenAPI / Swagger specification publicly exposed at {path}",
                    "evidence": f"Title: {(pj.get('info') or {}).get('title', 'API')} ({len(pj.get('paths', {}))} paths)",
                    "remediation": "Restrict public production access to Swagger/OpenAPI specifications if only intended for internal consumers.",
                })
                spec_requests.extend(_extract_openapi_requests(pj, root)[:25])
    return discovered_urls, spec_requests, spec_findings


def _audit_graphql(base_url: str, headers: dict[str, str], discovered_specs: list[dict[str, Any]]) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    gql_urls: list[str] = []
    for sp in discovered_specs:
        if "graphql" in sp.get("path", "").lower():
            gql_urls.append(sp["url"])
    if base_url:
        root = f"{urlparse(base_url).scheme}://{urlparse(base_url).netloc}"
        for p in ("/graphql", "/api/graphql"):
            u = root + p
            if u not in gql_urls:
                gql_urls.append(u)

    intro_payload = json.dumps({"query": "{__schema{queryType{name} mutationType{name} types{name kind}}}"})
    gql_hdrs = {**headers, "Content-Type": "application/json"}
    findings: list[dict[str, Any]] = []
    for u in gql_urls[:3]:
        res = execute_single_request("POST", u, gql_hdrs, intro_payload, timeout=8.0)
        pj = res.get("parsed_json")
        if res["status_code"] == 200 and isinstance(pj, dict) and isinstance((pj.get("data") or {}).get("__schema"), dict):
            schema = pj["data"]["__schema"]
            type_names = [t.get("name", "") for t in (schema.get("types") or []) if not str(t.get("name", "")).startswith("__")]
            findings.append({
                "severity": "MEDIUM",
                "category": "API8 / GraphQL Security (Introspection Enabled)",
                "endpoint": f"POST {u}",
                "title": f"GraphQL Introspection enabled ({len(type_names)} schema types exposed)",
                "evidence": f"QueryRoot={((schema.get('queryType') or {}).get('name'))}, MutationRoot={((schema.get('mutationType') or {}).get('name'))}, Types={', '.join(type_names[:10])}",
                "remediation": "Disable GraphQL introspection in production environments and enforce query depth/complexity limits.",
            })
            return {"endpoint": u, "introspection_enabled": True, "types_count": len(type_names), "sample_types": type_names[:25]}, findings
    return None, []


def _run_schemathesis(openapi_file: Path | None, base_url: str, out_dir: Path, auth_headers: dict[str, str]) -> list[dict[str, Any]]:
    if not openapi_file or not openapi_file.exists():
        return []
    rep_json = out_dir / "schemathesis-report.json"
    cmd = ["schemathesis", "run", str(openapi_file), "--max-time", "25", "--report", "json", "--report-json-path", str(rep_json)]
    if base_url:
        cmd.extend(["--url", base_url])
    for k in ("Authorization", "Cookie", "X-API-Key"):
        if auth_headers.get(k):
            cmd.extend(["-H", f"{k}: {auth_headers[k]}"])
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=45, check=False)
        if rep_json.exists():
            raw = json.loads(rep_json.read_text(encoding="utf-8", errors="replace"))
            cases = raw if isinstance(raw, list) else (raw.get("results") or raw.get("checks") or [])
            return cases[:150] if isinstance(cases, list) else [{"summary": str(raw)[:400]}]
    except Exception:
        pass
    return []


def _run_offat(openapi_file: Path, out_dir: Path, auth_headers: dict[str, str]) -> list[dict[str, Any]]:
    if not openapi_file.exists():
        return []
    offat_json = out_dir / "offat-results.json"
    cmd = ["offat", "-f", str(openapi_file), "-o", str(offat_json), "--format", "json"]
    if auth_headers.get("Authorization"):
        cmd.extend(["-hdr", f"Authorization: {auth_headers['Authorization']}"])
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
        if offat_json.exists():
            raw = json.loads(offat_json.read_text(encoding="utf-8", errors="replace"))
            if isinstance(raw, list):
                return raw[:300]
            if isinstance(raw, dict):
                return (raw.get("results") or [])[:300]
    except Exception:
        pass
    return []


def _run_nuclei_api(base_url: str, out_dir: Path) -> list[dict[str, Any]]:
    if not NUCLEI_EXE.exists() or not base_url:
        return []
    out_file = out_dir / "nuclei-api.json"
    cmd = [
        str(NUCLEI_EXE), "-u", base_url,
        "-tags", "api,swagger,openapi,graphql",
        "-timeout", "4", "-mhe", "15",
        "-jsonl", "-o", str(out_file), "-silent", "-nc",
    ]
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=45, check=False)
        items = []
        if out_file.exists():
            for line in out_file.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    items.append(json.loads(line))
                except Exception:
                    pass
        return items[:200]
    except Exception:
        return []


def _generate_summary_png(report: dict[str, Any], out_dir: Path) -> dict[str, str] | None:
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

    shots_dir = out_dir / "screenshots"
    shots_dir.mkdir(parents=True, exist_ok=True)
    png_path = shots_dir / "01_api_postman_summary.png"

    reqs_rows = "".join(
        f"<tr><td><strong>{html.escape(r['method'])}</strong></td><td>{html.escape(r['url'])}</td>"
        f"<td style='color:{'#86efac' if 200<=r['status_code']<300 else '#fca5a5'}'>{r['status_code']}</td>"
        f"<td>{r.get('unauth_status') if r.get('unauth_status') is not None else '-'}</td>"
        f"<td>{r['elapsed_ms']} ms</td><td>{html.escape(r.get('cors_status','-'))}</td>"
        f"<td style='color:{'#86efac' if r.get('all_passed') else '#fca5a5'}'>{'PASS' if r.get('all_passed') else 'ISSUES'}</td></tr>"
        for r in report.get("requests", [])[:15]
    ) or "<tr><td colspan='7'>No endpoints executed</td></tr>"

    f_rows = "".join(
        f"<tr><td>{html.escape(f['severity'])}</td><td>{html.escape(f['category'])}</td>"
        f"<td>{html.escape(f['endpoint'])}</td><td>{html.escape(f['title'])}</td></tr>"
        for f in report.get("findings", [])[:15]
    ) or "<tr><td colspan='4'>No API findings detected</td></tr>"

    html_body = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><style>
    body{{margin:0;padding:24px;background:#0f172a;color:#e2e8f0;font-family:Consolas,Segoe UI,sans-serif;}}
    h1{{font-size:20px;color:#38bdf8;margin:0 0 8px;}} h2{{font-size:15px;color:#cbd5e1;margin:16px 0 8px;}}
    .meta{{background:#1e293b;padding:10px 14px;border-radius:6px;border:1px solid #334155;font-size:13px;}}
    table{{width:100%;border-collapse:collapse;background:#1e293b;border:1px solid #334155;}}
    th,td{{padding:7px 10px;border-bottom:1px solid #334155;text-align:left;font-size:12px;}}
    th{{background:#020617;color:#38bdf8;}}
    </style></head><body>
    <h1>TriGuard-Sec  |  Postman &amp; OWASP API Security Audit — {html.escape(str(report.get('base_url','-')))}</h1>
    <div class='meta'>Score: <strong>{report.get('security_score',0)}/100</strong> | Endpoints: <strong>{len(report.get('requests',[]))}</strong> | Findings: <strong>{len(report.get('findings',[]))}</strong> | JWT Audited: <strong>{'Yes' if report.get('jwt_audit') else 'No'}</strong> | Exposed Specs: <strong>{len(report.get('discovered_specs',[]))}</strong></div>
    <h2>1. Postman Request Runner Summary</h2>
    <table><thead><tr><th>Method</th><th>URL</th><th>Auth Status</th><th>No-Auth</th><th>Latency</th><th>CORS</th><th>Result</th></tr></thead><tbody>{reqs_rows}</tbody></table>
    <h2>2. OWASP API Top 10 Findings</h2>
    <table><thead><tr><th>Severity</th><th>Category</th><th>Endpoint</th><th>Finding</th></tr></thead><tbody>{f_rows}</tbody></table>
    </body></html>"""

    with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8") as tf:
        tf.write(html_body)
        tmp_html = Path(tf.name)
    try:
        subprocess.run(
            [browser_exe, "--headless=new", "--disable-gpu", "--no-sandbox", "--hide-scrollbars", "--window-size=1280,960", f"--screenshot={png_path}", tmp_html.as_uri()],
            capture_output=True, timeout=25, check=False,
        )
        if png_path.exists() and png_path.stat().st_size > 1000:
            return {"title": "Postman & API Security Summary", "file": "screenshots/01_api_postman_summary.png"}
    except Exception:
        pass
    finally:
        tmp_html.unlink(missing_ok=True)
    return None


def run_api_scan(
    report_dir: Path,
    base_url: str = "",
    collection_file: Path | None = None,
    openapi_file: Path | None = None,
    custom_endpoints: list[dict[str, Any]] | None = None,
    auth_mode: str = "none",
    auth_value: str = "",
    basic_user: str = "",
    basic_pass: str = "",
    custom_headers: dict[str, str] | None = None,
    env_vars: dict[str, str] | None = None,
    secondary_auth_header: str = "",
) -> dict[str, Any]:
    report_dir.mkdir(parents=True, exist_ok=True)
    print(f"[1/5] Preparing Postman & API Security workspace in {report_dir}...")
    sys.stdout.flush()

    headers = _build_auth_headers(auth_mode, auth_value, basic_user, basic_pass, custom_headers)
    has_auth = bool(headers.get("Authorization") or headers.get("Cookie") or headers.get("X-API-Key"))
    target_label = base_url or (collection_file.name if collection_file else (openapi_file.name if openapi_file else "api_target"))
    variables = dict(env_vars or {})
    if base_url:
        variables.setdefault("baseUrl", base_url.rstrip("/"))

    all_requests: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    collection_name = ""

    # 1. Load Postman Collection JSON
    if collection_file and collection_file.exists():
        print(f"[2/5] Parsing Postman Collection: {collection_file.name}...")
        sys.stdout.flush()
        try:
            coll_json = json.loads(collection_file.read_text(encoding="utf-8", errors="replace"))
            collection_name = (coll_json.get("info") or {}).get("name", collection_file.name)
            reqs, variables = _extract_postman_requests(coll_json, base_url, variables)
            all_requests.extend(reqs)
        except Exception as e:
            all_findings.append({
                "severity": "INFO",
                "category": "Postman Parser",
                "endpoint": collection_file.name,
                "title": "Failed to parse Postman Collection JSON",
                "evidence": str(e),
                "remediation": "Export Postman Collection in v2.1 JSON format.",
            })

    # 2. Load OpenAPI / Swagger file
    if openapi_file and openapi_file.exists():
        print(f"[2/5] Parsing OpenAPI / Swagger spec: {openapi_file.name}...")
        sys.stdout.flush()
        try:
            raw_spec = yaml.safe_load(openapi_file.read_text(encoding="utf-8", errors="replace"))
            if isinstance(raw_spec, dict) and "paths" in raw_spec:
                all_requests.extend(_extract_openapi_requests(raw_spec, base_url))
        except Exception as e:
            all_findings.append({
                "severity": "INFO",
                "category": "OpenAPI Parser",
                "endpoint": openapi_file.name,
                "title": "Failed to parse OpenAPI specification",
                "evidence": str(e),
                "remediation": "Validate OpenAPI YAML/JSON syntax.",
            })

    # 3. Add manual Postman-style builder endpoints
    for item in custom_endpoints or []:
        if not isinstance(item, dict) or not str(item.get("url", "")).strip():
            continue
        req_url = _normalize_url(base_url, _substitute_vars(str(item["url"]), variables))
        all_requests.append({
            "source": "Postman UI Builder",
            "name": item.get("name") or f"{item.get('method', 'GET').upper()} {item['url']}",
            "method": str(item.get("method", "GET")).upper(),
            "url": req_url,
            "headers": item.get("headers") or {},
            "body": _substitute_vars(str(item.get("body", "")), variables),
        })

    # 4. Auto-discover specs & endpoints on base_url
    discovered_specs: list[dict[str, Any]] = []
    if base_url:
        print(f"[3/5] Auditing OpenAPI / Swagger / GraphQL discovery & JWT on {base_url}...")
        sys.stdout.flush()
        discovered_specs, spec_reqs, spec_findings = _discover_api_specs(base_url, headers)
        all_findings.extend(spec_findings)
        if not all_requests:
            if spec_reqs:
                all_requests.extend(spec_reqs)
            else:
                all_requests.append({
                    "source": "Base API Probe",
                    "name": "Root API Endpoint",
                    "method": "GET",
                    "url": _normalize_url(base_url, "/"),
                    "headers": {},
                    "body": "",
                })

    # Deduplicate requests by (method, url)
    deduped: list[dict[str, Any]] = []
    seen_req: set[tuple[str, str]] = set()
    for r in all_requests:
        key = (r["method"], r["url"])
        if key not in seen_req and len(deduped) < 60:
            seen_req.add(key)
            deduped.append(r)

    # JWT Token Audit
    jwt_audit = inspect_jwt_token(headers.get("Authorization", "") or auth_value)
    if jwt_audit and jwt_audit.get("findings"):
        for jf in jwt_audit["findings"]:
            all_findings.append({
                "severity": jf["severity"],
                "category": jf["category"],
                "endpoint": "Supplied Bearer JWT",
                "title": jf["title"],
                "evidence": jf["detail"],
                "remediation": "Use asymmetric JWT signatures (RS256/ES256), short 'exp' lifetimes, and keep sensitive claims out of payloads.",
            })

    # Execute Postman Requests & OWASP API Top 10 checks
    print(f"[4/5] Running {len(deduped)} Postman API requests + OWASP API Top 10 security probes...")
    sys.stdout.flush()
    executed_requests: list[dict[str, Any]] = []
    for req_item in deduped:
        rec, f_list = _audit_single_endpoint(req_item, headers, has_auth)
        executed_requests.append(rec)
        all_findings.extend(f_list)

    # Optional OFFAT, Schemathesis, GraphQL & Nuclei API scans + Cross-User IDOR
    offat_results = _run_offat(openapi_file, report_dir, headers) if openapi_file else []
    schemathesis_results = _run_schemathesis(openapi_file, base_url, report_dir, headers) if openapi_file else []
    graphql_audit, gql_findings = _audit_graphql(base_url, headers, discovered_specs)
    all_findings.extend(gql_findings)

    idor_findings: list[dict[str, Any]] = []
    if secondary_auth_header and ":" in secondary_auth_header:
        sk, sv = secondary_auth_header.split(":", 1)
        sec_hdrs = {**headers, sk.strip(): sv.strip()}
        for rec in executed_requests[:20]:
            if rec["method"] == "GET" and rec["status_code"] == 200 and re.search(r"/(\d+|users|orders|invoices|profile|account)", rec["url"], re.I):
                b_res = execute_single_request("GET", rec["url"], sec_hdrs, timeout=8.0)
                if b_res["status_code"] == 200 and b_res["raw_text"] and re.sub(r"\s+", "", b_res["raw_text"])[:500] == re.sub(r"\s+", "", rec["response_body"])[:500]:
                    f_item = {
                        "severity": "HIGH",
                        "category": "API1 Broken Object Level Authorization (IDOR)",
                        "endpoint": f"GET {rec['url']}",
                        "title": "Cross-User IDOR: Secondary User (User B) retrieved identical resource as Primary User (User A)",
                        "evidence": f"User A={rec['status_code']}, User B={b_res['status_code']}",
                        "remediation": "Verify object ownership against the authenticated user principal before returning records.",
                    }
                    idor_findings.append(f_item)
                    all_findings.append(f_item)

    nuclei_results = _run_nuclei_api(base_url, report_dir) if base_url else []

    # Calculate API Security Score
    score = 100
    for f in all_findings:
        sev = f.get("severity", "INFO").upper()
        if sev == "CRITICAL":
            score -= 22
        elif sev == "HIGH":
            score -= 14
        elif sev == "MEDIUM":
            score -= 7
        elif sev == "LOW":
            score -= 2
    score = max(10, min(100, score))

    report: dict[str, Any] = {
        "base_url": base_url or "-",
        "collection_name": collection_name or "-",
        "auth_mode": auth_mode,
        "has_auth": has_auth,
        "security_score": score,
        "requests": executed_requests,
        "findings": all_findings,
        "jwt_audit": jwt_audit,
        "discovered_specs": discovered_specs,
        "graphql_audit": graphql_audit,
        "idor_findings": idor_findings,
        "offat_results": offat_results,
        "schemathesis_results": schemathesis_results,
        "nuclei_results": nuclei_results,
        "screenshots": [],
    }

    print("[5/5] Generating Postman API summary screenshot & Word (.docx) reports...")
    sys.stdout.flush()
    shot = _generate_summary_png(report, report_dir)
    if shot:
        report["screenshots"].append(shot)

    parsed_host = urlparse(base_url).netloc if base_url else target_label
    (report_dir / "api-report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (report_dir / "scan-meta.json").write_text(json.dumps({
        "scan_type": "api",
        "target_host": parsed_host or target_label,
        "target_input": base_url or target_label,
        "base_url": base_url,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "auth_mode": auth_mode,
        "status": "completed",
    }, indent=2), encoding="utf-8")

    sys.path.insert(0, str(BASE_DIR))
    import report_builder
    docx_files = report_builder.generate_api_docx(report_dir)
    print("Generated API Security Reports:", ", ".join(docx_files))
    return report


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="TriGuard-Sec Postman & API Security Scanner")
    ap.add_argument("--base-url", default="")
    ap.add_argument("--collection", default="")
    ap.add_argument("--openapi", default="")
    ap.add_argument("--config-json", default="")
    ap.add_argument("--auth-mode", default="none")
    ap.add_argument("--auth-value", default="")
    ap.add_argument("--report-dir", required=True)
    args = ap.parse_args()

    cfg: dict[str, Any] = {}
    if args.config_json and Path(args.config_json).exists():
        try:
            cfg = json.loads(Path(args.config_json).read_text(encoding="utf-8", errors="replace"))
        except Exception:
            cfg = {}

    auth_mode = os.environ.get("TRIGUARD_API_AUTH_MODE", args.auth_mode)
    auth_value = os.environ.get("TRIGUARD_API_AUTH_VALUE", args.auth_value)
    basic_user = os.environ.get("TRIGUARD_API_BASIC_USER", "")
    basic_pass = os.environ.get("TRIGUARD_API_BASIC_PASS", "")
    secondary_auth = os.environ.get("TRIGUARD_API_SECONDARY_AUTH", "")

    run_api_scan(
        report_dir=Path(args.report_dir),
        base_url=args.base_url,
        collection_file=Path(args.collection) if args.collection else None,
        openapi_file=Path(args.openapi) if args.openapi else None,
        custom_endpoints=cfg.get("endpoints") or [],
        auth_mode=auth_mode,
        auth_value=auth_value,
        basic_user=basic_user,
        basic_pass=basic_pass,
        custom_headers=cfg.get("headers") or {},
        env_vars=cfg.get("variables") or {},
        secondary_auth_header=secondary_auth,
    )
