# TriGuard-Sec

Unified **Web UI + PowerShell/Python CLI** security scanning suite for **authorized** targets across four platforms:
- **Web App** (Blackbox & Greybox authenticated, Nmap SSL/Ciphers, WordPress, ZAP Deep, Burp Pro/XML, Domains & IPs)
- **API / Postman** (Postman Collection v2.0/v2.1 & OpenAPI runner, live JSON Request/Response Inspector, OWASP API Top 10 checks, JWT/CORS/BOLA diff, OFFAT & Nuclei API)
- **Mobile Apps** (`.apk` / `.aab` / `.ipa` with MobSFScan, APKLeaks, JADX, Androguard & optional MobSF Server / Ostorlab)
- **Thick-Client Desktop Apps** (`.exe` / `.dll` / `.msi` / `.zip` with Winchecksec, pefile, LIEF, Authenticode & YARA)

All modes include **automated visual evidence screenshots**, **separate Microsoft Word (`.docx`) / PDF reports**, a built-in **`? Help & Steps`** guide directly inside the Web UI, and a collapsible **Latest Critical CVEs & Defensive Advisory** ticker.

---

## Screenshots (Web UI Dashboard)

### 1. Web App Launcher, Overview KPIs, Word Downloads & Bottom-Right CVE Ticker
![Web UI Overview and Word Downloads](docs/screenshots/ui-overview.png)

### 2. Postman-Style API Workspace, Live Request Runner & JSON Inspector
![Postman Request Runner and Live JSON Inspector](docs/screenshots/ui-api-postman.png)

### 3. OWASP API Top 10 Vulnerabilities, Evidence & Remediation View
![OWASP API Top 10 Vulnerabilities](docs/screenshots/ui-api-vulns.png)

### 4. Mobile Application Scanner (`.apk` / `.aab` / `.ipa` — MobSFScan, APKLeaks, JADX & `MobSF_Report.pdf`)
![Mobile Application Scanner UI](docs/screenshots/ui-mobile-mode.png)

### 5. Thick-Client Security Scanner (`.exe` / `.dll` / `.msi` / `.zip` — Winchecksec, pefile, LIEF & YARA)
![Thick Client Security Scanner UI](docs/screenshots/ui-thickclient-mode.png)

### 6. Defensive CVE Root Cause & Remediation Lookup Modal
![Defensive CVE Advisory Lookup](docs/screenshots/ui-cve-advisory.png)

### 7. Built-in UI Help & Step-by-Step Guide (Web, API/Postman, Mobile, Thick Client & CLI)
![Built-in UI Help and Step-by-Step Guide](docs/screenshots/ui-help-guide.png)

### 8. Greybox Authenticated Scan (Form Login / Cookie / Header) & Live Scan Status
![Greybox Auth and Live Scan Status](docs/screenshots/ui-greybox-live.png)

### 9. Per-Tool Analysis: SSL/TLS Certificates & Cipher Suites
![SSL/TLS and Ciphers Tab](docs/screenshots/ui-ssl-ciphers.png)

### 10. Automated Visual Evidence (Screenshots Tab & Embedded in `.docx`)
![Screenshots Tab](docs/screenshots/ui-screenshots-tab.png)

### 11. Searchable CVE/CWE Vulnerability Report (Description, Impact, Mitigation & References)
![Searchable CVE and CWE Findings Report](docs/screenshots/ui-vuln-search.png)

---

## Included Security Engines & Files

| Tool / File | What It Does |
| :--- | :--- |
| **Nmap** | TCP port discovery, service/version detection (`-sV`), HTTP methods audit (`http-methods`), and SSL/TLS cipher grades & certificate validity (`ssl-enum-ciphers`, `ssl-cert`) |
| **ffuf** | Directory discovery & Admin/Auth forced browsing (`/admin`, `/auth/v1`, `/api/v1/auth`, `/wp-admin`, `/graphql`, etc.) grouped by HTTP response status (`200`, `301`, `302`, `401`, `403`, etc.) with automatic false-positive suppression (drops any `(status, size)` or HTTP `403` cluster occurring `> 60` times) |
| **Katana** | Fast endpoint crawler strictly scoped to the target domain (`-fs dn`) |
| **Web Audit (`modules/web_audit.py`)** | HTTP security header audit, Software/Version inventory, **WordPress + Plugin/Theme/User enumeration**, **JS bundle scanning for API endpoints & masked secrets/DB strings**, and **automated headless browser PNG screenshots** |
| **Nuclei** | SSL/TLS checks (`ssl/`) + tech/version detection + target-scoped CVE/exposure checks + WordPress templates + active DAST fuzzing (`-dast`) |
| **OWASP ZAP (Deep Mode)** | Auto-selects a free local port (avoids `8080` conflicts), imports all discovered URLs, runs **Traditional Spider + Headless Chrome AJAX Spider** (for React/Angular/Vue SPAs), and supports Greybox auth via ZAP Replacer |
| **Wapiti3 & Dalfox** | Automated web vulnerability scanning (**Wapiti3**: XSS/SQLi/Command Injection/LFI/SSRF/XXE + **Dalfox**: dedicated active XSS checks on parameterized URLs) |
| **Arjun** | Hidden HTTP query parameter discovery on endpoints |
| **Gitleaks, Semgrep & Trivy** | **Gitleaks** scans fetched JS bundles & repos for secrets; **Semgrep** (SAST) & **Trivy** (`trivy fs` SCA/CVEs) scan an optional local source/repo folder (`-SourceDir`) |
| **Burp Suite Integration** | Optional `-BurpProxy` traffic forwarding to populate Burp's Site Map + `-BurpReportFile` XML importer into the UI & Word reports |
| **OWASP OFFAT & Nikto** | OpenAPI security fuzzing (when an OpenAPI spec is given) + optional Nikto scan (when installed) |
| **API / Postman Scanner (`modules/api_postman_scanner.py`)** | Dedicated Postman-style API tester & OWASP API Top 10 scanner: Postman Collections (`.json`), OpenAPI/Swagger, **Schemathesis** property tests, **GraphQL introspection audit**, Auth vs No-Auth & **Cross-User IDOR** diff, JWT audit, CORS reflection, rate-limit, excessive JSON exposure (masked), OFFAT & Nuclei API |
| **Mobile Scanner (`modules/mobile_scanner.py`)** | Zero-Docker `.apk`/`.aab`/`.ipa` static audit: Androguard / `Info.plist`, **JADX** decompiler, **MobSFScan (SAST)**, **APKLeaks**, automatic **`MobSF_Report.pdf`**, plus optional **Official MobSF Server** & **Ostorlab** |
| **Thick-Client Scanner (`modules/thickclient_scanner.py`)** | Defensive `.exe`/`.dll`/`.msi`/`.zip` audit: **Winchecksec** + **pefile** + **LIEF** (ASLR/DEP/CFG/SafeSEH), **Authenticode** (`signify`), **Mandiant capa** (capabilities) + **FLOSS** (stack/decoded strings), entropy/PDB/DLL imports, **YARA**, `.config` checks & masked secrets/URLs |
| **`Launch_Security_UI.bat` / `ui/`** | Auto-restarting local FastAPI Web Dashboard (`http://127.0.0.1:8787`) with **`? Help & Steps`** guide and collapsible **Latest Critical CVEs & Alerts** ticker |
| **`run-scan.ps1`** | Unified PowerShell CLI orchestrator |
| **`report_builder.py` & `modules/vuln_kb.py`** | Enriches findings across Web, API, Mobile, and Thick Client with **CVE/CWE mappings, Description, Impact, Mitigation, and official Reference links**, generates separate formatted Word (`.docx`) reports (`13_Detailed_CVE_CWE_Impact_Mitigation_Report.docx`), and produces official-layout `MobSF_Report.pdf` reports |
| **`install.ps1`** | One-command Windows installer for a fresh PC |

---

## How to Download & Set Up on Any Windows PC

### Option A: Clone with Git (Recommended)
```powershell
git clone https://github.com/tirumaniranjith-web/TriGuard-Sec.git
cd TriGuard-Sec
.\install.ps1
```

### Option B: Download ZIP from GitHub (No Git Required)
1. Click the green **`<> Code`** button at the top of this repository → **Download ZIP**.
2. Extract the ZIP folder (e.g., to `C:\SecurityScanner`).
3. Open PowerShell inside that folder and run:
   ```powershell
   Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
   .\install.ps1
   ```

After `install.ps1` finishes, **open a new PowerShell window** so updated `PATH` entries take effect.

---

## How to Use — Mode 1: Web UI Dashboard (Recommended)

1. Double-click **`Launch_Security_UI.bat`** (or run `python ui\app.py`).
2. Your browser opens **`http://127.0.0.1:8787`**.
3. **Configure your scan on the left panel:**
   * Enter **Target Domain, IP, or URL** (e.g., `http://localhost:3000`, `staging.example.com`, or `192.168.1.25`).
   * Keep the scanners you want checked (`Nmap`, `Dirs & Admin Forced Browse`, `Katana`, `JS/API/WP/Screenshots`, `Nuclei`, `OWASP ZAP (Deep)`, `Wapiti`, `OFFAT`).
   * **Scan Options:**
     * Check **Safe Passive-Only** for non-intrusive checks on live/production domains.
     * Leave **Safe Passive-Only** unchecked on authorized staging/local test apps to run full active fuzzing (`ZAP activeScan` + `Nuclei -dast` + `Wapiti` active XSS/SQLi).
     * Check **Full 65k Nmap Ports** to scan all 65,535 TCP ports instead of the top 1,000.
   * **Optional API & Burp fields:**
     * Enter an **OpenAPI / Swagger Path** to enable ZAP OpenAPI, Nuclei OpenAPI, Wapiti Swagger, and OFFAT checks.
     * Enter a **Burp Proxy URL** (e.g. `http://127.0.0.1:8081`) or **Burp XML Report Path** to integrate with Burp Suite.
   * **Optional Greybox Authenticated Scan:**
     * Choose `Bearer / API Key Header`, `Session Cookie`, or `Form Login (URL + Credentials)` (passwords are kept in memory only for login and never written to disk or reports).
4. Click **Start Scan**. Watch real-time progress in the **Stage** banner, sidebar log, or click **Expand Log** / the **Live Scan Status** tab.
5. **Review results across separate tool tabs:**
   * **Overview & Word (.docx)** — KPI counts and 1-click `.docx` downloads
   * **Nmap Ports & Methods**, **SSL/TLS & Ciphers**, **Directory & Admin Paths** (filterable by `HTTP 200`, `301`, `403`, etc.), **APIs & JS Secrets**, **Software & Versions**, **WordPress & Plugins**, **Nuclei (Scoped)**, **OWASP ZAP** (with `High-Confidence` true-positive filter), **Wapiti**, **Burp Suite**, **Server Audit / Nikto**, **Screenshots**, and **OFFAT API**.

---

## How to Use — Mode 2: PowerShell CLI

Open a new PowerShell window inside the repository folder:

```powershell
# 1. Safe passive scan on an authorized domain (recommended first run)
.\run-scan.ps1 -Target "example.com" -PassiveOnly

# 2. Full active scan on a local or staging web app (e.g. local Juice Shop)
.\run-scan.ps1 -Target "http://localhost:3000"

# 3. Full 65,535-port Nmap + web + TLS scan on an IP
.\run-scan.ps1 -Target "192.168.1.25" -FullPorts

# 4. Run only selected tools
.\run-scan.ps1 -Target "staging.example.com" -Tools "nmap,ffuf,webaudit,nuclei"

# 5. Greybox authenticated scan with Form Login
.\run-scan.ps1 -Target "https://staging.example.com" -AuthMode form -LoginUrl "https://staging.example.com/login" -Username "testuser" -Password "YOUR_TEST_PASSWORD"

# 6. Greybox API + Web scan with Bearer token & OpenAPI spec
.\run-scan.ps1 -Target "https://api.example.com" -AuthMode header -AuthHeader "Authorization: Bearer YOUR_TOKEN" -OpenApiFile ".\openapi.yaml"

# 7. Forward Nuclei/Wapiti through Burp Proxy, trigger Burp Pro REST API, and/or import Burp XML report
.\run-scan.ps1 -Target "http://localhost:3000" -BurpProxy "http://127.0.0.1:8081" -BurpReportFile ".\burp.xml"
.\run-scan.ps1 -Target "http://localhost:3000" -BurpApiUrl "http://127.0.0.1:1337" -BurpApiKey "YOUR_BURP_PRO_KEY"

# 8. Scan an Android (.apk/.aab) or iOS (.ipa) mobile app via CLI
python .\modules\mobile_scanner.py --file "C:\path\to\app.apk" --report-dir ".\reports\mobile_app"

# 9. Scan a Windows Thick-Client (.exe, .dll, .msi, or .zip) via CLI
python .\modules\thickclient_scanner.py --file "C:\path\to\App.exe" --report-dir ".\reports\thick_app"

# 10. Scan a REST API using Postman Collection / OpenAPI via CLI
python .\modules\api_postman_scanner.py --base-url "https://api.example.com" --collection ".\collection.json" --auth-mode bearer --auth-value "YOUR_TOKEN" --report-dir ".\reports\api_scan"
```

---

## Dedicated API & Postman Security Testing (`API / Postman`)

Switch the top-left mode pill to **`API / Postman`** when scanning REST/GraphQL APIs so they are tested as APIs (instead of generic HTML web pages):
1. **Inputs Supported:**
   * **Base API URL** (automatically probes `/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/graphql`)
   * **Postman Collection (`.json` v2.0/v2.1)** upload (expands `{{variables}}` & folder items)
   * **OpenAPI / Swagger (`.yaml`/`.json`)** upload (feeds both the request runner and **OFFAT** fuzzer)
   * **Interactive Postman Request Builder:** Add custom `GET`/`POST`/`PUT`/`PATCH`/`DELETE`/`OPTIONS` endpoints and JSON bodies, or click **`Send`** on any row to preview live JSON + findings immediately.
2. **Postman Authorization:** Supports **No Auth**, **Bearer JWT/Token**, **API Key**, **Session Cookie**, and **Basic Auth** + Custom Headers.
3. **OWASP API Top 10 Security Checks:**
   * **API1 / API2 (Auth & BOLA Diff):** Compares Authenticated vs Unauthenticated responses on protected routes.
   * **API2 / API3 (JWT & Sensitive JSON Leaks):** Decodes supplied JWTs offline (`alg=none`, missing `exp`, sensitive claims) and recursively scans JSON responses for masked keys like `passwordHash`, `secret`, `token`, `ssn`, or stack traces.
   * **API4 / API8 / API9:** Audits rate-limit headers (`X-RateLimit-Limit`), dynamic CORS Origin reflection with credentials, HSTS/transport security, plus **OFFAT** and **Nuclei API** templates.
4. **Generated API Word Reports:** `00_API_Security_Executive_Report.docx`, `01_Postman_Requests_and_Responses_Report.docx`, `02_API_Vulnerabilities_and_OFFAT_Report.docx`.

---

## Mobile Application Security Scanning (`.apk` / `.aab` / `.ipa`)

1. Open **`http://127.0.0.1:8787`**, switch the top-left mode pill to **`Mobile (.apk/.ipa)`**, and upload your binary.
2. **Built-in Local Pipeline (Zero Docker Required):**
   * **Android (`.apk` / `.aab`):** Androguard (Manifest flags, signing certs, permissions, exported components) + **JADX** decompiler + **MobSFScan** (MobSF's official SAST rules) + **APKLeaks** (secrets, tokens, API endpoints) + deep code/URL audit.
   * **iOS (`.ipa`):** `Info.plist` / App Transport Security (`NSAllowsArbitraryLoads`) / URL Schemes / Provisioning (`get-task-allow`) + **MobSFScan (iOS)** + Mach-O binary strings secret & API extraction.
3. **Optional Official MobSF Server & Ostorlab:**
   * Enter a running **MobSF Server URL + API Key** (e.g., `http://127.0.0.1:8000`) to also upload, scan, and download **`MobSF_Official_Report.pdf`** + JSON.
   * Enter an **Ostorlab Cloud API Key** (or install & start **Docker Desktop** locally) to run **Ostorlab (`oxo`)** scans; otherwise Ostorlab is safely skipped while all built-in analyzers still complete.
4. Click **Start Scan**, inspect tabs (`Mobile Overview & MobSF Reports`, `Manifest / Plist & Permissions`, `MobSFScan Code SAST`, `APKLeaks Secrets & APIs`, `MobSF Server & Ostorlab`), and download `.pdf` + `.docx` reports:
   * **`MobSF_Report.pdf`** *(automatically generated print-ready MobSF PDF report on every mobile scan—zero Docker required)*
   * `00_Mobile_MobSF_Report.docx`, `01_MobSFScan_Code_SAST_Report.docx`, `02_APKLeaks_Secrets_Endpoints_Report.docx` (+ `MobSF_Official_Report.pdf` when connected to an external MobSF Server).

---

## Thick-Client Security Scanning (`.exe` / `.dll` / `.msi` / `.zip`)

1. Switch the top-left mode pill to **`Thick Client (.exe/.zip)`** and upload a Windows executable, DLL, installer, or zipped desktop app package (including `.config` / `.json` files).
2. **Automated Defensive Binary & Configuration Checks:**
   * **Binary Hardening & Compiler Mitigations:** **winchecksec** + **pefile** + **LIEF** inspect **ASLR**, **High-Entropy VA**, **DEP/NX**, **CFG**, **SafeSEH**, **RFG**, **GS**, **Authenticode** signatures (via `signify` & PowerShell), PDB path leaks, and RWX/high-entropy sections.
   * **DLL & API Import Audit:** Lists imported Windows DLLs, flags legacy unsafe C APIs, and checks missing security mitigations across bundled binaries.
   * **Configuration, YARA & Secrets Audit:** Scans `.config`, `.json`, `.xml`, Electron/binary strings, and **YARA** rules for `debug="true"`, `customErrors mode="Off"`, masked hardcoded secrets/DB strings, and cleartext `http://` vs `https://` backend endpoints, plus generates a hardening summary screenshot (`01_thickclient_hardening.png`).
3. Click **Start Scan**, inspect tabs (`Thick-Client Overview & Word (.docx)`, `Binary Hardening & Signature`, `DLLs, Sections & Entropy`, `Secrets, Configs & Backend URLs`, `Screenshots`), and download the 3 Word reports:
   * `00_ThickClient_Security_Report.docx`, `01_ThickClient_Hardening_and_DLL_Report.docx`, `02_ThickClient_Secrets_Config_Endpoints_Report.docx`.

---

## Live Critical CVE Ticker & Defensive Advisory Lookup

* **Collapsible Bottom-Right Ticker (`Latest Critical CVEs & Alerts`):** Smoothly scrolls live advisories from the **CISA Known Exploited Vulnerabilities (KEV)** feed alongside Critical/High findings detected in your active scan (`Minimize` / `Expand` anytime without blocking the dashboard).
* **CVE Root-Cause & Remediation Lookup (`CVE-YYYY-NNNN`):** Click any scrolling CVE or type a CVE ID into the lookup bar (`Advisory` button) to inspect:
  * **CVSS Score, Severity & CISA KEV status** (queried from **NVD API v2**, **MITRE CVE Services**, and **CISA KEV**)
  * **How This CVE Occurs (Root Cause)** and **CWE Weakness Classification**
  * **Defensive Verification & Remediation Steps** (asset version check, vendor patching, safe passive re-verification, and defense-in-depth hardening) + official vendor links.

---

## Generated Word (`.docx`) Reports

Every scan creates a timestamped folder under `reports\<timestamp>_<target>\` containing separate Word documents:

* `00_Executive_Summary.docx` — overall tool summary, Software/Version inventory, and High/Critical true-positive highlights
* `01_Nmap_Port_Service_SSL_Report.docx` — open ports, service versions, HTTP methods, TLS cipher grades, certificates, + embedded screenshots
* `02_Directory_Discovery_Report.docx` — admin/auth highlights + paths grouped by HTTP response code (`200`, `301`, `403`, etc.) + embedded page screenshots
* `03_Nuclei_Report.docx` — SSL/TLS, web/CVE/tech, and WordPress findings strictly scoped to your target domain
* `04_OWASP_ZAP_Report.docx` — ZAP alerts separated into High/Medium-Confidence findings vs Low/Info alerts
* `05_API_and_JS_Secrets_Report.docx` — discovered API/auth endpoints + masked keys/DB strings found in JS files
* `06_WordPress_Report.docx` — core version, plugins, themes, user enumeration, and WP security checks *(when WordPress is detected)*
* `07_Nikto_WebServer_Report.docx` — HTTP security headers, cookie flags, risky HTTP methods, and Nikto findings
* `08_OFFAT_API_Report.docx` — OpenAPI test results *(when `-OpenApiFile` is provided)*
* `09_Wapiti_Report.docx` — Wapiti findings *(when Wapiti runs and finds issues)*
* `10_Burp_Suite_Report.docx` — imported Burp Suite issues *(when `-BurpReportFile` is provided)*
* `11_Dalfox_Arjun_Parameters_XSS_Report.docx` — Arjun hidden parameter discovery & Dalfox active XSS results *(when findings/params exist)*
* `12_Gitleaks_Semgrep_Trivy_SCA_Report.docx` — Gitleaks secret hits, Semgrep SAST, Trivy dependency CVEs & Cross-User IDOR differential results *(when triggered)*

**API / Postman Scan Reports:**
* `00_API_Security_Executive_Report.docx` — overall API security score, JWT audit, exposed OpenAPI/GraphQL specs & embedded `01_api_postman_summary.png`
* `01_Postman_Requests_and_Responses_Report.docx` — endpoint matrix (Auth vs No-Auth status, latency ms, CORS, security assertions & JSON previews)
* `02_API_Vulnerabilities_and_OFFAT_Report.docx` — OWASP API Top 10 findings + OFFAT fuzzer & Nuclei API results

**Mobile App Scan Reports (`.apk` / `.aab` / `.ipa`):**
* `MobSF_Report.pdf` — print-ready MobSF-style PDF summary with Security Score, KPIs, App Metadata, Manifest/`Info.plist`/ATS findings, Permissions, MobSFScan SAST, masked secrets & extracted endpoints *(generated automatically on every mobile scan)*
* `00_Mobile_MobSF_Report.docx` — app metadata, manifest/`Info.plist` checks, permissions, certificates, and summary
* `01_MobSFScan_Code_SAST_Report.docx` — MobSFScan SAST rules & code findings
* `02_APKLeaks_Secrets_Endpoints_Report.docx` — masked secrets & extracted API endpoints *(plus `MobSF_Official_Report.pdf` when external MobSF Server is configured)*

**Thick-Client Scan Reports (`.exe` / `.dll` / `.msi` / `.zip`):**
* `00_ThickClient_Security_Report.docx` — overall PE hardening score, Authenticode signature, YARA hits & embedded `01_thickclient_hardening.png` screenshot
* `01_ThickClient_Hardening_and_DLL_Report.docx` — ASLR/DEP/CFG/SafeSEH mitigations, sections/entropy, imported DLLs & legacy unsafe APIs
* `02_ThickClient_Secrets_Config_Endpoints_Report.docx` — insecure `.config` flags, masked hardcoded secrets/DB strings & cleartext HTTP vs HTTPS endpoints

*(Scan outputs in `reports/` are excluded by `.gitignore` so private findings are never committed to GitHub.)*

---

> **Disclaimer:** Run security scans only against domains, IPs, and applications you own or have explicit written authorization to test.
