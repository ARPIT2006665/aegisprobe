# AegisProbe

**Zero-dependency cybersecurity posture scanner, repository secret leak auditor, and interactive SOC web dashboard built with Node.js.**

AegisProbe combines real active network/web posture probing, static & git-history secret detection, SARIF CI reporting, an interactive dark-mode SOC web interface, and a built-in localhost practice vulnerable target so you can test everything safely out of the box.

---

## Key Capabilities

- **Async TCP Port & Service Banner Scanner** (`src/scanners/portScanner.js`)
  - Concurrent TCP socket probing (`top` security ports or custom port lists/ranges like `80,443,8000-8010`).
  - Passive & active HTTP banner grabbing plus risk flagging for exposed DB/admin services (`Redis`, `MongoDB`, `MySQL`, `PostgreSQL`, `FTP`, `Telnet`, `RDP`, `SMB`, `Elasticsearch`).
- **TLS / SSL & X.509 Certificate Auditor** (`src/scanners/tlsAuditor.js`)
  - Inspects negotiated protocol (`TLSv1.3`/`TLSv1.2` vs deprecated `TLSv1.0`/`1.1`/`SSLv3`), cipher suites, public key size, CA trust, hostname SAN mismatch, and exact days until expiration.
- **HTTP Security Headers, CORS & Cookie Auditor** (`src/scanners/httpAuditor.js`)
  - Audits `HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options` / `frame-ancestors`, `Referrer-Policy`, and `Permissions-Policy`.
  - Performs an active **CORS reflection probe** (detecting arbitrary `Origin` reflection with `Access-Control-Allow-Credentials: true`), `OPTIONS` method checks (`TRACE`), `Set-Cookie` flag verification (`HttpOnly`, `Secure`, `SameSite`), server version leak checks, stack trace checks, and same-origin `<script>` secret scanning.
- **Soft-404-Calibrated Sensitive Path Discovery** (`src/scanners/pathProber.js`)
  - Probes high-signal exposed assets (`/.env`, `/.git/HEAD`, `/.git/config`, `/actuator/env`, `/phpinfo.php`, `/swagger.json`, `/backup.sql`, `/config.json`, `/.well-known/security.txt`) using baseline 404 hashing and strict content validators to eliminate SPA false positives.
- **Repository & Git-History Secret Leak Scanner** (`src/scanners/secretScanner.js`)
  - Scans files and `git log -p` commit diffs using high-precision credential signatures (AWS, GitHub, Stripe, Google API, Slack, SendGrid, Private Keys, JWTs, DB URIs) plus Shannon entropy heuristics, placeholder filtering, and safe middle-character redaction.
- **Interactive SOC Web Dashboard + Practice Lab** (`src/server/app.js`)
  - Real-time scan progress, SVG security score gauge (`0–100` & `A+`–`F`), filterable findings, port & TLS telemetry views, persistent scan history, one-click report exports, and a built-in **127.0.0.1 Practice Vulnerable Target**.
- **CI-Ready Multi-Format Reports** (`src/reporters/`)
  - Outputs **Terminal Table**, **JSON**, **SARIF v2.1.0** (compatible with GitHub Code Scanning), and **XSS-escaped HTML Executive Reports**.

---

## Architecture

```mermaid
flowchart LR
    CLI["CLI (bin/aegis.js)"] --> ORCH["Scan Orchestrator"]
    UI["SOC Web Dashboard (127.0.0.1:4040)"] --> ORCH
    UI --> SEC["Secret Scanner"]
    CLI --> SEC
    ORCH --> PORTS["TCP Port & Banner Scanner"]
    ORCH --> TLS["TLS / X.509 Auditor"]
    ORCH --> HTTP["HTTP Headers / CORS / Cookies"]
    ORCH --> PATHS["Sensitive Path Prober"]
    ORCH --> SCORE["Scoring Engine (0-100 / A+..F)"]
    SEC --> SCORE
    SCORE --> REP["Reporters (Terminal / JSON / SARIF / HTML)"]
    SCORE --> STORE["Local JSON Store (.aegisprobe/)"]
    LAB["Local Practice Vulnerable Target (127.0.0.1:4100)"] -. safe testing .-> ORCH
```

---

## Requirements

- **Node.js `>= 20.0.0`** (tested on Node 24; uses only Node.js built-in modules—zero external `npm install` packages required).

---

## Quick Start

### 1. Launch the Interactive SOC Web Dashboard

```bash
npm start
```

Open **`http://127.0.0.1:4040`** in your browser:
1. Click **Start Practice Lab** in the top-right to start a safe local vulnerable server (`127.0.0.1`).
2. Click **Scan Lab Target** to watch live scan progress and inspect findings, ports, telemetry, and exports.

### 2. Run a Full Target Scan via CLI

```bash
# Instant self-contained demo (spins up temporary local vulnerable server, scans it, and prints report)
node bin/aegis.js demo --self-test

# Scan a custom target
node bin/aegis.js scan http://127.0.0.1:4100 --ports 80,443,4100

# Export SARIF v2.1.0 for GitHub Code Scanning or HTML executive report
node bin/aegis.js scan http://127.0.0.1:4100 --format sarif --output reports/scan.sarif.json
node bin/aegis.js scan http://127.0.0.1:4100 --format html --output reports/report.html
```

### 3. Audit a Repository for Leaked Secrets

```bash
# Scan working directory + last 20 git commits, failing CI if HIGH or CRITICAL leaks exist
node bin/aegis.js secrets . --git-history --max-commits 20 --fail-on high
```

### 4. Run Automated Tests

```bash
npm test
```

---

## Project Structure

```text
├── bin/aegis.js                 # CLI binary entrypoint
├── src/
│   ├── index.js                 # Public library exports
│   ├── cli.js                   # Command router & flag parser
│   ├── core/
│   │   ├── orchestrator.js      # Coordinates port/HTTP/TLS/path audits
│   │   ├── scoring.js           # Security score (0-100), grades & sorting
│   │   ├── storage.js           # Local scan history persistence
│   │   └── targetParser.js      # URL/host/port-range validation
│   ├── scanners/
│   │   ├── portScanner.js       # Async TCP port & banner scanner
│   │   ├── tlsAuditor.js        # TLS protocol, cipher & X.509 inspector
│   │   ├── httpAuditor.js       # Headers, CORS, cookies, TRACE & JS audit
│   │   ├── pathProber.js        # Soft-404 calibrated endpoint discovery
│   │   └── secretScanner.js     # Regex + Shannon entropy secret detector
│   ├── reporters/
│   │   ├── jsonReporter.js      # Structured JSON export
│   │   ├── sarifReporter.js     # GitHub-compatible SARIF v2.1.0 export
│   │   ├── htmlReporter.js      # Printable HTML executive report
│   │   └── terminalReporter.js  # ANSI color CLI summary
│   ├── demo/
│   │   ├── x509Helper.js        # Pure Node.js RSA X.509 cert generator
│   │   └── vulnerableTarget.js  # Safe localhost practice target
│   └── server/
│       ├── app.js               # SOC Dashboard HTTP & job API server
│       └── public/              # Dark-mode SOC web frontend
├── test/                        # Node.js built-in integration & unit tests
├── .github/workflows/ci.yml     # Automated test + self-audit CI pipeline
├── SECURITY.md
├── CONTRIBUTING.md
└── LICENSE
```

---

## Responsible Use Notice

Use AegisProbe **only** against infrastructure, web applications, and source repositories that you own or have explicit written authorization to assess. Unauthorized scanning may violate applicable laws or terms of service.
