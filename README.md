# AegisProbe

[![AegisProbe CI](https://github.com/ARPIT2006665/aegisprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/ARPIT2006665/aegisprobe/actions/workflows/ci.yml)
![Node.js >= 20](https://img.shields.io/badge/Node.js-%3E%3D20-339933?logo=node.js&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-06b6d4)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)

**Zero-dependency cybersecurity posture scanner, repository secret & supply-chain auditor, Mini-SIEM log threat analyzer, Git pre-commit guard, and interactive SOC web dashboard built with Node.js.**

AegisProbe performs real active network, DNS, TLS, HTTP, and AppSec probing alongside static/git-history secret auditing, dependency supply-chain checks, and log intrusion analysis—complete with SARIF v2.1.0 CI exports and a built-in localhost Practice Lab.

---

## Key Capabilities

- **Async TCP Port & Service Banner Scanner** (`src/scanners/portScanner.js`)
  - Concurrent TCP socket probing (`top` security ports or custom ranges like `80,443,8000-8010`).
  - Passive & HTTP banner grabbing plus risk flagging for exposed DB/admin services (`Redis`, `MongoDB`, `MySQL`, `PostgreSQL`, `FTP`, `Telnet`, `RDP`, `SMB`, `Elasticsearch`).
- **DNS & Email Spoofing Auditor** (`src/scanners/dnsAuditor.js`)
  - Audits **SPF** (`+all`, `?all`, duplicate/missing records), **DMARC** (`p=none` or missing), **CAA** certificate restrictions, **MX** records, and dangling SaaS `CNAME` **Subdomain Takeover** hints.
- **TLS / SSL & X.509 Certificate Auditor** (`src/scanners/tlsAuditor.js`)
  - Inspects negotiated protocol (`TLSv1.3`/`TLSv1.2` vs deprecated `TLSv1.0`/`1.1`/`SSLv3`), cipher suites, key size, CA trust, hostname SAN mismatch, and days until expiration.
- **HTTP Headers, CORS, Cookies & Active AppSec Probes** (`src/scanners/httpAuditor.js`, `src/scanners/appSecProber.js`)
  - Audits `HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Set-Cookie` flags (`HttpOnly`, `Secure`, `SameSite`), `OPTIONS`/`TRACE`, and active **CORS reflection** (`ACAO` + `ACAC: true`).
  - Checks for **Open Redirects** (`?next=`, `?redirect=`, `?url=`), **GraphQL Introspection** (`/graphql`), and **JWT Weaknesses** (`alg: none`, missing `exp`, weak `HS256` HMAC secrets).
- **Soft-404-Calibrated Sensitive Path Discovery** (`src/scanners/pathProber.js`)
  - Probes high-signal exposed assets (`/.env`, `/.git/HEAD`, `/.git/config`, `/actuator/env`, `/phpinfo.php`, `/swagger.json`, `/backup.sql`, `/config.json`, `/.well-known/security.txt`) using baseline 404 hashing and redacted previews.
- **Repository & Git-History Secret Scanner + Pre-Commit Hook** (`src/scanners/secretScanner.js`, `src/core/gitHook.js`)
  - Scans files, staged git diffs (`--staged`), and `git log -p` commits for AWS, GitHub, Stripe, Google, Slack, SendGrid, Private Keys, JWTs, DB URIs, and high-entropy tokens with safe redaction.
  - `aegis hook install` installs a fast `.git/hooks/pre-commit` guard that blocks commits containing `HIGH`/`CRITICAL` secrets.
- **Supply-Chain & Dependency Auditor** (`src/scanners/depAuditor.js`)
  - Audits `package.json`, `package-lock.json`, and `requirements.txt` for unpinned `*` dependencies, cleartext `http://` URLs, missing SHA-512 integrity hashes, risky install lifecycle scripts, and optional live CVE lookups via **OSV.dev** (`--online`).
- **Mini-SIEM Log Threat Analyzer** (`src/scanners/logAnalyzer.js`)
  - Parses Apache/Nginx access logs, JSON logs, and SSH auth logs to detect **SQLi**, **XSS**, **OS Command Injection**, **Path Traversal**, scanner User-Agents (`sqlmap`, `nikto`, `nuclei`), and IP brute-force / 404 fuzzing bursts.
- **Interactive SOC Web Dashboard + Baseline Diff + Practice Lab** (`src/server/app.js`)
  - Live progress bar, SVG score gauge (`0–100` & `A+`–`F`), severity KPI filters, **Baseline Scan Diff**, Port/DNS/TLS/AppSec telemetry, scan history, JSON/SARIF/HTML exports, and a one-click **127.0.0.1 Practice Lab**.

---

## Architecture

```mermaid
flowchart LR
    CLI["CLI (bin/aegis.js)"] --> ORCH["Scan Orchestrator"]
    UI["SOC Dashboard (127.0.0.1:4040)"] --> ORCH
    UI --> SEC["Secret & Pre-Commit Scanner"]
    UI --> DEP["Supply-Chain Auditor"]
    UI --> LOGS["Mini-SIEM Log Analyzer"]
    CLI --> SEC
    CLI --> DEP
    CLI --> LOGS
    ORCH --> PORTS["TCP Port & Banner Scanner"]
    ORCH --> DNS["DNS (SPF/DMARC/CAA/CNAME)"]
    ORCH --> TLS["TLS / X.509 Auditor"]
    ORCH --> HTTP["HTTP Headers / CORS / Cookies"]
    ORCH --> PATHS["Sensitive Path Prober"]
    ORCH --> APPSEC["Open Redirect / GraphQL / JWT"]
    ORCH --> SCORE["Scoring & Baseline Diff Engine"]
    SCORE --> REP["Terminal / JSON / SARIF / HTML"]
    SCORE --> STORE["Local Store (.aegisprobe/)"]
    LAB["Practice Lab (127.0.0.1:4100)"] -. safe testing .-> ORCH
```

---

## Requirements

- **Node.js `>= 20.0.0`** (tested on Node 20, 22, and 24; zero external `npm install` packages required).

---

## Quick Start

### 1. Launch the Interactive SOC Web Dashboard

```bash
npm start
```

Open **`http://127.0.0.1:4040`**:
1. Click **Start Practice Lab** -> **Scan Lab Target** to test live web/network/AppSec scanning safely on `127.0.0.1`.
2. Switch tabs to run **Repo Secrets**, **Supply-Chain Deps**, or **Mini-SIEM Logs** (**Load Sample Attack Log**), or compare two scans via **Compare with baseline...**.

### 2. CLI Commands

```bash
# Instant self-contained Practice Lab demo scan
node bin/aegis.js demo --self-test

# Full target posture scan (Ports, DNS, TLS, HTTP, Paths, AppSec)
node bin/aegis.js scan http://127.0.0.1:4100 --ports 80,443,4100

# Audit secrets (directory, git commit history, or staged diff)
node bin/aegis.js secrets . --git-history --max-commits 20 --fail-on high

# Install Git pre-commit secret guard hook in a repository
node bin/aegis.js hook install .

# Supply-chain dependency audit (add --online for OSV.dev CVE lookup)
node bin/aegis.js deps . --online

# Mini-SIEM threat analysis on logs (or run built-in sample attack log)
node bin/aegis.js logs --demo

# Export SARIF v2.1.0 (GitHub Code Scanning) or printable HTML report
node bin/aegis.js scan http://127.0.0.1:4100 --format sarif --output reports/scan.sarif.json
node bin/aegis.js scan http://127.0.0.1:4100 --format html --output reports/report.html
```

### 3. Run via Docker

```bash
docker build -t aegisprobe .
docker run --rm -p 4040:4040 aegisprobe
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
│   │   ├── orchestrator.js      # Coordinates Port/DNS/HTTP/TLS/Path/AppSec audits
│   │   ├── scoring.js           # Security score (0-100), grades & baseline diff
│   │   ├── storage.js           # Local scan history persistence
│   │   ├── gitHook.js           # Git pre-commit secret guard manager
│   │   └── targetParser.js      # URL/host/port-range validation
│   ├── scanners/
│   │   ├── portScanner.js       # Async TCP port & banner scanner
│   │   ├── dnsAuditor.js        # SPF, DMARC, CAA & dangling CNAME auditor
│   │   ├── tlsAuditor.js        # TLS protocol, cipher & X.509 inspector
│   │   ├── httpAuditor.js       # Headers, CORS, cookies, TRACE & JS audit
│   │   ├── appSecProber.js      # Open Redirect, GraphQL introspection & JWT checks
│   │   ├── pathProber.js        # Soft-404 calibrated endpoint discovery
│   │   ├── depAuditor.js        # Supply-chain & OSV.dev CVE dependency auditor
│   │   ├── logAnalyzer.js       # Mini-SIEM log attack & brute-force detector
│   │   └── secretScanner.js     # Regex + entropy secret & staged-diff scanner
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
├── test/                        # Node.js built-in unit & integration tests
├── .github/workflows/ci.yml     # Automated test, demo & self-audit CI pipeline
├── Dockerfile
├── SECURITY.md
├── CONTRIBUTING.md
└── LICENSE
```

---

## Responsible Use Notice

Use AegisProbe **only** against infrastructure, web applications, logs, and source repositories that you own or have explicit written authorization to assess. Unauthorized scanning may violate applicable laws or terms of service.
