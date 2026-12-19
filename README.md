# AegisProbe

[![AegisProbe CI](https://github.com/ARPIT2006665/aegisprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/ARPIT2006665/aegisprobe/actions/workflows/ci.yml)
![Node.js >= 20](https://img.shields.io/badge/Node.js-%3E%3D20-339933?logo=node.js&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-06b6d4)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)

**Zero-dependency cybersecurity posture scanner, repository secret & supply-chain auditor, Mini-SIEM log threat analyzer, Git pre-commit guard, and interactive SOC web dashboard built with Node.js.**

AegisProbe performs real active network, DNS, TLS, HTTP, and AppSec probing alongside static/git-history secret auditing, dependency supply-chain checks, and log intrusion analysis—complete with SARIF v2.1.0 CI exports and a built-in localhost Practice Lab.

---

## What's New in v3.2 — Breach Path Engine

- **Zero-effort usage:** `aegis https://example.com` (web scan), `aegis .` (full code audit: secrets + SAST/IaC/CI + deps), `aegis access.log` (log analysis). AegisProbe works out what to run.
- **Breach Paths:** findings are linked into multi-step attack chains (e.g. exposed `.env` + live AWS key leads to cloud takeover), with each step mapped to MITRE ATT&CK and the advice that breaks the chain.
- **Fix-First Plan:** fixes ranked by how much risk each one removes: breach paths broken, severity resolved and posture-score gain.
- **Version Intel:** offline matching of Server / X-Powered-By headers and TCP banners against known-exploited versions (e.g. Apache 2.4.49 → CVE-2021-41773, CISA KEV). Every match is flagged as needing verification.
- **Accuracy guards:** a finding's severity and its CVSS score can no longer disagree (calibrated vectors are labeled), unreachable targets return **N/A (inconclusive, exit 3)** instead of a false A+, filtered reports recompute their counts, and log detections no longer get a CVSS score.
- **Dashboard hardening:** the local API now blocks cross-origin requests, non-JSON POSTs (CSRF) and DNS-rebinding Host headers.

Exit codes: `0` ok · `1` error · `2` `--fail-on` threshold reached · `3` scan inconclusive.

## Key Capabilities

- **Async TCP Port & Service Banner Scanner** (`src/scanners/portScanner.js`)
  - Concurrent TCP socket probing (`top` security ports or custom ranges like `80,443,8000-8010`).
  - Passive & HTTP banner grabbing plus risk flagging for exposed DB/admin services (`Redis`, `MongoDB`, `MySQL`, `PostgreSQL`, `FTP`, `Telnet`, `RDP`, `SMB`, `Elasticsearch`).
- **DNS & Email Spoofing Auditor** (`src/scanners/dnsAuditor.js`)
  - Audits **SPF** (`+all`, `?all`, duplicate/missing records), **DMARC** (`p=none` or missing), **CAA** certificate restrictions, **MX** records, recursive **CNAME chains**, and HTTP-verified SaaS **Subdomain Takeover** fingerprints across 27+ cloud providers.
- **TLS / SSL & X.509 Certificate Auditor** (`src/scanners/tlsAuditor.js`)
  - Inspects negotiated protocol (`TLSv1.3`/`TLSv1.2` vs deprecated `TLSv1.0`/`1.1`/`SSLv3`), cipher suites, key size, CA trust, hostname SAN mismatch, and days until expiration.
- **HTTP Headers, CORS, Cookies, Cache/Host & AppSec Probes** (`src/scanners/httpAuditor.js`, `src/scanners/appSecProber.js`)
  - Audits `HSTS`, per-directive `CSP` (`script-src *`, `unsafe-inline`, `data:`/`blob:`, missing `base-uri`, broad CDNs), `X-Content-Type-Options`, `X-Frame-Options`, `Set-Cookie` flags, `OPTIONS` methods, `Origin: null` / regex-bypass **CORS**, cache-busted **Host/X-Forwarded-Host** injection, unauthenticated **`.js.map` Source Maps**, and SSR hydration secrets.
  - Checks for **Open Redirects**, **GraphQL Introspection** (POST & GET bypass, `"Did you mean"` field leak, exposed IDEs), **JWT Weaknesses** (`alg: none`, `kid` traversal/SQLi, `jku`/`x5u` external/SSRF URLs, inline `jwk`, weak `HS256`/`384`/`512`), and **`/.well-known/jwks.json`** weak/private keys.
- **Soft-404-Calibrated Sensitive Path Discovery** (`src/scanners/pathProber.js`)
  - Extension-aware baseline soft-404 calibration (`json`, `txt`, `yml`, `sql`, `php`) with `429`/`503` backoff, probing `/.env`, `/.npmrc`, `/terraform.tfstate`, `/actuator/env`, `/metrics`, `/swagger-ui.html`, `/dump.sql`, and correlating `/package.json` dependencies against scoped confusion signals.
- **Static Code, Taint-Flow, IaC & CI/CD Security Scanner** (`src/scanners/sastScanner.js`, `src/scanners/iacAuditor.js`)
  - Intra-file **multi-line taint tracking** (`req.query`/`body`/`params` -> sinks) + dangerous sink rules for **JS/TS, Python/Jinja2, Go, Java, PHP, Solidity, C#, and Ruby** alongside **GitHub Actions** CI workflows and **IaC** (`Dockerfile`, Terraform `.tf`, Kubernetes, Ansible, CloudFormation).
- **Auto Web Crawler & OpenAPI Endpoint Discovery** (`src/scanners/webCrawler.js`)
  - Same-origin BFS crawler mining `/robots.txt`, `/sitemap.xml`, HTML links/forms, JS `fetch`/`axios` routes, and `/openapi.json`/`/swagger.json` endpoints, feeding discovered API paths directly into differential IDOR checks.
- **Declarative Custom Rule Engine & Differential Access Probes** (`src/scanners/customRuleEngine.js`)
  - Nuclei-compatible zero-dep JSON/YAML template runner (`.aegisprobe/rules/`) + built-in cloud/OIDC/K8s/Elasticsearch rules, `403` override ACL bypass checks (`X-Original-URL`/`X-Rewrite-URL`), and 2-user differential **IDOR / BOLA** verification.
- **External Threat Intelligence, CycloneDX SBOM & Webhook Alerts** (`src/core/threatIntel.js`, `src/reporters/sbomReporter.js`, `src/core/webhookNotifier.js`)
  - Enriches OSV.dev CVEs with **CISA KEV** & **FIRST EPSS**, discovers passive **CT subdomains (`crt.sh`)**, exports **CycloneDX v1.5 JSON SBOM**, and supports scheduled `aegis monitor` alerts to Slack/Discord webhooks + copy-paste **Suggested Fix Snippets**.
- **Repository & Git-History Secret Scanner + Pre-Commit Hook** (`src/scanners/secretScanner.js`, `src/core/gitHook.js`)
  - Scans files, staged git diffs (`--staged`), and `git log -p` commits for AWS, GitHub, Stripe, Google (`AIza` & `ya29.`), Slack (`xox*`/`xapp-`), npm/PyPI/HuggingFace/Square/Mailgun tokens, GCP Service Account JSONs, unquoted `.env` secrets, private keys, and sensitive artifacts (`terraform.tfstate`, `id_rsa`, `.htpasswd`).
  - `aegis hook install` installs a fast `.git/hooks/pre-commit` guard that blocks commits containing `HIGH`/`CRITICAL` secrets.
- **Supply-Chain & Dependency Auditor** (`src/scanners/depAuditor.js`)
  - Audits `package.json`, `package-lock.json`, `.npmrc`, and `requirements.txt` for **Dependency Confusion** (`99.x` placeholders, `--extra-index-url`, `.npmrc` unbound scopes, mixed lockfile registries, optional npm public 404 verification with `--online`), Levenshtein typosquatting, lifecycle install hooks, and chunked **OSV.dev + CISA KEV + EPSS** lookups (`CVSS_V3`).
- **Bug Bounty Triage, Scope Guard & VRT Classification** (`src/core/scopeManager.js`, `src/core/bountyClassifier.js`)
  - Parses HackerOne/Bugcrowd allow/deny scope rules (`*.example.com`, `!staging.example.com`) and blocks out-of-scope targets before network probes run while keeping the local `127.0.0.1` Practice Lab accessible.
  - Classifies findings with **Bugcrowd VRT** mappings and duplicate-risk hints into `PAYOUT_CANDIDATE`, `CHAIN_FOR_IMPACT`, and `NOISE_OOS` (filtering common OOS missing-header/SPF/banner noise), with one-click **HackerOne / Bugcrowd** submission drafts (`aegis bounty` & `--format h1|bugcrowd`).
- **CVSS v3.1 Scoring, PoC cURL Builder & Markdown Bug Bounty Reports** (`src/core/cvss.js`, `src/core/pocBuilder.js`, `src/reporters/markdownReporter.js`)
  - Automatic FIRST.org **CVSS v3.1** base vector/score calculation, safe non-destructive `curl` verification commands, numbered reproduction steps, and executive **JSON / SARIF v2.1.0 / HTML / Markdown** exports.
- **Interactive SOC Web Dashboard + Baseline Diff + Practice Lab** (`src/server/app.js`)
  - Live progress bar, SVG score gauge (`0–100` & `A+`–`F`), CVSS badges & PoC commands, severity KPI filters, **Code & CI SAST** tab, **Baseline Scan Diff**, JSON/SARIF/HTML/Markdown exports, and a one-click **127.0.0.1 Practice Lab**.

---

## Architecture

```mermaid
flowchart LR
    CLI["CLI (bin/aegis.js)"] --> ORCH["Scan Orchestrator"]
    UI["SOC Dashboard (127.0.0.1:4040)"] --> ORCH
    UI --> SEC["Secret & Pre-Commit Scanner"]
    UI --> SAST["Code, IaC & CI/CD SAST"]
    UI --> DEP["Supply-Chain Auditor"]
    UI --> LOGS["Mini-SIEM Log Analyzer"]
    CLI --> SEC
    CLI --> SAST
    CLI --> DEP
    CLI --> LOGS
    ORCH --> PORTS["TCP Port & Banner Scanner"]
    ORCH --> DNS["DNS / Takeover / crt.sh CT"]
    ORCH --> TLS["TLS / X.509 Auditor"]
    ORCH --> HTTP["HTTP / CSP / CORS / Source Maps"]
    ORCH --> PATHS["Sensitive Path Prober"]
    ORCH --> APPSEC["Redirect / GraphQL / JWT / CSRF / Race"]
    ORCH --> RULES["Custom Rule Engine & IDOR Diff"]
    ORCH --> SCORE["Scoring, CVSS v3.1, VRT & PoC Engine"]
    DEP --> INTEL["CISA KEV & FIRST EPSS Feeds"]
    SCORE --> REP["Terminal / JSON / SARIF / HTML / H1 MD"]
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

# Bug Bounty triage mode: enforce program scope, hide OOS noise, draft H1 report
node bin/aegis.js bounty http://127.0.0.1:4100 --scope "127.0.0.1" --format h1 --output reports/h1-draft.md

# Audit secrets (directory, git commit history, or staged diff)
node bin/aegis.js secrets . --git-history --max-commits 20 --fail-on high

# Audit code sinks & GitHub Actions workflows (SAST)
node bin/aegis.js sast . --fail-on high

# Install Git pre-commit secret guard hook in a repository
node bin/aegis.js hook install .

# Supply-chain dependency audit (add --online for OSV.dev CVE & registry confusion lookup)
node bin/aegis.js deps . --online

# Mini-SIEM threat analysis on logs (or run built-in sample attack log)
node bin/aegis.js logs --demo

# Continuous scheduled monitoring with webhook alert
node bin/aegis.js monitor http://127.0.0.1:4100 --interval 300 --max-runs 5 --webhook https://hooks.example.test/alert

# Generate CycloneDX v1.5 SBOM for repository dependencies
node bin/aegis.js sbom . --output reports/bom.cdx.json

# Export SARIF v2.1.0, Markdown Bug Bounty Report, or HTML report
node bin/aegis.js scan http://127.0.0.1:4100 --format sarif --output reports/scan.sarif.json
node bin/aegis.js scan http://127.0.0.1:4100 --format md --output reports/report.md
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
│   │   ├── scopeManager.js      # Authorized Bug Bounty In-Scope / !OOS rule validator
│   │   ├── bountyClassifier.js  # Bugcrowd VRT & dupe-risk triage classifier (Lead vs Noise)
│   │   ├── cvss.js              # Official CVSS v3.1 vector & base score calculator
│   │   ├── pocBuilder.js        # Safe cURL verifier, steps & auto-patch builder
│   │   ├── threatIntel.js       # CISA KEV, FIRST EPSS & crt.sh Threat Intel feeds
│   │   ├── webhookNotifier.js   # Slack/Discord/JSON webhook alert dispatcher
│   │   ├── orchestrator.js      # Coordinates Port/DNS/HTTP/TLS/Crawl/AppSec/Rules
│   │   ├── scoring.js           # Security score (0-100), grades & baseline diff
│   │   ├── storage.js           # Local scan history persistence
│   │   ├── gitHook.js           # Git pre-commit secret guard manager
│   │   └── targetParser.js      # URL/host/port-range validation
│   ├── scanners/
│   │   ├── portScanner.js       # Async TCP port & banner scanner
│   │   ├── dnsAuditor.js        # SPF, DMARC, CAA, crt.sh & takeover verifier
│   │   ├── tlsAuditor.js        # TLS protocol, cipher & X.509 inspector
│   │   ├── httpAuditor.js       # Headers, CSP, CORS, Cache/Host, JS/postMessage & source maps
│   │   ├── webCrawler.js        # Auto BFS crawler, OpenAPI & JS route extractor
│   │   ├── appSecProber.js      # Redirect, GraphQL, JWT, JWKS, CSRF & Race probes
│   │   ├── customRuleEngine.js  # JSON/YAML rule templates & differential BOLA/ACL
│   │   ├── pathProber.js        # Multi-extension soft-404 endpoint discovery
│   │   ├── sastScanner.js       # Multi-lang Taint SAST (8 langs) & CI workflows
│   │   ├── iacAuditor.js        # Docker, Terraform, K8s, Ansible & CFN IaC auditor
│   │   ├── depAuditor.js        # Supply-chain, confusion & OSV/KEV/EPSS auditor
│   │   ├── logAnalyzer.js       # Mini-SIEM log attack & brute-force detector
│   │   └── secretScanner.js     # Regex + entropy secret & staged-diff scanner
│   ├── reporters/
│   │   ├── jsonReporter.js      # Structured JSON export
│   │   ├── sarifReporter.js     # GitHub-compatible SARIF v2.1.0 export
│   │   ├── htmlReporter.js      # Printable HTML executive report
│   │   ├── markdownReporter.js  # Markdown Bug Bounty / Triage report export
│   │   ├── sbomReporter.js      # CycloneDX v1.5 JSON SBOM generator
│   │   └── terminalReporter.js  # ANSI color + CVSS + PoC CLI summary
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
