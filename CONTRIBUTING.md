# Contributing to AegisProbe

Contributions are welcome! Keep changes modular, zero-dependency, and backed by automated tests using `node:test`.

## Development Setup

```bash
git clone <your-repo-url>
cd aegisprobe
npm test
```

## Project Layout

- `bin/aegis.js` & `src/cli.js`: CLI parser and subcommands (`scan`, `secrets`, `dashboard`, `demo`)
- `src/core/`: Target normalization, scoring engine, orchestration, and local scan storage
- `src/scanners/`: Port scanner, TLS auditor, HTTP auditor, sensitive path prober, secret scanner
- `src/reporters/`: Terminal, JSON, SARIF v2.1.0, and XSS-safe HTML reporters
- `src/demo/`: Local vulnerable practice lab and pure-JS X.509 certificate generator
- `src/server/`: SOC Web Dashboard API and frontend assets
- `test/`: Unit and integration tests using `node:test`

## Rules for Pull Requests

1. Preserve zero external runtime dependencies.
2. Never add literal secret strings to tests or fixtures—construct synthetic test tokens dynamically so push protection is not triggered.
3. Run `npm test` and `node bin/aegis.js secrets . --no-save --fail-on high` before submitting.
