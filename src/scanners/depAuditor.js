import fs from 'node:fs/promises';
import https from 'node:https';
import path from 'node:path';
import { createFinding } from '../core/scoring.js';
import { calculateCvss31Score } from '../core/cvss.js';
import { fetchCisaKevCatalog, fetchEpssScores } from '../core/threatIntel.js';

const RISKY_INSTALL_SCRIPT_RE = /(curl\s+|wget\s+|powershell|iwr\s+|invoke-webrequest|bash\s+-c|sh\s+-c|\beval\b|child_process|nc\s+-e|node\s+-e|Buffer\.from|base64|chmod\s+\+x)/i;
const UNPINNED_VERSION_RE = /^(\*|latest|x|>=\s*0\.0\.0)$/i;
const SUSPICIOUS_HIGH_VER_RE = /^(?:\^|~|>=)?(9\d{1,3}|[1-9]\d{3,})\./;
const INTERNAL_NAME_RE = /(?:-(?:internal|private|corp|infra|shared|common)|^@(?:internal|corp|private)\/)/i;
const POPULAR_PACKAGES = [
  'lodash', 'express', 'react', 'axios', 'chalk', 'commander', 'debug',
  'requests', 'urllib3', 'flask', 'django', 'numpy', 'pandas', 'boto3', 'pyyaml',
];

function httpJsonRequest(url, { method = 'GET', payload = null, timeoutMs = 6000 } = {}) {
  return new Promise((resolve, reject) => {
    const body = payload ? JSON.stringify(payload) : null;
    const parsed = new URL(url);
    const headers = {
      'User-Agent': 'AegisProbe-DependencyAuditor/1.3',
    };
    if (body) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(body);
    }

    const req = https.request(parsed, { method, headers, timeout: timeoutMs }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        if (res.statusCode === 404) {
          resolve({ statusCode: 404, data: null });
          return;
        }
        if (res.statusCode < 200 || res.statusCode >= 300) {
          reject(new Error(`Registry/API returned HTTP ${res.statusCode}`));
          return;
        }
        try {
          resolve({ statusCode: res.statusCode, data: JSON.parse(raw) });
        } catch {
          reject(new Error('Invalid JSON response from API'));
        }
      });
    });

    req.on('timeout', () => req.destroy(new Error('API request timed out')));
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

async function defaultOsvFetcher(url, payload, timeoutMs) {
  const res = await httpJsonRequest(url, { method: 'POST', payload, timeoutMs });
  return res.data;
}

async function defaultRegistryFetcher(url, timeoutMs) {
  return httpJsonRequest(url, { method: 'GET', timeoutMs });
}

function cleanVersion(spec) {
  return String(spec || '')
    .trim()
    .replace(/^[\^~>=<\s]+/, '');
}

function levenshtein(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  const dp = Array.from({ length: a.length + 1 }, () => new Array(b.length + 1).fill(0));
  for (let i = 0; i <= a.length; i++) dp[i][0] = i;
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[a.length][b.length];
}

function parsePackageLock(lockJson) {
  const packages = [];
  if (lockJson.packages && typeof lockJson.packages === 'object') {
    for (const [pkgPath, meta] of Object.entries(lockJson.packages)) {
      if (!pkgPath || !meta || typeof meta !== 'object') continue;
      const name = meta.name || pkgPath.split('node_modules/').pop();
      if (!name) continue;
      packages.push({
        name,
        version: meta.version || '',
        resolved: meta.resolved || '',
        integrity: meta.integrity || '',
        license: meta.license || '',
        hasInstallScript: Boolean(meta.hasInstallScript),
      });
    }
  } else if (lockJson.dependencies && typeof lockJson.dependencies === 'object') {
    for (const [name, meta] of Object.entries(lockJson.dependencies)) {
      if (!meta || typeof meta !== 'object') continue;
      packages.push({
        name,
        version: meta.version || '',
        resolved: meta.resolved || '',
        integrity: meta.integrity || '',
        hasInstallScript: false,
      });
    }
  }
  return packages;
}

function parseRequirementsTxt(text) {
  const deps = [];
  const options = [];
  const lines = String(text || '').split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#')) continue;

    if (line.startsWith('-')) {
      options.push({ line: i + 1, raw: line });
      continue;
    }

    const match = line.match(/^([A-Za-z0-9._-]+)\s*(==|>=|<=|~=|!=|>|<)?\s*([^\s;#]+)?/);
    if (!match) continue;
    deps.push({
      name: match[1],
      operator: match[2] || '',
      version: match[3] || '',
      line: i + 1,
      raw: line,
    });
  }
  return { deps, options };
}

function parseNpmrc(raw) {
  const scopes = new Map();
  let defaultRegistry = null;
  let strictSslFalse = false;
  let hasEmbeddedToken = false;
  let httpRegistries = [];

  for (const line of String(raw || '').split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith('#') || t.startsWith(';')) continue;
    if (/^strict-ssl\s*=\s*false/i.test(t)) strictSslFalse = true;
    if (/_(?:authToken|auth|password)\s*=/.test(t) && !/\$\{/.test(t)) hasEmbeddedToken = true;

    const scopeMatch = t.match(/^(@[A-Za-z0-9_.-]+):registry\s*=\s*(\S+)/i);
    if (scopeMatch) {
      scopes.set(scopeMatch[1].toLowerCase(), scopeMatch[2]);
      if (/^http:\/\//i.test(scopeMatch[2])) httpRegistries.push(scopeMatch[2]);
      continue;
    }

    const regMatch = t.match(/^registry\s*=\s*(\S+)/i);
    if (regMatch) {
      defaultRegistry = regMatch[1];
      if (/^http:\/\//i.test(regMatch[1])) httpRegistries.push(regMatch[1]);
    }
  }

  return { scopes, defaultRegistry, strictSslFalse, hasEmbeddedToken, httpRegistries };
}

/**
 * Audits local dependencies (package.json, package-lock.json, .npmrc, requirements.txt) for
 * supply-chain risks, dependency confusion vectors, typosquatting, and optional OSV.dev CVEs.
 * @param {string} rootDir
 * @param {{ online?: boolean, timeoutMs?: number, osvFetcher?: Function, registryFetcher?: Function }} [options]
 */
export async function auditDependencies(rootDir, options = {}) {
  const resolvedRoot = path.resolve(rootDir || '.');
  const online = Boolean(options.online);
  const fetcher = options.osvFetcher || defaultOsvFetcher;
  const regFetcher = options.registryFetcher || defaultRegistryFetcher;
  const findings = [];
  const inspectedFiles = [];
  const osvQueries = [];
  const confusionCheckTargets = [];

  // 0. Inspect .npmrc
  const npmrcRaw = await fs.readFile(path.join(resolvedRoot, '.npmrc'), 'utf8').catch(() => null);
  const npmrcInfo = npmrcRaw !== null ? parseNpmrc(npmrcRaw) : null;
  if (npmrcInfo) {
    inspectedFiles.push('.npmrc');
    if (npmrcInfo.hasEmbeddedToken) {
      findings.push(
        createFinding({
          id: 'SEC-NPMRC-AUTH-TOKEN',
          category: 'Secrets & Leaks',
          title: 'Embedded Registry Authentication Token in .npmrc',
          severity: 'CRITICAL',
          description: '.npmrc stores a plaintext registry _authToken/_auth/password instead of referencing an environment variable.',
          evidence: '.npmrc contains hardcoded _authToken/_auth',
          remediation: 'Replace literal tokens with ${NPM_TOKEN} and never commit .npmrc credentials.',
          cwe: 'CWE-798',
          owasp: 'A02:2021 Cryptographic Failures',
          location: '.npmrc',
        }),
      );
    }
    if (npmrcInfo.strictSslFalse || npmrcInfo.httpRegistries.length > 0) {
      findings.push(
        createFinding({
          id: 'DEP-NPMRC-INSECURE',
          category: 'Supply Chain',
          title: 'Insecure .npmrc Transport (strict-ssl=false or HTTP Registry)',
          severity: 'HIGH',
          description: '.npmrc disables TLS verification or configures an unencrypted http:// package registry.',
          evidence: npmrcInfo.httpRegistries.join(', ') || 'strict-ssl=false',
          remediation: 'Enforce strict-ssl=true and HTTPS registry URLs.',
          cwe: 'CWE-295',
          location: '.npmrc',
        }),
      );
    }
  }

  // 1. Inspect package.json
  const pkgPath = path.join(resolvedRoot, 'package.json');
  const pkgRaw = await fs.readFile(pkgPath, 'utf8').catch(() => null);
  let pkgJson = null;

  if (pkgRaw !== null) {
    inspectedFiles.push('package.json');
    try {
      pkgJson = JSON.parse(pkgRaw);
    } catch {
      findings.push(
        createFinding({
          id: 'DEP-INVALID-PACKAGE-JSON',
          category: 'Supply Chain',
          title: 'Malformed package.json Manifest',
          severity: 'LOW',
          description: 'Could not parse package.json cleanly as JSON.',
          location: 'package.json',
        }),
      );
    }
  }

  const allNpmDeps = [];
  if (pkgJson) {
    const depSections = [
      ['dependencies', pkgJson.dependencies || {}],
      ['devDependencies', pkgJson.devDependencies || {}],
      ['optionalDependencies', pkgJson.optionalDependencies || {}],
    ];

    for (const [section, map] of depSections) {
      for (const [name, spec] of Object.entries(map)) {
        const specStr = String(spec || '').trim();
        allNpmDeps.push({ name, spec: specStr, section });

        if (UNPINNED_VERSION_RE.test(specStr)) {
          findings.push(
            createFinding({
              id: `DEP-UNPINNED-${name.toUpperCase()}`,
              category: 'Supply Chain',
              title: `Unpinned Wildcard Dependency "${name}" (${specStr})`,
              severity: 'MEDIUM',
              description: `${section} specifies "${name}: ${specStr}", allowing arbitrary major upgrades on install.`,
              evidence: `"${name}": "${specStr}"`,
              remediation: 'Pin a specific semver range and commit package-lock.json.',
              cwe: 'CWE-1104',
              owasp: 'A06:2021 Vulnerable and Outdated Components',
              location: 'package.json',
            }),
          );
        }

        if (SUSPICIOUS_HIGH_VER_RE.test(specStr)) {
          findings.push(
            createFinding({
              id: `DEP-CONFUSION-HIGH-VERSION-${name.toUpperCase()}`,
              category: 'Supply Chain',
              title: `Suspicious High Major Version "${name}@${specStr}"`,
              severity: 'HIGH',
              description: `Package "${name}" uses an unusually high major version (${specStr}), a common indicator of dependency-confusion version squatting.`,
              evidence: `"${name}": "${specStr}"`,
              remediation: 'Verify package provenance, lock registry scope in .npmrc, and inspect integrity hashes.',
              cwe: 'CWE-1357',
              location: 'package.json',
            }),
          );
        }

        if (/^(?:http|git(?:\+http)?):\/\//i.test(specStr)) {
          findings.push(
            createFinding({
              id: `DEP-INSECURE-URL-${name.toUpperCase()}`,
              category: 'Supply Chain',
              title: `Cleartext Dependency Source URL for "${name}"`,
              severity: 'HIGH',
              description: `${section} fetches "${name}" over unencrypted transport (${specStr}), risking MITM tampering.`,
              evidence: `"${name}": "${specStr}"`,
              remediation: 'Use registry packages with SHA-512 integrity hashes or HTTPS git URLs pinned to a commit SHA.',
              cwe: 'CWE-494',
              owasp: 'A08:2021 Software and Data Integrity Failures',
              location: 'package.json',
            }),
          );
        } else if (/^(?:github:|git\+https:\/\/)/i.test(specStr) && !/#[0-9a-f]{7,40}$/i.test(specStr)) {
          findings.push(
            createFinding({
              id: `DEP-UNPINNED-GIT-${name.toUpperCase()}`,
              category: 'Supply Chain',
              title: `Unpinned Git Dependency "${name}" Without Commit SHA`,
              severity: 'MEDIUM',
              description: `Dependency "${name}" (${specStr}) tracks a mutable branch/tag rather than an immutable commit SHA.`,
              evidence: `"${name}": "${specStr}"`,
              remediation: 'Pin git dependencies to a full commit hash (#<40-char-sha>).',
              cwe: 'CWE-829',
              location: 'package.json',
            }),
          );
        }

        if (name.startsWith('@') && npmrcInfo?.defaultRegistry && !npmrcInfo.defaultRegistry.includes('registry.npmjs.org')) {
          const scope = name.split('/')[0].toLowerCase();
          if (!npmrcInfo.scopes.has(scope)) {
            findings.push(
              createFinding({
                id: `DEP-NPM-UNBOUND-SCOPE-${scope.slice(1).toUpperCase()}`,
                category: 'Supply Chain',
                title: `Scoped Package "${name}" Missing Explicit @scope:registry Mapping`,
                severity: 'HIGH',
                description: `.npmrc sets a custom default registry without binding "${scope}:registry=", risking scope fallback confusion.`,
                evidence: `Package: ${name} | .npmrc default registry: ${npmrcInfo.defaultRegistry}`,
                remediation: `Bind "${scope}:registry=${npmrcInfo.defaultRegistry}" explicitly in .npmrc.`,
                cwe: 'CWE-427',
                location: '.npmrc',
              }),
            );
          }
        }

        // Typosquatting heuristic against well-known ecosystem packages
        if (!name.startsWith('@')) {
          for (const popular of POPULAR_PACKAGES) {
            if (name !== popular && Math.abs(name.length - popular.length) <= 1 && levenshtein(name, popular) === 1) {
              findings.push(
                createFinding({
                  id: `DEP-TYPOSQUAT-${name.toUpperCase()}`,
                  category: 'Supply Chain',
                  title: `Potential Typosquatting Package Name "${name}" (Near "${popular}")`,
                  severity: 'MEDIUM',
                  description: `Package name "${name}" differs by 1 edit from popular package "${popular}".`,
                  evidence: `${name} vs ${popular}`,
                  remediation: `Double-check package.json to confirm "${name}" is intentional and not a typo of "${popular}".`,
                  cwe: 'CWE-1357',
                  location: 'package.json',
                }),
              );
              break;
            }
          }
        }

        const cleaned = cleanVersion(specStr);
        if (/^\d+\.\d+\.\d+/.test(cleaned)) {
          osvQueries.push({ ecosystem: 'npm', name, version: cleaned });
          confusionCheckTargets.push({ ecosystem: 'npm', name });
        }
      }
    }

    const scripts = pkgJson.scripts || {};
    for (const hook of ['preinstall', 'install', 'postinstall', 'prepare', 'preuninstall', 'postuninstall', 'prepublish', 'prepack', 'postpack']) {
      if (scripts[hook] && RISKY_INSTALL_SCRIPT_RE.test(String(scripts[hook]))) {
        findings.push(
          createFinding({
            id: `DEP-RISKY-SCRIPT-${hook.toUpperCase()}`,
            category: 'Supply Chain',
            title: `Suspicious Command in "${hook}" Lifecycle Script`,
            severity: 'HIGH',
            description: `Script "${hook}" invokes network, encoding, or shell primitives commonly abused in supply-chain attacks.`,
            evidence: `${hook}: ${String(scripts[hook]).slice(0, 140)}`,
            remediation: 'Audit the install script carefully and remove dynamic network downloads or shell evaluation.',
            cwe: 'CWE-506',
            owasp: 'A08:2021 Software and Data Integrity Failures',
            location: 'package.json',
          }),
        );
      }
    }
  }

  // 2. Inspect package-lock.json
  const lockPath = path.join(resolvedRoot, 'package-lock.json');
  const lockRaw = await fs.readFile(lockPath, 'utf8').catch(() => null);
  let lockPackages = [];

  if (lockRaw !== null) {
    inspectedFiles.push('package-lock.json');
    try {
      const lockJson = JSON.parse(lockRaw);
      lockPackages = parsePackageLock(lockJson);

      let missingIntegrity = 0;
      let httpResolved = 0;
      const installScriptPkgs = [];
      const registryHosts = new Set();

      for (const p of lockPackages) {
        if (p.resolved && /^https?:\/\//i.test(p.resolved)) {
          if (/^http:\/\//i.test(p.resolved)) httpResolved += 1;
          try {
            registryHosts.add(new URL(p.resolved).hostname);
          } catch {
            // ignore non-URL resolved
          }
          if (!p.integrity) missingIntegrity += 1;
        }
        if (p.hasInstallScript) {
          installScriptPkgs.push(`${p.name}@${p.version}`);
        }
        if (p.name && /^\d+\.\d+\.\d+/.test(p.version)) {
          const existingIdx = osvQueries.findIndex((q) => q.ecosystem === 'npm' && q.name === p.name);
          if (existingIdx >= 0) osvQueries[existingIdx].version = p.version;
          else osvQueries.push({ ecosystem: 'npm', name: p.name, version: p.version });
        }
      }

      if (registryHosts.size > 1) {
        findings.push(
          createFinding({
            id: 'DEP-LOCK-MIXED-REGISTRIES',
            category: 'Supply Chain',
            title: `Mixed Package Registries in package-lock.json (${registryHosts.size} Hosts)`,
            severity: 'HIGH',
            description: 'Lockfile resolves packages across multiple registry hosts, increasing dependency confusion and split-registry hijacking risk.',
            evidence: `Hosts: ${Array.from(registryHosts).join(', ')}`,
            remediation: 'Route all npm traffic through a single private artifact proxy or bind private scopes strictly in .npmrc.',
            cwe: 'CWE-427',
            location: 'package-lock.json',
          }),
        );
      }

      if (httpResolved > 0) {
        findings.push(
          createFinding({
            id: 'DEP-LOCK-HTTP-TARBALL',
            category: 'Supply Chain',
            title: `${httpResolved} Lockfile Package(s) Resolved Over Plain HTTP`,
            severity: 'HIGH',
            description: 'package-lock.json contains cleartext http:// tarball URLs.',
            evidence: `${httpResolved} package(s) using http://`,
            remediation: 'Regenerate package-lock.json using HTTPS registry URLs.',
            cwe: 'CWE-494',
            owasp: 'A08:2021 Software and Data Integrity Failures',
            location: 'package-lock.json',
          }),
        );
      }

      if (missingIntegrity > 0) {
        findings.push(
          createFinding({
            id: 'DEP-LOCK-MISSING-INTEGRITY',
            category: 'Supply Chain',
            title: `${missingIntegrity} Lockfile Package(s) Missing Integrity Hash`,
            severity: 'MEDIUM',
            description: 'Packages without SHA-512 integrity hashes cannot be verified against registry tampering.',
            evidence: `${missingIntegrity} package(s) missing "integrity"`,
            remediation: 'Run npm install with an up-to-date lockfile to populate SHA-512 integrity hashes.',
            cwe: 'CWE-353',
            owasp: 'A08:2021 Software and Data Integrity Failures',
            location: 'package-lock.json',
          }),
        );
      }

      if (installScriptPkgs.length > 0) {
        findings.push(
          createFinding({
            id: 'DEP-INSTALL-SCRIPTS-PRESENT',
            category: 'Supply Chain',
            title: `${installScriptPkgs.length} Dependency Package(s) Define Install Scripts`,
            severity: 'INFO',
            description: 'Dependencies with install scripts execute arbitrary code during npm install unless --ignore-scripts is set.',
            evidence: installScriptPkgs.slice(0, 8).join(', '),
            remediation: 'Review install scripts for listed packages or enforce --ignore-scripts in CI.',
            location: 'package-lock.json',
          }),
        );
      }
    } catch {
      // ignore invalid lock JSON
    }
  } else if (allNpmDeps.length > 0) {
    findings.push(
      createFinding({
        id: 'DEP-MISSING-LOCKFILE',
        category: 'Supply Chain',
        title: 'Missing package-lock.json (Non-Deterministic Builds)',
        severity: 'LOW',
        description: 'Project declares dependencies without committing package-lock.json for reproducible integrity verification.',
        evidence: 'package-lock.json not found',
        remediation: 'Run npm install --package-lock-only and commit package-lock.json.',
        cwe: 'CWE-829',
        owasp: 'A08:2021 Software and Data Integrity Failures',
        location: resolvedRoot,
      }),
    );

    for (const dep of allNpmDeps) {
      if (INTERNAL_NAME_RE.test(dep.name)) {
        findings.push(
          createFinding({
            id: `DEP-CONFUSION-UNPINNED-INTERNAL-${dep.name.toUpperCase()}`,
            category: 'Supply Chain',
            title: `Internal-Style Package "${dep.name}" Without Lockfile/Scope Pinning`,
            severity: 'MEDIUM',
            description: `Package "${dep.name}" uses an internal naming convention without a lockfile verifying its origin.`,
            evidence: `"${dep.name}": "${dep.spec}"`,
            remediation: 'Scope internal packages under a claimed npm org (@org/pkg) and enforce package-lock.json integrity.',
            cwe: 'CWE-427',
            location: 'package.json',
          }),
        );
      }
    }
  }

  // 3. Inspect requirements.txt (Python projects + pip index directives)
  const reqPath = path.join(resolvedRoot, 'requirements.txt');
  const reqRaw = await fs.readFile(reqPath, 'utf8').catch(() => null);
  let pyDeps = [];
  if (reqRaw !== null) {
    inspectedFiles.push('requirements.txt');
    const parsedReq = parseRequirementsTxt(reqRaw);
    pyDeps = parsedReq.deps;

    for (const opt of parsedReq.options) {
      if (/^--extra-index-url\b/i.test(opt.raw)) {
        findings.push(
          createFinding({
            id: 'DEP-PY-EXTRA-INDEX-URL',
            category: 'Supply Chain',
            title: 'Python --extra-index-url Dependency Confusion Risk',
            severity: 'HIGH',
            description: 'pip --extra-index-url merges multiple package indexes and installs whichever hosts the higher version, enabling public PyPI takeover of internal package names.',
            evidence: `requirements.txt:${opt.line} | ${opt.raw}`,
            remediation: 'Replace --extra-index-url with a single private --index-url proxy and enforce --require-hashes.',
            cwe: 'CWE-427',
            owasp: 'A08:2021 Software and Data Integrity Failures',
            location: `requirements.txt:${opt.line}`,
          }),
        );
      }
      if (/^--trusted-host\b/i.test(opt.raw) || /^--(?:extra-)?index-url[\s=]+http:\/\//i.test(opt.raw)) {
        findings.push(
          createFinding({
            id: 'DEP-PY-INSECURE-INDEX',
            category: 'Supply Chain',
            title: 'Insecure Python Package Index (--trusted-host or HTTP URL)',
            severity: 'HIGH',
            description: 'requirements.txt disables TLS verification (--trusted-host) or uses cleartext HTTP package transport.',
            evidence: `requirements.txt:${opt.line} | ${opt.raw}`,
            remediation: 'Always use HTTPS PyPI indexes with valid TLS certificates.',
            cwe: 'CWE-295',
            location: `requirements.txt:${opt.line}`,
          }),
        );
      }
    }

    const unpinnedPy = pyDeps.filter((d) => d.operator !== '==' || !d.version);
    if (unpinnedPy.length > 0) {
      findings.push(
        createFinding({
          id: 'DEP-PY-UNPINNED',
          category: 'Supply Chain',
          title: `${unpinnedPy.length} Unpinned Python Requirement(s)`,
          severity: 'LOW',
          description: 'requirements.txt entries without exact == version pins may pull unexpected releases.',
          evidence: unpinnedPy.slice(0, 6).map((d) => d.raw).join(', '),
          remediation: 'Pin exact dependency versions (==) and hashes in requirements.txt.',
          cwe: 'CWE-1104',
          location: 'requirements.txt',
        }),
      );
    }

    for (const d of pyDeps) {
      confusionCheckTargets.push({ ecosystem: 'PyPI', name: d.name });
      if (d.operator === '==' && d.version) {
        osvQueries.push({ ecosystem: 'PyPI', name: d.name, version: d.version });
      }
    }
  }

  // 4. Optional Online OSV.dev CVE Lookup + CISA KEV & FIRST EPSS Enrichment
  const cveMatches = [];
  let osvStatus = online ? 'queried' : 'offline';
  let kevCatalog = new Map();
  let epssScores = new Map();
  const pendingCveFindings = [];

  if (online && osvQueries.length > 0) {
    try {
      for (let start = 0; start < osvQueries.length; start += 100) {
        const batch = osvQueries.slice(start, start + 100);
        const resp = await fetcher(
          'https://api.osv.dev/v1/querybatch',
          {
            queries: batch.map((q) => ({
              package: { name: q.name, ecosystem: q.ecosystem },
              version: q.version,
            })),
          },
          options.timeoutMs || 6000,
        );

        const results = Array.isArray(resp?.results) ? resp.results : [];
        for (let i = 0; i < results.length && i < batch.length; i++) {
          const vulns = results[i]?.vulns || [];
          const pkg = batch[i];
          for (const v of vulns) {
            let cvssObj = null;
            const cvssV3 = (v.severity || []).find((s) => s.type === 'CVSS_V3' && s.score);
            if (cvssV3) {
              try {
                cvssObj = calculateCvss31Score(cvssV3.score);
              } catch {
                cvssObj = null;
              }
            }
            const cveAlias = /^CVE-/i.test(v.id)
              ? String(v.id).toUpperCase()
              : (v.aliases || []).find((a) => /^CVE-/i.test(a))?.toUpperCase() || null;

            const sev = cvssObj?.severity || v.database_specific?.severity || 'HIGH';
            const normalizedSev = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(String(sev).toUpperCase())
              ? String(sev).toUpperCase()
              : 'HIGH';

            pendingCveFindings.push({ vuln: v, pkg, cveAlias, cvssObj, severity: normalizedSev });
          }
        }
      }

      if (pendingCveFindings.length > 0 && options.enableThreatIntel !== false) {
        const cveIds = pendingCveFindings.map((p) => p.cveAlias).filter(Boolean);
        if (cveIds.length > 0) {
          const [kevRes, epssRes] = await Promise.all([
            fetchCisaKevCatalog({
              timeoutMs: options.timeoutMs || 6000,
              kevFetcher: options.kevFetcher,
            }).catch(() => new Map()),
            fetchEpssScores(cveIds, {
              timeoutMs: options.timeoutMs || 6000,
              epssFetcher: options.epssFetcher,
            }).catch(() => new Map()),
          ]);
          kevCatalog = kevRes;
          epssScores = epssRes;
        }
      }

      for (const item of pendingCveFindings) {
        const { vuln: v, pkg, cveAlias, cvssObj } = item;
        const kevEntry = cveAlias ? kevCatalog.get(cveAlias) : null;
        const epssEntry = cveAlias ? epssScores.get(cveAlias) : null;

        let effectiveSev = item.severity;
        if (kevEntry) {
          effectiveSev = 'CRITICAL';
        } else if (epssEntry && epssEntry.epss >= 0.5 && (effectiveSev === 'LOW' || effectiveSev === 'MEDIUM')) {
          effectiveSev = 'HIGH';
        }

        const intelTags = [];
        if (kevEntry) intelTags.push(`CISA KEV (Due ${kevEntry.dueDate})`);
        if (epssEntry) intelTags.push(`EPSS ${(epssEntry.epss * 100).toFixed(1)}%`);

        cveMatches.push({
          id: v.id,
          cve: cveAlias,
          package: `${pkg.ecosystem}:${pkg.name}@${pkg.version}`,
          severity: effectiveSev,
          kev: Boolean(kevEntry),
          epss: epssEntry ? epssEntry.epss : null,
          summary: v.summary || v.details?.slice(0, 140) || 'Known vulnerability',
        });
        findings.push(
          createFinding({
            id: `CVE-${v.id}`,
            category: 'Known Vulnerabilities (OSV)',
            title: `${v.id} in ${pkg.name}@${pkg.version}${kevEntry ? ' [CISA KEV Actively Exploited]' : ''}`,
            severity: effectiveSev,
            cvss: cvssObj || undefined,
            description: `${v.summary || `Known vulnerability reported by OSV.dev for ${pkg.ecosystem} package ${pkg.name}.`}${intelTags.length ? ` Threat Intel: ${intelTags.join(' | ')}.` : ''}`,
            evidence: `Package: ${pkg.ecosystem}:${pkg.name}@${pkg.version} | Advisory: ${v.id}${cveAlias && cveAlias !== v.id ? ` (${cveAlias})` : ''}${intelTags.length ? ` | ${intelTags.join(' | ')}` : ''}`,
            remediation: `Upgrade "${pkg.name}" to a patched release listed in https://osv.dev/vulnerability/${v.id}.`,
            cwe: 'CWE-1035',
            owasp: 'A06:2021 Vulnerable and Outdated Components',
            location: `${pkg.ecosystem}:${pkg.name}@${pkg.version}`,
          }),
        );
      }
    } catch (err) {
      osvStatus = `error: ${err.message}`;
      findings.push(
        createFinding({
          id: 'DEP-OSV-UNAVAILABLE',
          category: 'Supply Chain',
          title: 'Online OSV.dev CVE Lookup Unavailable',
          severity: 'INFO',
          description: `Could not reach OSV.dev advisory API (${err.message}); local manifest & lockfile checks still ran.`,
          evidence: err.message,
          remediation: 'Retry with internet access for live CVE advisory lookup.',
          location: resolvedRoot,
        }),
      );
    }
  }

  // Optional Read-Only Public Registry Unclaimed Package Check (for confusion verification)
  if (online && confusionCheckTargets.length > 0 && options.checkPublicRegistry !== false) {
    const uniqueTargets = confusionCheckTargets.slice(0, 25);
    for (const item of uniqueTargets) {
      const regUrl =
        item.ecosystem === 'npm'
          ? `https://registry.npmjs.org/${encodeURIComponent(item.name)}`
          : `https://pypi.org/pypi/${encodeURIComponent(item.name)}/json`;
      try {
        const regRes = await regFetcher(regUrl, options.timeoutMs || 4000);
        if (regRes?.statusCode === 404) {
          const isScopedNpm = item.ecosystem === 'npm' && item.name.startsWith('@');
          findings.push(
            createFinding({
              id: `DEP-CONFUSION-UNCLAIMED-PUBLIC-${item.name.toUpperCase()}`,
              category: 'Supply Chain',
              title: isScopedNpm
                ? `Private/404 Scoped npm Package "${item.name}" (Verify @scope Org Ownership)`
                : `Unclaimed Public ${item.ecosystem} Package Name "${item.name}"`,
              severity: isScopedNpm ? 'LOW' : 'HIGH',
              confidence: isScopedNpm ? 'LOW' : 'CONFIRMED',
              verified: !isScopedNpm,
              description: isScopedNpm
                ? `Scoped npm package "${item.name}" returned 404 publicly, which is normal for private packages if the @scope organization on npmjs.org is already owned by the company.`
                : `Unscoped package "${item.name}" is declared in manifests but does not exist (HTTP 404) on public ${item.ecosystem}. If builds fall back to public registries, attackers could claim this name.`,
              evidence: `${regUrl} -> HTTP 404`,
              remediation: `Reserve "${item.name}" or isolate private dependencies via scoped registry pinning.`,
              cwe: 'CWE-427',
              owasp: 'A08:2021 Software and Data Integrity Failures',
              location: item.name,
            }),
          );
        }
      } catch {
        // non-fatal registry check
      }
    }
  }

  const copyleftPkgs = lockPackages.filter((p) => /^(?:AGPL|GPL-?2|GPL-?3)/i.test(String(p.license || '')));
  if (copyleftPkgs.length > 0) {
    findings.push(
      createFinding({
        id: 'DEP-COPYLEFT-LICENSE',
        category: 'Supply Chain',
        title: `${copyleftPkgs.length} Copyleft License Package(s) Detected (GPL/AGPL)`,
        severity: 'INFO',
        description: 'Strong copyleft licenses (GPL/AGPL) detected in lockfile metadata; review compliance requirements.',
        evidence: copyleftPkgs.slice(0, 6).map((p) => `${p.name}@${p.version} (${p.license})`).join(', '),
        remediation: 'Verify license compatibility with project distribution terms.',
        location: 'package-lock.json',
      }),
    );
  }

  const sbomComponents = [
    ...lockPackages.map((p) => ({
      ecosystem: 'npm',
      name: p.name,
      version: p.version,
      integrity: p.integrity,
      license: p.license,
    })),
    ...allNpmDeps.map((d) => ({
      ecosystem: 'npm',
      name: d.name,
      version: cleanVersion(d.spec) || d.spec,
    })),
    ...pyDeps.map((d) => ({
      ecosystem: 'PyPI',
      name: d.name,
      version: d.version,
    })),
  ];

  return {
    rootDir: resolvedRoot,
    projectName: pkgJson?.name || path.basename(resolvedRoot),
    inspectedFiles,
    npmDependenciesCount: allNpmDeps.length,
    lockPackagesCount: lockPackages.length,
    pythonDependenciesCount: pyDeps.length,
    osvStatus,
    cveMatches,
    sbomComponents,
    findings,
  };
}
