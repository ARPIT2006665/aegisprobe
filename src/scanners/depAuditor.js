import fs from 'node:fs/promises';
import https from 'node:https';
import path from 'node:path';
import { createFinding } from '../core/scoring.js';

const RISKY_INSTALL_SCRIPT_RE = /(curl\s+|wget\s+|powershell|iwr\s+|invoke-webrequest|bash\s+-c|sh\s+-c|\beval\b|child_process|nc\s+-e)/i;
const UNPINNED_VERSION_RE = /^(\*|latest|x|>=\s*0\.0\.0)$/i;

function postJson(url, payload, timeoutMs = 6000) {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify(payload);
    const parsed = new URL(url);
    const req = https.request(
      parsed,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body),
          'User-Agent': 'AegisProbe-DependencyAuditor/1.1',
        },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          if (res.statusCode < 200 || res.statusCode >= 300) {
            reject(new Error(`OSV API returned HTTP ${res.statusCode}`));
            return;
          }
          try {
            resolve(JSON.parse(raw));
          } catch {
            reject(new Error('Invalid JSON response from OSV API'));
          }
        });
      },
    );
    req.on('timeout', () => req.destroy(new Error('OSV API request timed out')));
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

function cleanVersion(spec) {
  return String(spec || '')
    .trim()
    .replace(/^[\^~>=<\s]+/, '');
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
  const lines = String(text || '').split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#') || line.startsWith('-')) continue;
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
  return deps;
}

/**
 * Audits local dependencies (package.json, package-lock.json, requirements.txt) for supply-chain risks
 * and optionally queries OSV.dev for known CVEs when `online: true`.
 * @param {string} rootDir
 * @param {{ online?: boolean, timeoutMs?: number, osvFetcher?: Function }} [options]
 */
export async function auditDependencies(rootDir, options = {}) {
  const resolvedRoot = path.resolve(rootDir || '.');
  const online = Boolean(options.online);
  const fetcher = options.osvFetcher || postJson;
  const findings = [];
  const inspectedFiles = [];
  const osvQueries = [];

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

  if (pkgJson) {
    const depSections = [
      ['dependencies', pkgJson.dependencies || {}],
      ['devDependencies', pkgJson.devDependencies || {}],
      ['optionalDependencies', pkgJson.optionalDependencies || {}],
    ];

    for (const [section, map] of depSections) {
      for (const [name, spec] of Object.entries(map)) {
        const specStr = String(spec || '').trim();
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
        }

        const cleaned = cleanVersion(specStr);
        if (/^\d+\.\d+\.\d+/.test(cleaned)) {
          osvQueries.push({ ecosystem: 'npm', name, version: cleaned });
        }
      }
    }

    // Lifecycle scripts check
    const scripts = pkgJson.scripts || {};
    for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
      if (scripts[hook] && RISKY_INSTALL_SCRIPT_RE.test(String(scripts[hook]))) {
        findings.push(
          createFinding({
            id: `DEP-RISKY-SCRIPT-${hook.toUpperCase()}`,
            category: 'Supply Chain',
            title: `Suspicious Command in "${hook}" Lifecycle Script`,
            severity: 'HIGH',
            description: `Script "${hook}" invokes network or shell execution primitives that are commonly abused in supply-chain attacks.`,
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
      let installScriptPkgs = [];

      for (const p of lockPackages) {
        if (p.resolved && /^http:\/\//i.test(p.resolved)) {
          httpResolved += 1;
        }
        if (p.resolved && !p.integrity) {
          missingIntegrity += 1;
        }
        if (p.hasInstallScript) {
          installScriptPkgs.push(`${p.name}@${p.version}`);
        }
        if (p.name && /^\d+\.\d+\.\d+/.test(p.version)) {
          // Prefer exact locked version over package.json range
          const existingIdx = osvQueries.findIndex((q) => q.ecosystem === 'npm' && q.name === p.name);
          if (existingIdx >= 0) osvQueries[existingIdx].version = p.version;
          else osvQueries.push({ ecosystem: 'npm', name: p.name, version: p.version });
        }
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
  } else if (pkgJson && Object.keys(pkgJson.dependencies || {}).length > 0) {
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
  }

  // 3. Inspect requirements.txt (Python projects)
  const reqPath = path.join(resolvedRoot, 'requirements.txt');
  const reqRaw = await fs.readFile(reqPath, 'utf8').catch(() => null);
  let pyDeps = [];
  if (reqRaw !== null) {
    inspectedFiles.push('requirements.txt');
    pyDeps = parseRequirementsTxt(reqRaw);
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
      if (d.operator === '==' && d.version) {
        osvQueries.push({ ecosystem: 'PyPI', name: d.name, version: d.version });
      }
    }
  }

  // 4. Optional Online OSV.dev CVE Lookup
  let cveMatches = [];
  let osvStatus = online ? 'queried' : 'offline';
  if (online && osvQueries.length > 0) {
    const batch = osvQueries.slice(0, 100);
    try {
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
          const sev = v.database_specific?.severity || 'HIGH';
          const normalizedSev = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(String(sev).toUpperCase())
            ? String(sev).toUpperCase()
            : 'HIGH';
          cveMatches.push({
            id: v.id,
            package: `${pkg.ecosystem}:${pkg.name}@${pkg.version}`,
            severity: normalizedSev,
            summary: v.summary || v.details?.slice(0, 140) || 'Known vulnerability',
          });
          findings.push(
            createFinding({
              id: `CVE-${v.id}`,
              category: 'Known Vulnerabilities (OSV)',
              title: `${v.id} in ${pkg.name}@${pkg.version}`,
              severity: normalizedSev,
              description: v.summary || `Known vulnerability reported by OSV.dev for ${pkg.ecosystem} package ${pkg.name}.`,
              evidence: `Package: ${pkg.ecosystem}:${pkg.name}@${pkg.version} | Advisory: ${v.id}`,
              remediation: `Upgrade "${pkg.name}" to a patched release listed in https://osv.dev/vulnerability/${v.id}.`,
              cwe: 'CWE-1035',
              owasp: 'A06:2021 Vulnerable and Outdated Components',
              location: `${pkg.ecosystem}:${pkg.name}@${pkg.version}`,
            }),
          );
        }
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

  return {
    rootDir: resolvedRoot,
    inspectedFiles,
    npmDependenciesCount: pkgJson
      ? Object.keys(pkgJson.dependencies || {}).length + Object.keys(pkgJson.devDependencies || {}).length
      : 0,
    lockPackagesCount: lockPackages.length,
    pythonDependenciesCount: pyDeps.length,
    osvStatus,
    cveMatches,
    findings,
  };
}
