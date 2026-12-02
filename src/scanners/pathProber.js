import crypto from 'node:crypto';
import { createFinding } from '../core/scoring.js';
import { sendHttpRequest } from './httpAuditor.js';
import { scanText } from './secretScanner.js';

const SENSITIVE_PATH_CHECKS = [
  {
    path: '/.env',
    id: 'EXPOSED-ENV-FILE',
    title: 'Environment Configuration File (/.env) Exposed',
    severity: 'CRITICAL',
    cwe: 'CWE-200',
    remediation: 'Block access to dotfiles in web server config and never deploy .env files inside web root.',
    validate: (status, _headers, body) =>
      status === 200 && !isHtmlPage(body) && /^[A-Z0-9_]{2,}\s*=\s*.+/m.test(body),
  },
  {
    path: '/.env.local',
    id: 'EXPOSED-ENV-LOCAL',
    title: 'Local Environment File (/.env.local) Exposed',
    severity: 'CRITICAL',
    cwe: 'CWE-200',
    remediation: 'Deny HTTP access to all .env* files and rotate any credentials inside.',
    validate: (status, _headers, body) =>
      status === 200 && !isHtmlPage(body) && /^[A-Z0-9_]{2,}\s*=\s*.+/m.test(body),
  },
  {
    path: '/.git/HEAD',
    id: 'EXPOSED-GIT-HEAD',
    title: 'Git Repository Metadata (/.git/HEAD) Exposed',
    severity: 'CRITICAL',
    cwe: 'CWE-538',
    remediation: 'Block /.git/ paths completely at your reverse proxy or remove .git from web root.',
    validate: (status, _headers, body) =>
      status === 200 && (/^ref:\s+refs\//i.test(body.trim()) || /^[0-9a-f]{40}$/i.test(body.trim())),
  },
  {
    path: '/.git/config',
    id: 'EXPOSED-GIT-CONFIG',
    title: 'Git Repository Config (/.git/config) Exposed',
    severity: 'HIGH',
    cwe: 'CWE-538',
    remediation: 'Deny all HTTP access to /.git directories immediately.',
    validate: (status, _headers, body) =>
      status === 200 && (/\[core\]/i.test(body) || /\[remote\s+"/i.test(body)),
  },
  {
    path: '/package.json',
    id: 'EXPOSED-PACKAGE-JSON',
    title: 'Node.js Manifest (/package.json) Publicly Readable',
    severity: 'LOW',
    cwe: 'CWE-200',
    remediation: 'Serve only compiled frontend assets rather than project root manifests.',
    validate: (status, _headers, body) => {
      if (status !== 200) return false;
      try {
        const json = JSON.parse(body);
        return Boolean(json && typeof json === 'object' && (json.name || json.dependencies));
      } catch {
        return false;
      }
    },
  },
  {
    path: '/actuator/env',
    id: 'EXPOSED-SPRING-ACTUATOR-ENV',
    title: 'Spring Boot Actuator /actuator/env Exposed',
    severity: 'CRITICAL',
    cwe: 'CWE-200',
    remediation: 'Disable or restrict Spring Boot Actuator endpoints behind admin authentication.',
    validate: (status, _headers, body) =>
      status === 200 && (body.includes('"propertySources"') || body.includes('"activeProfiles"')),
  },
  {
    path: '/actuator/health',
    id: 'EXPOSED-ACTUATOR-HEALTH',
    title: 'Actuator Health Endpoint Publicly Accessible',
    severity: 'INFO',
    cwe: 'CWE-200',
    remediation: 'Restrict detailed health indicator outputs (show-details: never) on public routes.',
    validate: (status, _headers, body) =>
      status === 200 && /"status"\s*:\s*"(UP|DOWN|OUT_OF_SERVICE)"/i.test(body),
  },
  {
    path: '/phpinfo.php',
    id: 'EXPOSED-PHPINFO',
    title: 'PHP Info Diagnostics Page Exposed',
    severity: 'HIGH',
    cwe: 'CWE-200',
    remediation: 'Delete phpinfo.php and diagnostic scripts from production servers.',
    validate: (status, _headers, body) =>
      status === 200 && /PHP Version\s*\d/i.test(body),
  },
  {
    path: '/server-status',
    id: 'EXPOSED-APACHE-STATUS',
    title: 'Apache mod_status Diagnostics Exposed',
    severity: 'MEDIUM',
    cwe: 'CWE-200',
    remediation: 'Restrict /server-status to localhost or internal monitoring IPs.',
    validate: (status, _headers, body) =>
      status === 200 && /Apache Server Status/i.test(body),
  },
  {
    path: '/swagger.json',
    id: 'EXPOSED-SWAGGER-JSON',
    title: 'Swagger / OpenAPI Specification Publicly Exposed',
    severity: 'LOW',
    cwe: 'CWE-200',
    remediation: 'Require authentication for internal API specifications if not meant to be public.',
    validate: (status, _headers, body) =>
      status === 200 && (body.includes('"swagger"') || body.includes('"openapi"')),
  },
  {
    path: '/openapi.json',
    id: 'EXPOSED-OPENAPI-JSON',
    title: 'OpenAPI Specification Publicly Exposed',
    severity: 'LOW',
    cwe: 'CWE-200',
    remediation: 'Gate internal OpenAPI schema endpoints behind authorization.',
    validate: (status, _headers, body) =>
      status === 200 && body.includes('"openapi"') && body.includes('"paths"'),
  },
  {
    path: '/backup.sql',
    id: 'EXPOSED-BACKUP-SQL',
    title: 'SQL Database Backup (/backup.sql) Exposed',
    severity: 'CRITICAL',
    cwe: 'CWE-530',
    remediation: 'Remove database dumps from web directories immediately and audit access logs.',
    validate: (status, _headers, body) =>
      status === 200 && /(?:CREATE TABLE|INSERT INTO|-- MySQL dump|-- PostgreSQL database)/i.test(body),
  },
  {
    path: '/config.json',
    id: 'EXPOSED-CONFIG-JSON',
    title: 'Configuration File (/config.json) Exposed',
    severity: 'MEDIUM',
    cwe: 'CWE-200',
    remediation: 'Keep application configuration files outside the static web root.',
    validate: (status, _headers, body) => {
      if (status !== 200) return false;
      try {
        const parsed = JSON.parse(body);
        return Boolean(parsed && typeof parsed === 'object' && Object.keys(parsed).length > 0);
      } catch {
        return false;
      }
    },
  },
  {
    path: '/robots.txt',
    id: 'INFO-ROBOTS-TXT',
    title: 'robots.txt Disallows Sensitive-Looking Routes',
    severity: 'INFO',
    cwe: 'CWE-200',
    remediation: 'Ensure sensitive routes listed in robots.txt enforce real server-side authentication.',
    validate: (status, _headers, body) =>
      status === 200 && !isHtmlPage(body) && /^Disallow:\s*\/(?:admin|internal|backup|private|debug)/im.test(body),
  },
];

function isHtmlPage(body) {
  return /^\s*<!doctype\s+html|^\s*<html/i.test(String(body || ''));
}

function redactSample(body) {
  return String(body || '')
    .replace(/([A-Z0-9_]{2,}\s*=\s*)([^\r\n]+)/g, '$1[REDACTED]')
    .replace(/([a-zA-Z0-9+.-]+:\/\/[^:\s/]+:)([^@\s]+)(@)/g, '$1[REDACTED]$3')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 140);
}

function hashBody(body) {
  return crypto.createHash('sha256').update(String(body || '')).digest('hex');
}

function isBaselineMatch(baseline, res, bodyHash) {
  if (!baseline) return false;
  if (res.statusCode !== baseline.statusCode) return false;
  if (bodyHash === baseline.bodyHash) return true;
  if (baseline.statusCode === 200 && isHtmlPage(res.body) && isHtmlPage(baseline.body)) {
    const lenDiff = Math.abs((res.body?.length || 0) - (baseline.body?.length || 0));
    if (lenDiff <= Math.max(80, baseline.body.length * 0.05)) {
      return true;
    }
  }
  return false;
}

/**
 * Probes high-value sensitive endpoints with soft-404 baseline calibration to prevent false positives.
 * @param {string} baseUrl
 * @param {{ timeoutMs?: number, concurrency?: number }} [options]
 */
export async function probeSensitivePaths(baseUrl, options = {}) {
  const timeoutMs = options.timeoutMs || 4000;
  const concurrency = Math.max(1, Math.min(options.concurrency || 6, 12));
  const cleanBase = baseUrl.replace(/\/+$/, '');

  // Soft-404 baseline probe
  let baseline = null;
  try {
    const nonce = crypto.randomBytes(6).toString('hex');
    const baseRes = await sendHttpRequest(`${cleanBase}/__aegisprobe_notfound_${nonce}`, { timeoutMs });
    baseline = {
      statusCode: baseRes.statusCode,
      body: baseRes.body,
      bodyHash: hashBody(baseRes.body),
    };
  } catch {
    return {
      probedCount: 0,
      exposedPaths: [],
      securityTxtPresent: false,
      findings: [],
    };
  }

  const exposedPaths = [];
  const findings = [];
  let cursor = 0;

  async function worker() {
    while (cursor < SENSITIVE_PATH_CHECKS.length) {
      const check = SENSITIVE_PATH_CHECKS[cursor++];
      const targetUrl = `${cleanBase}${check.path}`;
      try {
        const res = await sendHttpRequest(targetUrl, { timeoutMs });
        const bodyHash = hashBody(res.body);
        if (isBaselineMatch(baseline, res, bodyHash)) continue;

        if (check.validate(res.statusCode, res.headers, res.body)) {
          exposedPaths.push({
            path: check.path,
            url: targetUrl,
            statusCode: res.statusCode,
            severity: check.severity,
            size: res.body.length,
          });

          findings.push(
            createFinding({
              id: check.id,
              category: 'Exposed Assets',
              title: check.title,
              severity: check.severity,
              description: `Sensitive resource responded at ${targetUrl} (HTTP ${res.statusCode}, ${res.body.length} bytes).`,
              evidence: `URL: ${targetUrl} | Sample: ${redactSample(res.body)}`,
              remediation: check.remediation,
              cwe: check.cwe,
              owasp: 'A05:2021 Security Misconfiguration',
              location: targetUrl,
            }),
          );

          // Check exposed config/env files for embedded secrets
          if (check.severity !== 'INFO') {
            const secretScan = scanText(res.body, { source: targetUrl });
            findings.push(...secretScan.findings);
          }
        }
      } catch {
        // non-fatal probe error
      }
    }
  }

  await Promise.all(
    Array.from({ length: Math.min(concurrency, SENSITIVE_PATH_CHECKS.length) }, () => worker()),
  );

  // Positive posture check: security.txt
  let securityTxtPresent = false;
  try {
    const secTxtRes = await sendHttpRequest(`${cleanBase}/.well-known/security.txt`, { timeoutMs });
    if (
      secTxtRes.statusCode === 200 &&
      !isBaselineMatch(baseline, secTxtRes, hashBody(secTxtRes.body)) &&
      /Contact:/i.test(secTxtRes.body)
    ) {
      securityTxtPresent = true;
    }
  } catch {
    // ignore
  }

  if (!securityTxtPresent) {
    findings.push(
      createFinding({
        id: 'INFO-MISSING-SECURITY-TXT',
        category: 'Security Hygiene',
        title: 'No /.well-known/security.txt Policy Found',
        severity: 'INFO',
        description: 'Site does not publish a RFC 9116 security.txt vulnerability disclosure contact file.',
        evidence: `${cleanBase}/.well-known/security.txt not present`,
        remediation: 'Publish /.well-known/security.txt with Contact and Expires fields for responsible disclosure.',
        location: `${cleanBase}/.well-known/security.txt`,
      }),
    );
  }

  return {
    probedCount: SENSITIVE_PATH_CHECKS.length,
    exposedPaths,
    securityTxtPresent,
    findings,
  };
}
