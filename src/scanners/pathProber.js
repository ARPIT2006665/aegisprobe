import crypto from 'node:crypto';
import { createFinding } from '../core/scoring.js';
import { sendHttpRequest } from './httpAuditor.js';
import { scanText } from './secretScanner.js';

function isHtmlPage(body, headers = null) {
  const ct = String(headers?.['content-type'] || '').toLowerCase();
  if (ct.includes('text/html') || ct.includes('application/xhtml+xml')) return true;
  return /^\s*<!doctype\s+html|^\s*<html|^\s*<(?:head|body|title|meta|script|div)\b/i.test(String(body || '').slice(0, 600));
}

function parseNonHtmlJson(body, headers = null) {
  if (isHtmlPage(body, headers)) return null;
  try {
    const parsed = JSON.parse(body);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function isSoft404Body(body) {
  return /(?:page\s+not\s+found|404\s+not\s+found|the\s+requested\s+url\s+was\s+not\s+found|cannot\s+(?:get|find)\s+\/|"status"\s*:\s*404)/i.test(
    String(body || '').slice(0, 1500),
  );
}

const SENSITIVE_PATH_CHECKS = [
  {
    path: '/.env',
    extGroup: 'txt',
    id: 'EXPOSED-ENV-FILE',
    title: 'Environment Configuration File (/.env) Exposed',
    severity: 'CRITICAL',
    cwe: 'CWE-200',
    remediation: 'Block access to dotfiles in web server config and never deploy .env files inside web root.',
    validate: (status, headers, body) =>
      status === 200 && !isHtmlPage(body, headers) && /^[A-Z0-9_]{2,}\s*=\s*.+/m.test(body),
  },
  {
    path: '/.env.local',
    extGroup: 'txt',
    id: 'EXPOSED-ENV-LOCAL',
    title: 'Local Environment File (/.env.local) Exposed',
    severity: 'CRITICAL',
    cwe: 'CWE-200',
    remediation: 'Deny HTTP access to all .env* files and rotate any credentials inside.',
    validate: (status, headers, body) =>
      status === 200 && !isHtmlPage(body, headers) && /^[A-Z0-9_]{2,}\s*=\s*.+/m.test(body),
  },
  {
    path: '/.env.production',
    extGroup: 'txt',
    id: 'EXPOSED-ENV-PROD',
    title: 'Production Environment File (/.env.production) Exposed',
    severity: 'CRITICAL',
    cwe: 'CWE-200',
    remediation: 'Deny HTTP access to all .env* files and rotate exposed production credentials immediately.',
    validate: (status, headers, body) =>
      status === 200 && !isHtmlPage(body, headers) && /^[A-Z0-9_]{2,}\s*=\s*.+/m.test(body),
  },
  {
    path: '/.npmrc',
    extGroup: 'txt',
    id: 'EXPOSED-NPMRC',
    title: 'npm Configuration (/.npmrc) Publicly Exposed',
    severity: 'CRITICAL',
    cwe: 'CWE-200',
    remediation: 'Block dotfiles in web root and revoke any exposed npm registry tokens.',
    validate: (status, headers, body) =>
      status === 200 && !isHtmlPage(body, headers) && /(?:registry=|_authToken|\/\/.*:_auth)/i.test(body),
  },
  {
    path: '/.htpasswd',
    extGroup: 'txt',
    id: 'EXPOSED-HTPASSWD',
    title: 'HTTP Basic Auth Password File (/.htpasswd) Exposed',
    severity: 'CRITICAL',
    cwe: 'CWE-522',
    remediation: 'Move .htpasswd outside the web root and deny dotfile access.',
    validate: (status, headers, body) =>
      status === 200 && !isHtmlPage(body, headers) && /^[^:\s]+:(?:\$apr1\$|\$2[aby]\$|\{SHA\})/m.test(body),
  },
  {
    path: '/.git/HEAD',
    extGroup: 'none',
    id: 'EXPOSED-GIT-HEAD',
    title: 'Git Repository Metadata (/.git/HEAD) Exposed',
    severity: 'HIGH',
    cwe: 'CWE-538',
    remediation: 'Block /.git/ paths completely at your reverse proxy or remove .git from web root.',
    validate: (status, headers, body) =>
      status === 200 && !isHtmlPage(body, headers) && (/^ref:\s+refs\//i.test(body.trim()) || /^[0-9a-f]{40}$/i.test(body.trim())),
  },
  {
    path: '/.git/config',
    extGroup: 'none',
    id: 'EXPOSED-GIT-CONFIG',
    title: 'Git Repository Config (/.git/config) Exposed',
    severity: 'HIGH',
    cwe: 'CWE-538',
    remediation: 'Deny all HTTP access to /.git directories immediately.',
    validate: (status, headers, body) =>
      status === 200 && !isHtmlPage(body, headers) && (/^\s*\[core\]/im.test(body) || /^\s*\[remote\s+"/im.test(body)),
  },
  {
    path: '/.DS_Store',
    extGroup: 'none',
    id: 'EXPOSED-DS-STORE',
    title: 'macOS Directory Metadata (/.DS_Store) Exposed',
    severity: 'LOW',
    cwe: 'CWE-200',
    remediation: 'Remove .DS_Store files from deployment artifacts and block dotfile requests.',
    validate: (status, _headers, body) =>
      status === 200 && body.includes('Bud1'),
  },
  {
    path: '/terraform.tfstate',
    extGroup: 'json',
    id: 'EXPOSED-TERRAFORM-STATE',
    title: 'Terraform State File (/terraform.tfstate) Exposed',
    severity: 'CRITICAL',
    cwe: 'CWE-200',
    remediation: 'Store Terraform state exclusively in encrypted remote backends (S3/GCS/TF Cloud), never web servers.',
    validate: (status, headers, body) => {
      if (status !== 200) return false;
      const json = parseNonHtmlJson(body, headers);
      return Boolean(json && typeof json.terraform_version === 'string' && json.resources && typeof json.resources === 'object');
    },
  },
  {
    path: '/package.json',
    extGroup: 'json',
    id: 'EXPOSED-PACKAGE-JSON',
    title: 'Node.js Manifest (/package.json) Publicly Readable',
    severity: 'LOW',
    cwe: 'CWE-200',
    remediation: 'Serve only compiled frontend assets rather than project root manifests.',
    validate: (status, headers, body) => {
      if (status !== 200) return false;
      const json = parseNonHtmlJson(body, headers);
      return Boolean(json && !Array.isArray(json) && (typeof json.name === 'string' || typeof json.dependencies === 'object'));
    },
  },
  {
    path: '/Dockerfile',
    extGroup: 'none',
    id: 'EXPOSED-DOCKERFILE',
    title: 'Container Build File (/Dockerfile) Publicly Accessible',
    severity: 'LOW',
    cwe: 'CWE-200',
    remediation: 'Exclude build manifests from static web server roots.',
    validate: (status, headers, body) =>
      status === 200 && !isHtmlPage(body, headers) && /^FROM\s+\S+/m.test(body),
  },
  {
    path: '/docker-compose.yml',
    extGroup: 'yml',
    id: 'EXPOSED-DOCKER-COMPOSE',
    title: 'Docker Compose Manifest (/docker-compose.yml) Exposed',
    severity: 'MEDIUM',
    cwe: 'CWE-200',
    remediation: 'Do not serve infrastructure manifests over HTTP.',
    validate: (status, headers, body) =>
      status === 200 && !isHtmlPage(body, headers) && /^services:\s*$/m.test(body),
  },
  {
    path: '/actuator/env',
    extGroup: 'json',
    id: 'EXPOSED-SPRING-ACTUATOR-ENV',
    title: 'Spring Boot Actuator /actuator/env Exposed',
    severity: 'CRITICAL',
    cwe: 'CWE-200',
    remediation: 'Disable or restrict Spring Boot Actuator endpoints behind admin authentication.',
    validate: (status, headers, body) => {
      if (status !== 200) return false;
      const json = parseNonHtmlJson(body, headers);
      return Boolean(json && (Array.isArray(json.propertySources) || Array.isArray(json.activeProfiles)));
    },
  },
  {
    path: '/actuator/health',
    extGroup: 'json',
    id: 'EXPOSED-ACTUATOR-HEALTH',
    title: 'Actuator Health Endpoint Publicly Accessible',
    severity: 'INFO',
    cwe: 'CWE-200',
    remediation: 'Restrict detailed health indicator outputs (show-details: never) on public routes.',
    validate: (status, headers, body) => {
      if (status !== 200) return false;
      const json = parseNonHtmlJson(body, headers);
      return Boolean(json && /^(?:UP|DOWN|OUT_OF_SERVICE)$/i.test(String(json.status || '')));
    },
  },
  {
    path: '/actuator/heapdump',
    method: 'HEAD',
    extGroup: 'none',
    id: 'EXPOSED-ACTUATOR-HEAPDUMP',
    title: 'Spring Boot Actuator /actuator/heapdump Accessible',
    severity: 'CRITICAL',
    cwe: 'CWE-200',
    remediation: 'Disable heapdump actuator in production; memory dumps contain plaintext secrets and session keys.',
    validate: (status, headers) =>
      status === 200 && /octet-stream|x-gzip/i.test(String(headers['content-type'] || '')),
  },
  {
    path: '/metrics',
    extGroup: 'txt',
    id: 'EXPOSED-PROMETHEUS-METRICS',
    title: 'Prometheus /metrics Telemetry Exposed',
    severity: 'LOW',
    cwe: 'CWE-200',
    remediation: 'Bind metrics endpoints to internal monitoring interfaces or enforce auth.',
    validate: (status, headers, body) =>
      status === 200 && !isHtmlPage(body, headers) && /^# (?:HELP|TYPE)\s+\w+/m.test(body),
  },
  {
    path: '/phpinfo.php',
    extGroup: 'php',
    id: 'EXPOSED-PHPINFO',
    title: 'PHP Info Diagnostics Page Exposed',
    severity: 'HIGH',
    cwe: 'CWE-200',
    remediation: 'Delete phpinfo.php and diagnostic scripts from production servers.',
    validate: (status, _headers, body) =>
      status === 200 && /<title>\s*(?:PHP [\d.]+ - )?phpinfo\(\)\s*<\/title>/i.test(body) && /PHP Version\s*\d/i.test(body),
  },
  {
    path: '/server-status',
    extGroup: 'none',
    id: 'EXPOSED-APACHE-STATUS',
    title: 'Apache mod_status Diagnostics Exposed',
    severity: 'MEDIUM',
    cwe: 'CWE-200',
    remediation: 'Restrict /server-status to localhost or internal monitoring IPs.',
    validate: (status, _headers, body) =>
      status === 200 && /<title>\s*Apache Status\s*<\/title>/i.test(body) && /Apache Server Status/i.test(body),
  },
  {
    path: '/swagger.json',
    extGroup: 'json',
    id: 'EXPOSED-SWAGGER-JSON',
    title: 'Swagger / OpenAPI Specification Publicly Exposed',
    severity: 'LOW',
    cwe: 'CWE-200',
    remediation: 'Require authentication for internal API specifications if not meant to be public.',
    validate: (status, headers, body) => {
      if (status !== 200) return false;
      const json = parseNonHtmlJson(body, headers);
      return Boolean(json && (typeof json.swagger === 'string' || typeof json.openapi === 'string') && json.paths && typeof json.paths === 'object');
    },
  },
  {
    path: '/openapi.json',
    extGroup: 'json',
    id: 'EXPOSED-OPENAPI-JSON',
    title: 'OpenAPI Specification Publicly Exposed',
    severity: 'LOW',
    cwe: 'CWE-200',
    remediation: 'Gate internal OpenAPI schema endpoints behind authorization.',
    validate: (status, headers, body) => {
      if (status !== 200) return false;
      const json = parseNonHtmlJson(body, headers);
      return Boolean(json && typeof json.openapi === 'string' && json.paths && typeof json.paths === 'object');
    },
  },
  {
    path: '/v2/api-docs',
    extGroup: 'json',
    id: 'EXPOSED-SWAGGER-V2-DOCS',
    title: 'Springfox / Swagger /v2/api-docs Publicly Exposed',
    severity: 'LOW',
    cwe: 'CWE-200',
    remediation: 'Disable Swagger API docs in production profiles.',
    validate: (status, headers, body) => {
      if (status !== 200) return false;
      const json = parseNonHtmlJson(body, headers);
      return Boolean(json && typeof json.swagger === 'string' && json.paths && typeof json.paths === 'object');
    },
  },
  {
    path: '/swagger-ui.html',
    extGroup: 'none',
    id: 'EXPOSED-SWAGGER-UI',
    title: 'Swagger UI Interactive API Console Exposed',
    severity: 'LOW',
    cwe: 'CWE-200',
    remediation: 'Restrict interactive Swagger UI access in production.',
    validate: (status, _headers, body) =>
      status === 200 && /(?:SwaggerUIBundle|id=["']swagger-ui["'])/i.test(body),
  },
  {
    path: '/backup.sql',
    extGroup: 'sql',
    id: 'EXPOSED-BACKUP-SQL',
    title: 'SQL Database Backup (/backup.sql) Exposed',
    severity: 'CRITICAL',
    cwe: 'CWE-530',
    remediation: 'Remove database dumps from web directories immediately and audit access logs.',
    validate: (status, headers, body) =>
      status === 200 &&
      !isHtmlPage(body, headers) &&
      /^(?:--|\/\*|SET\s+SQL_MODE|CREATE\s+(?:DATABASE|TABLE)|DROP\s+TABLE|INSERT\s+INTO)/im.test(body),
  },
  {
    path: '/dump.sql',
    extGroup: 'sql',
    id: 'EXPOSED-DUMP-SQL',
    title: 'SQL Database Dump (/dump.sql) Exposed',
    severity: 'CRITICAL',
    cwe: 'CWE-530',
    remediation: 'Remove SQL dump files from static web serving directories immediately.',
    validate: (status, headers, body) =>
      status === 200 &&
      !isHtmlPage(body, headers) &&
      /^(?:--|\/\*|SET\s+SQL_MODE|CREATE\s+(?:DATABASE|TABLE)|DROP\s+TABLE|INSERT\s+INTO)/im.test(body),
  },
  {
    path: '/config.json',
    extGroup: 'json',
    id: 'EXPOSED-CONFIG-JSON',
    title: 'Configuration File (/config.json) Exposed',
    severity: 'MEDIUM',
    cwe: 'CWE-200',
    remediation: 'Keep application configuration files outside the static web root.',
    validate: (status, headers, body) => {
      if (status !== 200) return false;
      const parsed = parseNonHtmlJson(body, headers);
      if (!parsed || Array.isArray(parsed) || Object.keys(parsed).length === 0) return false;
      return /(?:secret|token|password|passwd|api_?key|debug|db|dsn|internal|admin|private|port|host|auth|credential)/i.test(
        body,
      );
    },
  },
  {
    path: '/.aws/credentials',
    extGroup: 'txt',
    id: 'EXPOSED-AWS-CREDENTIALS',
    title: 'AWS Credentials File (/.aws/credentials) Exposed',
    severity: 'CRITICAL',
    cwe: 'CWE-200',
    remediation: 'Remove AWS credential files from web servers immediately and rotate all exposed IAM keys.',
    validate: (status, headers, body) =>
      status === 200 && !isHtmlPage(body, headers) && /\[default\]/i.test(body) && /aws_access_key_id\s*=/i.test(body),
  },
  {
    path: '/wp-config.php.bak',
    extGroup: 'txt',
    id: 'EXPOSED-WP-CONFIG-BACKUP',
    title: 'WordPress Configuration Backup (/wp-config.php.bak) Exposed',
    severity: 'CRITICAL',
    cwe: 'CWE-200',
    remediation: 'Delete editor/backup copies of wp-config.php and block *.bak / *~ downloads.',
    validate: (status, headers, body) =>
      status === 200 && !isHtmlPage(body, headers) && /define\s*\(\s*['"]DB_NAME['"]/.test(body) && /DB_PASSWORD/.test(body),
  },
  {
    path: '/WEB-INF/web.xml',
    extGroup: 'none',
    id: 'EXPOSED-JAVA-WEBXML',
    title: 'Java Servlet Deployment Descriptor (/WEB-INF/web.xml) Exposed',
    severity: 'HIGH',
    cwe: 'CWE-200',
    remediation: 'Configure the servlet container/reverse proxy to block all requests to /WEB-INF/ and /META-INF/.',
    validate: (status, _headers, body) =>
      status === 200 && /<web-app\b/i.test(body) && /<\/web-app>/i.test(body),
  },
  {
    path: '/.svn/entries',
    extGroup: 'none',
    id: 'EXPOSED-SVN-METADATA',
    title: 'Subversion Repository Metadata (/.svn/entries) Exposed',
    severity: 'HIGH',
    cwe: 'CWE-538',
    remediation: 'Block access to /.svn/ directories and strip VCS metadata from deployment artifacts.',
    validate: (status, headers, body) =>
      status === 200 && !isHtmlPage(body, headers) && /^\d+\s*\r?\n\s*dir\b/m.test(body),
  },
  {
    path: '/actuator/mappings',
    extGroup: 'json',
    id: 'EXPOSED-SPRING-ACTUATOR-MAPPINGS',
    title: 'Spring Boot Actuator Route Mappings (/actuator/mappings) Exposed',
    severity: 'MEDIUM',
    cwe: 'CWE-200',
    remediation: 'Restrict Spring Boot Actuator endpoints to authenticated internal management interfaces.',
    validate: (status, headers, body) => {
      if (status !== 200) return false;
      const json = parseNonHtmlJson(body, headers);
      return Boolean(json && json.contexts && typeof json.contexts === 'object');
    },
  },
  {
    path: '/crossdomain.xml',
    extGroup: 'none',
    id: 'EXPOSED-PERMISSIVE-CROSSDOMAIN',
    title: 'Overly Permissive /crossdomain.xml Policy (domain="*")',
    severity: 'MEDIUM',
    cwe: 'CWE-942',
    remediation: 'Remove wildcard domain="*" from crossdomain.xml or delete legacy Flash policy files.',
    validate: (status, _headers, body) =>
      status === 200 && /<cross-domain-policy/i.test(body) && /<allow-access-from\b[^>]*domain\s*=\s*['"]\*['"]/i.test(body),
  },
  {
    path: '/elmah.axd',
    extGroup: 'none',
    id: 'EXPOSED-ASPNET-ELMAH',
    title: 'ASP.NET ELMAH Error Log (/elmah.axd) Publicly Exposed',
    severity: 'HIGH',
    cwe: 'CWE-200',
    remediation: 'Disable remote access to elmah.axd in Web.config (<elmah><security allowRemoteAccess="false" /></elmah>).',
    validate: (status, _headers, body) =>
      status === 200 && /Error Log for\b/i.test(body) && /ELMAH/i.test(body),
  },
  {
    path: '/robots.txt',
    extGroup: 'txt',
    id: 'INFO-ROBOTS-TXT',
    title: 'robots.txt Disallows Sensitive-Looking Routes',
    severity: 'INFO',
    cwe: 'CWE-200',
    remediation: 'Ensure sensitive routes listed in robots.txt enforce real server-side authentication.',
    validate: (status, headers, body) =>
      status === 200 &&
      !isHtmlPage(body, headers) &&
      /^User-agent:/im.test(body) &&
      /^Disallow:\s*\/(?:admin|internal|backup|private|debug)/im.test(body),
  },
];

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
  if (baseline.statusCode === 200 && isHtmlPage(res.body, res.headers) && isHtmlPage(baseline.body, baseline.headers)) {
    const resTitle = res.body.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1]?.trim();
    const baseTitle = baseline.body.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1]?.trim();
    if (resTitle && baseTitle && resTitle === baseTitle) {
      return true;
    }
    const lenDiff = Math.abs((res.body?.length || 0) - (baseline.body?.length || 0));
    if (lenDiff <= Math.max(120, baseline.body.length * 0.08)) {
      return true;
    }
  }
  return false;
}

/**
 * Probes high-value sensitive endpoints with multi-extension soft-404 calibration and WAF/429 backoff.
 * @param {string} baseUrl
 * @param {{ timeoutMs?: number, concurrency?: number }} [options]
 */
export async function probeSensitivePaths(baseUrl, options = {}) {
  const timeoutMs = options.timeoutMs || 4000;
  const concurrency = Math.max(1, Math.min(options.concurrency || 6, 12));
  const cleanBase = baseUrl.replace(/\/+$/, '');

  // Multi-extension soft-404 baseline calibration
  const nonce = crypto.randomBytes(6).toString('hex');
  const baselineSuffixes = [
    ['none', ''],
    ['json', '.json'],
    ['txt', '.txt'],
    ['yml', '.yml'],
    ['sql', '.sql'],
    ['php', '.php'],
  ];
  const baselines = new Map();

  try {
    const primary = await sendHttpRequest(`${cleanBase}/__aegisprobe_notfound_${nonce}`, { timeoutMs });
    baselines.set('none', {
      statusCode: primary.statusCode,
      headers: primary.headers,
      body: primary.body,
      bodyHash: hashBody(primary.body),
    });

    await Promise.all(
      baselineSuffixes.slice(1).map(async ([key, ext]) => {
        const res = await sendHttpRequest(`${cleanBase}/__aegisprobe_notfound_${nonce}${ext}`, { timeoutMs }).catch(
          () => null,
        );
        if (res) {
          baselines.set(key, {
            statusCode: res.statusCode,
            headers: res.headers,
            body: res.body,
            bodyHash: hashBody(res.body),
          });
        }
      }),
    );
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
  let consecutiveRateLimits = 0;
  let abortedForRateLimit = false;

  async function worker() {
    while (cursor < SENSITIVE_PATH_CHECKS.length && !abortedForRateLimit) {
      const check = SENSITIVE_PATH_CHECKS[cursor++];
      const targetUrl = `${cleanBase}${check.path}`;
      try {
        const res = await sendHttpRequest(targetUrl, { method: check.method || 'GET', timeoutMs });
        if (res.statusCode === 429 || res.statusCode === 503) {
          consecutiveRateLimits += 1;
          if (consecutiveRateLimits >= 4) {
            abortedForRateLimit = true;
          }
          continue;
        }
        consecutiveRateLimits = 0;

        if (isSoft404Body(res.body) && check.method !== 'HEAD') continue;
        const bodyHash = hashBody(res.body);
        const baseline = baselines.get(check.extGroup) || baselines.get('none');
        if (isBaselineMatch(baseline, res, bodyHash) || isBaselineMatch(baselines.get('none'), res, bodyHash)) {
          continue;
        }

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
              evidence:
                check.method === 'HEAD'
                  ? `HEAD ${targetUrl} -> HTTP ${res.statusCode} (${res.headers['content-type'] || 'binary'})`
                  : `URL: ${targetUrl} | Sample: ${redactSample(res.body)}`,
              remediation: check.remediation,
              cwe: check.cwe,
              owasp: 'A05:2021 Security Misconfiguration',
              location: targetUrl,
            }),
          );

          if (check.id === 'EXPOSED-PACKAGE-JSON') {
            try {
              const pkg = JSON.parse(res.body);
              const depNames = [
                ...Object.keys(pkg.dependencies || {}),
                ...Object.keys(pkg.devDependencies || {}),
              ];
              const internalLooking = depNames.filter((n) =>
                /(?:-(?:internal|private|corp|infra)|^@(?:internal|corp)\/)/i.test(n),
              );
              if (internalLooking.length > 0) {
                findings.push(
                  createFinding({
                    id: 'EXPOSED-INTERNAL-DEP-NAMES',
                    category: 'Supply Chain',
                    title: 'Exposed package.json Reveals Internal-Style Dependency Names',
                    severity: 'HIGH',
                    description: `Publicly accessible package.json leaks internal dependency names (${internalLooking.slice(0, 6).join(', ')}), creating dependency confusion reconnaissance exposure.`,
                    evidence: `Internal-style names: ${internalLooking.slice(0, 6).join(', ')}`,
                    remediation: 'Remove package.json from web root and reserve/scope internal package names.',
                    cwe: 'CWE-427',
                    location: targetUrl,
                  }),
                );
              }
            } catch {
              // ignore
            }
          }

          if (check.severity !== 'INFO' && check.method !== 'HEAD') {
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
    const baseNone = baselines.get('none');
    if (
      secTxtRes.statusCode === 200 &&
      !isBaselineMatch(baseNone, secTxtRes, hashBody(secTxtRes.body)) &&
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
