import fs from 'node:fs/promises';
import path from 'node:path';
import { createFinding } from '../core/scoring.js';
import { sendHttpRequest } from './httpAuditor.js';

export const BUILTIN_CUSTOM_TEMPLATES = [
  {
    id: 'RULE-OIDC-WEAK-SIGNING',
    name: 'OpenID Connect Discovery Advertises Weak Signing Algorithm',
    severity: 'MEDIUM',
    cwe: 'CWE-327',
    cvss: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N',
    description: 'OIDC configuration lists "none" or symmetric "HS256" in id_token_signing_alg_values_supported.',
    remediation: 'Restrict OIDC ID token signing algorithms strictly to asymmetric RS256/ES256/EdDSA.',
    method: 'GET',
    paths: ['/.well-known/openid-configuration'],
    matchersCondition: 'and',
    matchers: [
      { type: 'status', values: [200] },
      { type: 'word', words: ['"id_token_signing_alg_values_supported"'] },
      { type: 'regex', pattern: '"id_token_signing_alg_values_supported"\\s*:\\s*\\[[^\\]]*"(?:none|HS256)"' },
    ],
  },
  {
    id: 'RULE-K8S-API-UNAUTH',
    name: 'Unauthenticated Kubernetes API Namespaces Exposed',
    severity: 'CRITICAL',
    cwe: 'CWE-306',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
    description: 'Kubernetes API endpoint /api/v1/namespaces responded without authentication.',
    remediation: 'Disable anonymous-auth on kube-apiserver and enforce RBAC + client certificates/OIDC.',
    method: 'GET',
    paths: ['/api/v1/namespaces'],
    matchersCondition: 'and',
    matchers: [
      { type: 'status', values: [200] },
      { type: 'word', words: ['"NamespaceList"', '"items"'] },
    ],
  },
  {
    id: 'RULE-DOCKER-REGISTRY-UNAUTH',
    name: 'Unauthenticated Container Registry Catalog (/v2/_catalog)',
    severity: 'HIGH',
    cwe: 'CWE-284',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    description: 'Docker Registry v2 API lists repository catalog without authentication.',
    remediation: 'Require registry token authentication and restrict network exposure.',
    method: 'GET',
    paths: ['/v2/_catalog'],
    matchersCondition: 'and',
    matchers: [
      { type: 'status', values: [200] },
      { type: 'word', words: ['"repositories"'] },
    ],
  },
  {
    id: 'RULE-ELASTICSEARCH-EXPOSED',
    name: 'Unauthenticated Elasticsearch Cluster Indices Exposed',
    severity: 'CRITICAL',
    cwe: 'CWE-306',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
    description: 'Elasticsearch /_cat/indices endpoint lists live cluster indices without authentication.',
    remediation: 'Enable Elasticsearch X-Pack security/TLS and restrict port 9200 to internal subnets.',
    method: 'GET',
    paths: ['/_cat/indices?format=json'],
    matchersCondition: 'and',
    matchers: [
      { type: 'status', values: [200] },
      { type: 'word', words: ['"index"', '"health"'] },
    ],
  },
  {
    id: 'RULE-GO-DEBUG-VARS',
    name: 'Go expvar Runtime Telemetry Exposed (/debug/vars)',
    severity: 'MEDIUM',
    cwe: 'CWE-200',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
    description: 'Go /debug/vars exposes command-line arguments and memory telemetry publicly.',
    remediation: 'Bind Go pprof/expvar handlers to an internal admin port rather than the public router.',
    method: 'GET',
    paths: ['/debug/vars'],
    matchersCondition: 'and',
    matchers: [
      { type: 'status', values: [200] },
      { type: 'word', words: ['"cmdline"', '"memstats"'] },
    ],
  },
  {
    id: 'RULE-CONSUL-EXPOSED',
    name: 'Unauthenticated HashiCorp Consul Agent API Exposed',
    severity: 'HIGH',
    cwe: 'CWE-306',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    description: 'Consul /v1/agent/self responds publicly without an ACL token, leaking cluster config and services.',
    remediation: 'Enable Consul ACLs (acl.enabled = true, default_policy = "deny") and bind HTTP API to private interfaces.',
    method: 'GET',
    paths: ['/v1/agent/self'],
    matchersCondition: 'and',
    matchers: [
      { type: 'status', values: [200] },
      { type: 'word', words: ['"Config"', '"Datacenter"', '"NodeName"'] },
    ],
  },
  {
    id: 'RULE-ETCD-EXPOSED',
    name: 'Unauthenticated etcd Version / Cluster Endpoint Exposed',
    severity: 'MEDIUM',
    cwe: 'CWE-200',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
    description: 'etcd /version endpoint is accessible publicly, indicating an exposed key-value control plane.',
    remediation: 'Restrict etcd ports (2379/2380) to control-plane nodes and enforce mTLS client certificates.',
    method: 'GET',
    paths: ['/version'],
    matchersCondition: 'and',
    matchers: [
      { type: 'status', values: [200] },
      { type: 'word', words: ['"etcdserver"', '"etcdcluster"'] },
    ],
  },
  {
    id: 'RULE-JUPYTER-UNAUTH',
    name: 'Unauthenticated Jupyter Notebook Kernel API Exposed',
    severity: 'CRITICAL',
    cwe: 'CWE-306',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
    description: 'Jupyter /api/kernels responds without authentication, allowing remote code execution via notebook kernels.',
    remediation: 'Enable token/password authentication on Jupyter Server and bind exclusively to localhost or VPN.',
    method: 'GET',
    paths: ['/api/kernels'],
    matchersCondition: 'and',
    matchers: [
      { type: 'status', values: [200] },
      { type: 'word', words: ['"execution_state"', '"last_activity"'] },
    ],
  },
  {
    id: 'RULE-SONARQUBE-EXPOSED',
    name: 'SonarQube System Status API Publicly Accessible',
    severity: 'LOW',
    cwe: 'CWE-200',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
    description: 'SonarQube /api/system/status discloses software version and operational state publicly.',
    remediation: 'Place SonarQube behind SSO/VPN and restrict public unauthenticated access.',
    method: 'GET',
    paths: ['/api/system/status'],
    matchersCondition: 'and',
    matchers: [
      { type: 'status', values: [200] },
      { type: 'word', words: ['"status":"UP"', '"version"'] },
    ],
  },
];

function stripQuotes(val) {
  const s = String(val || '').trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

/**
 * Lightweight zero-dependency parser supporting JSON or simple YAML custom rule templates.
 * @param {string} rawText
 */
export function parseRuleTemplate(rawText) {
  const trimmed = String(rawText || '').trim();
  if (!trimmed) throw new Error('Empty rule template');
  if (trimmed.startsWith('{')) {
    return JSON.parse(trimmed);
  }

  const rule = {
    paths: [],
    headers: {},
    matchers: [],
    matchersCondition: 'and',
  };

  let section = null;
  let currentMatcher = null;

  for (const rawLine of trimmed.split(/\r?\n/)) {
    if (!rawLine.trim() || rawLine.trim().startsWith('#')) continue;
    const indent = rawLine.search(/\S/);
    const line = rawLine.trim();

    if (indent === 0) {
      currentMatcher = null;
      const kv = line.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
      if (!kv) continue;
      const key = kv[1];
      const val = stripQuotes(kv[2]);
      if (!val && (key === 'paths' || key === 'matchers' || key === 'headers')) {
        section = key;
      } else {
        section = null;
        if (key === 'matchers-condition' || key === 'matchersCondition') {
          rule.matchersCondition = val.toLowerCase();
        } else if (key === 'path') {
          rule.paths.push(val);
        } else {
          rule[key] = val;
        }
      }
      continue;
    }

    if (section === 'paths' && line.startsWith('-')) {
      rule.paths.push(stripQuotes(line.slice(1)));
      continue;
    }

    if (section === 'headers') {
      const hkv = line.match(/^([^:]+)\s*:\s*(.+)$/);
      if (hkv) rule.headers[hkv[1].trim()] = stripQuotes(hkv[2]);
      continue;
    }

    if (section === 'matchers') {
      if (line.startsWith('-')) {
        currentMatcher = { words: [], values: [] };
        rule.matchers.push(currentMatcher);
        const rest = line.slice(1).trim();
        const inlineKv = rest.match(/^([A-Za-z0-9_-]+)\s*:\s*(.+)$/);
        if (inlineKv) currentMatcher[inlineKv[1]] = stripQuotes(inlineKv[2]);
      } else if (currentMatcher) {
        if (line.startsWith('words:')) {
          const inlineArr = line.slice(6).trim();
          if (inlineArr.startsWith('[')) {
            currentMatcher.words = JSON.parse(inlineArr.replace(/'/g, '"'));
          }
        } else if (line.startsWith('values:') || line.startsWith('status:')) {
          const k = line.split(':')[0].trim();
          const inlineArr = line.slice(k.length + 1).trim();
          if (inlineArr.startsWith('[')) {
            currentMatcher.values = JSON.parse(inlineArr);
          }
        } else {
          const kv = line.match(/^([A-Za-z0-9_-]+)\s*:\s*(.+)$/);
          if (kv) {
            const v = stripQuotes(kv[2]);
            currentMatcher[kv[1]] = v === 'true' ? true : v === 'false' ? false : v;
          }
        }
      }
    }
  }

  if (!rule.id || !rule.name || rule.paths.length === 0) {
    throw new Error('Rule template must define id, name, and paths.');
  }
  return rule;
}

/**
 * Loads custom rule files (.json, .yml, .yaml) from a local directory.
 * @param {string} rulesDir
 */
export async function loadCustomRuleTemplates(rulesDir) {
  const templates = [];
  const entries = await fs.readdir(rulesDir, { withFileTypes: true }).catch(() => null);
  if (!entries) return templates;

  for (const entry of entries) {
    if (!entry.isFile()) continue;
    const ext = path.extname(entry.name).toLowerCase();
    if (!['.json', '.yml', '.yaml'].includes(ext)) continue;
    const raw = await fs.readFile(path.join(rulesDir, entry.name), 'utf8').catch(() => null);
    if (!raw) continue;
    try {
      const parsed = parseRuleTemplate(raw);
      if (Array.isArray(parsed)) templates.push(...parsed);
      else templates.push(parsed);
    } catch {
      // ignore malformed user template cleanly
    }
  }
  return templates;
}

function evaluateMatcher(matcher, res) {
  let matched = false;
  const type = String(matcher.type || '').toLowerCase();

  if (type === 'status') {
    const allowed = Array.isArray(matcher.values) ? matcher.values.map(Number) : [Number(matcher.status)];
    matched = allowed.includes(res.statusCode);
  } else if (type === 'word') {
    const hay = matcher.part === 'header' ? JSON.stringify(res.headers) : res.body;
    const words = Array.isArray(matcher.words) ? matcher.words : [];
    const cond = String(matcher.condition || 'and').toLowerCase();
    matched = words.length > 0 && (cond === 'or' ? words.some((w) => hay.includes(w)) : words.every((w) => hay.includes(w)));
  } else if (type === 'regex') {
    const hay = matcher.part === 'header' ? JSON.stringify(res.headers) : res.body;
    const re = new RegExp(matcher.pattern, matcher.flags || 'i');
    matched = re.test(hay);
  } else if (type === 'header') {
    const hName = String(matcher.header || '').toLowerCase();
    const hVal = String(res.headers?.[hName] || '');
    matched = matcher.word ? hVal.includes(matcher.word) : Boolean(hVal);
  }

  return matcher.negative ? !matched : matched;
}

export function evaluateTemplateResponse(template, res) {
  const matchers = Array.isArray(template.matchers) ? template.matchers : [];
  if (matchers.length === 0) return false;
  const cond = String(template.matchersCondition || 'and').toLowerCase();
  return cond === 'or'
    ? matchers.some((m) => evaluateMatcher(m, res))
    : matchers.every((m) => evaluateMatcher(m, res));
}

function parseHeaderSpec(headerLine) {
  if (!headerLine || typeof headerLine !== 'string') return null;
  const idx = headerLine.indexOf(':');
  if (idx <= 0) return null;
  return { [headerLine.slice(0, idx).trim()]: headerLine.slice(idx + 1).trim() };
}

/**
 * Safely tests 403/401 override-header bypasses (X-Original-URL / X-Rewrite-URL) and optional
 * authenticated vs secondary-user differential IDOR/BOLA responses.
 * @param {string} baseUrl
 * @param {{ timeoutMs?: number, authHeader?: string, altAuthHeader?: string, authPaths?: string[], requester?: Function }} [options]
 */
export async function runDifferentialAccessProbes(baseUrl, options = {}) {
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const timeoutMs = options.timeoutMs || 3500;
  const requester = options.requester || sendHttpRequest;
  const findings = [];
  let checksRun = 0;

  // 1. Safe 403 -> 200 ACL Header Override Differential (with baseline & negative control verification)
  const homeRes = await requester(`${cleanBase}/`, { method: 'GET', timeoutMs }).catch(() => null);

  for (const adminPath of ['/admin', '/api/admin']) {
    try {
      checksRun += 1;
      const baseRes = await requester(`${cleanBase}${adminPath}`, { method: 'GET', timeoutMs });
      if (baseRes.statusCode === 401 || baseRes.statusCode === 403) {
        for (const overrideHdr of ['X-Original-URL', 'X-Rewrite-URL']) {
          checksRun += 1;
          const bypassRes = await requester(`${cleanBase}/`, {
            method: 'GET',
            headers: { [overrideHdr]: adminPath },
            timeoutMs,
          });
          if (
            bypassRes.statusCode === 200 &&
            bypassRes.body &&
            !/Forbidden|Unauthorized|Login Required|Access Denied/i.test(bypassRes.body.slice(0, 300))
          ) {
            // Eliminate false positives when GET / simply serves the normal homepage ignoring override headers
            if (homeRes && homeRes.statusCode === 200 && bypassRes.body === homeRes.body) {
              continue;
            }
            checksRun += 1;
            const controlRes = await requester(`${cleanBase}/`, {
              method: 'GET',
              headers: { [overrideHdr]: '/__aegisprobe_nonexistent_control_404__' },
              timeoutMs,
            }).catch(() => null);
            if (controlRes && controlRes.statusCode === 200 && controlRes.body === bypassRes.body) {
              continue;
            }

            findings.push(
              createFinding({
                id: 'RULE-HEADER-ACL-BYPASS',
                category: 'Access Control',
                title: `Path ACL Bypass via ${overrideHdr} Header (${adminPath})`,
                severity: 'HIGH',
                confidence: 'CONFIRMED',
                verified: true,
                cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N',
                description: `Direct request to ${adminPath} returned HTTP ${baseRes.statusCode}, whereas sending "${overrideHdr}: ${adminPath}" returned HTTP 200 with non-homepage response content (confirmed against negative control).`,
                evidence: `${adminPath} -> HTTP ${baseRes.statusCode} | ${overrideHdr}: ${adminPath} -> HTTP 200 (distinct from baseline/control)`,
                remediation: `Strip untrusted "${overrideHdr}" override headers at the edge proxy and enforce authorization after final route normalization.`,
                cwe: 'CWE-284',
                owasp: 'A01:2021 Broken Access Control',
                location: `${cleanBase}${adminPath}`,
                poc: {
                  curl: `curl -i -sS -H '${overrideHdr}: ${adminPath}' '${cleanBase}/'`,
                },
              }),
            );
            break;
          }
        }
      }
    } catch {
      // non-fatal differential probe error
    }
  }

  // 2. Differential Auth / BOLA Probe when user supplies auth context headers or object endpoints
  const primaryHdr = parseHeaderSpec(options.authHeader);
  const altHdr = parseHeaderSpec(options.altAuthHeader);
  const candidatePaths = Array.isArray(options.authPaths) && options.authPaths.length > 0
    ? options.authPaths
    : primaryHdr
      ? ['/api/profile/1001', '/api/profile/1002', '/api/users/1', '/api/users/2']
      : [];

  if (candidatePaths.length > 0) {
    for (const p of candidatePaths) {
      try {
        checksRun += 1;
        const authRes = await requester(`${cleanBase}${p}`, {
          method: 'GET',
          headers: primaryHdr || {},
          timeoutMs,
        });
        if (authRes.statusCode !== 200 || !authRes.body) continue;

        checksRun += 1;
        const unauthRes = await requester(`${cleanBase}${p}`, {
          method: 'GET',
          headers: altHdr || {},
          timeoutMs,
        });

        const isHtml = /^\s*<!doctype\s+html|^\s*<html/i.test(authRes.body);
        const sameBody = !isHtml && unauthRes.statusCode === 200 && unauthRes.body === authRes.body && authRes.body.length > 10;
        let parsedJson = null;
        try {
          parsedJson = JSON.parse(authRes.body);
        } catch {
          parsedJson = null;
        }
        const looksPrivateJson =
          parsedJson &&
          typeof parsedJson === 'object' &&
          /"(?:email|phone|ssn|address|role|account|userId|owner|balance)"/i.test(authRes.body);
        if (sameBody && looksPrivateJson) {
          findings.push(
            createFinding({
              id: 'APPSEC-IDOR-AUTH-BYPASS',
              category: 'Access Control',
              title: `Missing Object/Auth Enforcement on ${p} (${altHdr ? 'Cross-User BOLA' : 'Unauthenticated Access'})`,
              severity: 'HIGH',
              confidence: altHdr ? 'CONFIRMED' : 'HIGH',
              verified: Boolean(altHdr),
              cvss: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
              description: `Sensitive user/object endpoint ${p} returned identical 200 OK data without valid ownership/session enforcement.`,
              evidence: `GET ${p} -> HTTP 200 identical payload across ${altHdr ? 'primary & secondary auth contexts' : 'authenticated & unauthenticated requests'}`,
              remediation: 'Enforce server-side authentication and per-object ownership validation on every resource request.',
              cwe: 'CWE-639',
              owasp: 'A01:2021 Broken Access Control',
              location: `${cleanBase}${p}`,
            }),
          );
        }
      } catch {
        // non-fatal probe error
      }
    }
  }

  return { checksRun, findings };
}

/**
 * Executes built-in declarative security templates, local .aegisprobe/rules templates, and differential ACL checks.
 * @param {string} baseUrl
 * @param {{ timeoutMs?: number, rulesDir?: string, customTemplates?: object[], authHeader?: string, altAuthHeader?: string, authPaths?: string[], requester?: Function }} [options]
 */
export async function runCustomRuleScan(baseUrl, options = {}) {
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const timeoutMs = options.timeoutMs || 3500;
  const requester = options.requester || sendHttpRequest;

  const dirTemplates = options.rulesDir ? await loadCustomRuleTemplates(options.rulesDir) : [];
  const allTemplates = [
    ...BUILTIN_CUSTOM_TEMPLATES,
    ...dirTemplates,
    ...(Array.isArray(options.customTemplates) ? options.customTemplates : []),
  ];

  const findings = [];
  let templatesExecuted = 0;

  for (const tpl of allTemplates) {
    const paths = Array.isArray(tpl.paths) ? tpl.paths : ['/'];
    for (const relPath of paths) {
      const targetUrl = `${cleanBase}${relPath.startsWith('/') ? relPath : `/${relPath}`}`;
      templatesExecuted += 1;
      try {
        const res = await requester(targetUrl, {
          method: tpl.method || 'GET',
          headers: tpl.headers || {},
          timeoutMs,
        });
        if (evaluateTemplateResponse(tpl, res)) {
          findings.push(
            createFinding({
              id: tpl.id,
              category: tpl.category || 'Custom Rule Engine',
              title: tpl.name || tpl.title || tpl.id,
              severity: String(tpl.severity || 'MEDIUM').toUpperCase(),
              cvss: tpl.cvss,
              description: tpl.description || `Custom detection rule ${tpl.id} matched on ${targetUrl}.`,
              evidence: `Rule: ${tpl.id} | ${tpl.method || 'GET'} ${targetUrl} -> HTTP ${res.statusCode}`,
              remediation: tpl.remediation || 'Review endpoint exposure and apply least-privilege controls.',
              cwe: tpl.cwe,
              location: targetUrl,
            }),
          );
          break;
        }
      } catch {
        // non-fatal probe failure
      }
    }
  }

  const diff = await runDifferentialAccessProbes(cleanBase, {
    timeoutMs,
    authHeader: options.authHeader,
    altAuthHeader: options.altAuthHeader,
    authPaths: options.authPaths,
    requester,
  });
  findings.push(...diff.findings);

  return {
    templatesExecuted,
    differentialChecks: diff.checksRun,
    findings,
  };
}
